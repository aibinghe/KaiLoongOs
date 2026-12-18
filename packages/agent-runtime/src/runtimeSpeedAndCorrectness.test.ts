import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { AgentTurn, ToolCall, ToolResult } from '@kailoongos/contracts/agentTypes'
import { HookEngine } from '@kailoongos/extensions/hooks/hookEngine'
import * as modelsBudgetTokens from '@kailoongos/models/contextBudgetTokens'
import { ModelSurface } from '@kailoongos/models/modelSurface'
import * as backgroundCommandOwnership from '@kailoongos/tools/backgroundCommandOwnership'
import { NodeToolExecutor } from '@kailoongos/tools/nodeToolExecutor'
import { getToolByName } from '@kailoongos/tools/toolRegistry'
import { AgentEngine } from './agentEngine'
import { splitTurnsForCompaction } from './contextCompactionBoundary'
import { ContextManager } from './contextManager'
import { AgentContextCoordinator } from './runtime/agentContextCoordinator'
import { createAgentRuntime, getDefaultShell, type AgentRuntime } from './runtime/agentRuntime'
import { AgentSessionRehydrator } from './runtime/agentSessionRehydrator'
import { countContextMessageTokens } from './runtime/contextBudgetTokens'
import { DefaultAgentStateProvider } from './runtime/stateProvider'
import { acquireToolWriteAsync } from './runtime/toolWriteCoordinator'
import { TaskManager } from './taskManager'

const tempDirs: string[] = []
const engines: AgentEngine[] = []
const runtimes: AgentRuntime[] = []

afterEach(async () => {
  vi.restoreAllMocks()
  for (const rt of runtimes.splice(0)) await rt.destroy()
  for (const eng of engines.splice(0)) eng.destroy()
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function makeWorkspace(): string {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'flux-speed-correctness-')))
  tempDirs.push(dir)
  return dir
}

describe('Agent Runtime Speed & Correctness Fixes', () => {
  it('disables the 450ms post-write diagnostics barrier by default and supports explicit postWriteDiagnostics: true opt-in', async () => {
    const root = makeWorkspace()
    writeFileSync(join(root, 'target.ts'), 'export const x = 1\n', 'utf8')

    const executor = new NodeToolExecutor(root)
    const diagSpy = vi.fn(async () => ({ formatted: '<post_edit_diagnostics>\ntarget.ts:1:1 - error TS9999\n</post_edit_diagnostics>' }))
    executor.collectPostEditDiagnostics = diagSpy

    const stateProvider = new DefaultAgentStateProvider({
      provider: 'custom',
      apiKey: 'fixture',
      baseUrl: 'http://fixture.invalid/v1',
      model: 'fixture-model',
      contextWindow: 128_000,
      maxTokens: 4096,
    }, root)

    // 1. Default engine: postWriteDiagnostics is off -> zero collectPostEditDiagnostics calls
    const defaultEngine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', gitEnabled: false, workspacePath: root },
      executor,
      stateProvider,
    )
    engines.push(defaultEngine)
    const execDefault = (defaultEngine as unknown as {
      executeSingleTool: (call: ToolCall) => Promise<ToolResult>
    }).executeSingleTool.bind(defaultEngine)

    const patchDefault = await execDefault({
      id: 'p1',
      name: 'write_file',
      arguments: {
        path: 'added.ts',
        content: 'export const added = true\n',
      },
    })
    expect(patchDefault.isError).toBe(false)
    expect(patchDefault.output).not.toContain('TS9999')
    expect(diagSpy).not.toHaveBeenCalled()

    // 2. Opt-in engine (postWriteDiagnostics: true): collects diagnostics
    const optInEngine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', gitEnabled: false, workspacePath: root, postWriteDiagnostics: true } as any,
      executor,
      stateProvider,
    )
    engines.push(optInEngine)
    const execOptIn = (optInEngine as unknown as {
      executeSingleTool: (call: ToolCall) => Promise<ToolResult>
    }).executeSingleTool.bind(optInEngine)

    const patchOptIn = await execOptIn({
      id: 'p2',
      name: 'write_file',
      arguments: {
        path: 'optin.ts',
        content: 'export const y = 1\n',
      },
    })
    expect(patchOptIn.isError).toBe(false)
    expect(diagSpy).toHaveBeenCalledTimes(1)
    expect(patchOptIn.output).toContain('TS9999')
  })

  it('skips re-reading unchanged files via stat in syncObservedFilesAfterCommand and invalidates externally mutated files', async () => {
    const root = makeWorkspace()
    const fileA = join(root, 'unchanged.ts')
    const fileB = join(root, 'mutated.ts')

    const executor = new NodeToolExecutor(root, { capabilityProfile: 'danger-full-access' })
    const stateProvider = new DefaultAgentStateProvider({
      provider: 'custom',
      apiKey: 'fixture',
      baseUrl: 'http://fixture.invalid/v1',
      model: 'fixture',
      contextWindow: 128_000,
      maxTokens: 4096,
    }, root)
    const engine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', capabilityProfile: 'danger-full-access', gitEnabled: false, workspacePath: root },
      executor,
      stateProvider,
    )
    engines.push(engine)
    const exec = (engine as unknown as { executeSingleTool: (call: ToolCall) => Promise<ToolResult> }).executeSingleTool.bind(engine)

    await exec({
      id: 'pa-1',
      name: 'write_file',
      arguments: { path: 'unchanged.ts', content: 'export const a = 1\n' },
    })
    await exec({
      id: 'pa-2',
      name: 'write_file',
      arguments: { path: 'mutated.ts', content: 'export const b = 1\n' },
    })

    const readFileSpy = vi.spyOn(executor, 'readFile')
    vi.spyOn(executor, 'runCommand').mockResolvedValueOnce({
      success: true,
      data: { stdout: 'noop', stderr: '', exitCode: 0 },
    })

    // 1. Command does not touch disk -> stat mtimeMs & size match -> ZERO executor.readFile calls!
    await exec({ id: 'cmd-noop', name: 'run_command', arguments: { command: 'true' } })
    expect(readFileSpy).not.toHaveBeenCalled()

    // 2. Command mutates mutated.ts -> only mutated.ts is read, and its registry entry is invalidated!
    vi.spyOn(executor, 'runCommand').mockImplementationOnce(async () => {
      writeFileSync(fileB, 'export const b = 999;\n// generated by command\n', 'utf8')
      return { success: true, data: { stdout: 'updated mutated.ts', stderr: '', exitCode: 0 } }
    })
    const cmdMut = await exec({ id: 'cmd-mut', name: 'run_command', arguments: { command: 'codegen' } })
    expect(cmdMut.output).toContain('[Note: command updated tracked file(s): mutated.ts]')
    expect(readFileSpy).toHaveBeenCalledTimes(1)
    expect(engine.getObservedFileRegistry().hasObserved(fileB, root)).toBe(false)
    expect(engine.getObservedFileRegistry().hasObserved(fileA, root)).toBe(true)

    // Stale edit_file on mutated.ts without re-reading is blocked!
    const staleEdit = await exec({
      id: 'e-stale',
      name: 'edit_file',
      arguments: { path: 'mutated.ts', edits: [{ old_text: 'export const b = 1', new_text: 'export const b = 2' }] },
    })
    expect(staleEdit.isError).toBe(true)
  })

  it('does not spawn blocking initializeGit() before Turn 1 even when gitEnabled is true', async () => {
    const root = makeWorkspace()
    const executor = new NodeToolExecutor(root)
    vi.spyOn(executor, 'streamMessage').mockImplementation(async (_url, _headers, _body, onLine) => {
      onLine(`data: ${JSON.stringify({ choices: [{ delta: { content: 'Fast turn 1!' }, finish_reason: 'stop' }] })}`)
      onLine('data: [DONE]')
      return { success: true, data: '' }
    })
    const stateProvider = new DefaultAgentStateProvider({
      provider: 'openai',
      apiKey: 'fixture',
      baseUrl: 'http://fixture.invalid/v1',
      model: 'gpt-4o',
      contextWindow: 128_000,
      maxTokens: 4096,
      modelCapabilities: { supportedEndpoints: ['/chat/completions'] },
    }, root)
    const engine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', gitEnabled: true, workspacePath: root },
      executor,
      stateProvider,
    )
    engines.push(engine)
    const initGitSpy = vi.spyOn(engine, 'initializeGit')

    const turns = await engine.run('Say hello without git startup tax')
    expect(turns.some(t => t.role === 'assistant' && t.content.includes('Fast turn 1!'))).toBe(true)
    expect(initGitSpy).not.toHaveBeenCalled()
  })

  it('avoids duplicate unchanged work_execution snapshots, memoizes token counting, and runs single-shot compaction summary without a 2nd repair LLM call', async () => {
    const provider = new DefaultAgentStateProvider({
      provider: 'openai',
      apiKey: 'fixture',
      baseUrl: 'http://fixture.invalid/v1',
      model: 'gpt-4o',
      contextWindow: 128_000,
      maxTokens: 4096,
    }, process.cwd())
    const coordinator = new AgentContextCoordinator(provider)
    const surface = new ModelSurface()
    const baseTurns: AgentTurn[] = [{ id: 'u1', role: 'user', content: 'Build feature', timestamp: 1 }]

    // 1. Identical workExecutionContext across 3 rounds emits only 1 snapshot event!
    for (let i = 0; i < 3; i += 1) {
      coordinator.prepareModelSurface({
        modelSurface: surface,
        candidateTurns: baseTurns,
        workExecutionContext: '<work_execution>\nrun_id: r1\n- step-1 [running] Code\n</work_execution>',
        supportsVision: false,
      })
    }
    const workSnapshots = surface.projectTurns().filter(t => t.content.includes('source="work_execution"'))
    expect(workSnapshots).toHaveLength(1)

    // 2. Token counting WeakMap + serialized cache memoizes unchanged messages across rounds
    const bpeSpy = vi.spyOn(modelsBudgetTokens, 'countContextTextTokens')
    const msg1 = { role: 'user', content: 'Unique historical message alpha 9918273' }
    const msg2 = { role: 'assistant', content: 'Unique historical response beta 9918273' }
    const firstCounts = await countContextMessageTokens([msg1, msg2])
    expect(bpeSpy).toHaveBeenCalledTimes(1)

    const msg3 = { role: 'user', content: 'New follow-up message gamma 9918273' }
    const secondCounts = await countContextMessageTokens([msg1, msg2, msg3])
    expect(secondCounts.slice(0, 2)).toEqual(firstCounts)
    // Only msg3 (1 uncached text) was sent to countContextTextTokens!
    expect(bpeSpy).toHaveBeenCalledTimes(2)
    expect(bpeSpy.mock.calls[1]?.[0]).toHaveLength(1)

    // Repeating exact same array makes ZERO countContextTextTokens calls!
    await countContextMessageTokens([msg1, msg2, msg3])
    expect(bpeSpy).toHaveBeenCalledTimes(2)

    // 3. Single-shot LLM compaction summary without echoing internal turn_xxx UUIDs makes strictly 1 LLM call (no 2nd repair call!)
    const root = makeWorkspace()
    const executor = new NodeToolExecutor(root)
    const engine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', gitEnabled: false, workspacePath: root, conversationId: '' },
      executor,
      new DefaultAgentStateProvider({
        provider: 'openai',
        apiKey: 'fixture',
        baseUrl: 'http://fixture.invalid/v1',
        model: 'gpt-4o',
        contextWindow: 128_000,
        maxTokens: 4096,
      }, root),
    )
    engines.push(engine)

    const oldTurns: AgentTurn[] = [
      { id: 'turn_uuid_internal_001', role: 'user', content: 'Implement OAuth PKCE flow', timestamp: 1 },
      { id: 'turn_uuid_internal_002', role: 'assistant', content: 'Implemented PKCE verifier and challenge.', timestamp: 2 },
    ]
    const recentTurns: AgentTurn[] = Array.from({ length: 10 }, (_, idx) => ({
      id: `turn_recent_${idx}`,
      role: 'user' as const,
      content: `Step ${idx}`,
      timestamp: 10 + idx,
    }))
    engine.restoreFromTurns([...oldTurns, ...recentTurns])

    const requestSummarySpy = vi.spyOn(engine as any, 'requestContinuationSummary').mockResolvedValue(
      'Completed PKCE verifier and SHA-256 code_challenge generation in src/auth/pkce.ts; next step is wiring token exchange.',
    )

    await engine.compactContext()
    expect(requestSummarySpy).toHaveBeenCalledTimes(1)
    expect(engine.getContextSegments()).toHaveLength(1)
    expect(engine.getContextSegments()[0]?.isModelGenerated).toBe(true)

    // Even with empty conversationId: "", buildApiMessages STILL includes compacted contextSegments!
    const apiMessages = await (engine as any).buildApiMessages('system prompt', 'openai')
    expect(JSON.stringify(apiMessages)).toContain('PKCE verifier')
  })

  it('enforces safe compaction split boundaries and prevents assistant-first wire messages after emergency trimming', async () => {
    const turns: AgentTurn[] = [
      { id: 'u1', role: 'user', content: 'run task', timestamp: 1 },
      { id: 'a1', role: 'assistant', content: '', timestamp: 2, toolCalls: [{ id: 'tc-1', name: 'read_file', arguments: { path: 'a.ts' } }] },
      { id: 'u-sub', role: 'user', content: '', timestamp: 3, metadata: { internal: true, internalKind: 'subagent_completion', runtimeContext: '<subagent/>' } },
      { id: 'tr1', role: 'tool_result', content: '', timestamp: 4, toolResults: [{ toolCallId: 'tc-1', name: 'read_file', output: 'ok', isError: false }] },
      { id: 'u2', role: 'user', content: 'next', timestamp: 5 },
      { id: 'a2', role: 'assistant', content: 'done', timestamp: 6 },
    ]
    // keepRecent=4 lands on index 2 (u-sub), where tc-1 is still pending in tr1! splitTurnsForCompaction must walk back to keep a1+tr1 paired.
    const split = splitTurnsForCompaction(turns, 4)
    expect(split.oldTurns.map(t => t.id)).toEqual(['u1'])
    expect(split.recentTurns.map(t => t.id)).toEqual(['a1', 'u-sub', 'tr1', 'u2', 'a2'])

    // Emergency budget trimming when tail starts with assistant turn must never leave messages[1].role === 'assistant'
    const manager = new ContextManager()
    const budgeted = await manager.buildMessages(
      [
        { id: 'u-huge', role: 'user', content: 'old '.repeat(4_000), timestamp: 1 },
        { id: 'a-tail-1', role: 'assistant', content: 'step one response', timestamp: 2 },
        { id: 'a-tail-2', role: 'assistant', content: 'step two response', timestamp: 3 },
      ],
      'system prompt',
      2_200,
      'anthropic',
      512,
    )
    expect(budgeted[0]?.role).toBe('system')
    expect(budgeted[1]?.role).toBe('user')
  })

  it('unblocks speculative read-only tools under write-scoped hooks and decouples web from local writes', async () => {
    const root = makeWorkspace()
    writeFileSync(join(root, 'readme.md'), '# Hello\n', 'utf8')
    const runtime = createAgentRuntime({
      workspacePath: root,
      workspaceName: 'parallel-hook-test',
      mode: 'vibe',
      approvalPolicy: 'full',
      config: {
        provider: 'openai',
        apiKey: 'fixture',
        baseUrl: 'http://fixture.invalid/v1',
        model: 'gpt-4o',
        contextWindow: 128_000,
        maxTokens: 4096,
        gitEnabled: false,
      },
    })
    runtimes.push(runtime)

    // 1. Register a PostToolUse hook matching ONLY apply_patch -> read_file must still be speculatively executable!
    const hookEngine = new HookEngine({
      workspacePath: root,
      globalSettingsPath: null,
      globalHooksPath: null,
      projectSettingsPath: null,
      projectHooksPath: null,
    })
    hookEngine.registerRule({
      event: 'PostToolUse',
      source: 'user',
      matcher: '^apply_patch$',
      handlers: [{ type: 'callback', callback: () => ({}) }],
    })
    runtime.engine.setHookEngine(hookEngine)

    const gate = (runtime.engine as any).toolPermissionGate
    const readTool = getToolByName('read_file')!
    expect(
      gate.canSpeculativelyExecuteTool(
        { id: 'spec-read', name: 'read_file', arguments: { path: 'readme.png' } },
        readTool,
      ),
    ).toBe(true)

    // Matching read_file hook DOES disable speculative execution for read_file
    hookEngine.registerRule({
      event: 'PreToolUse',
      source: 'user',
      matcher: '^read_file$',
      handlers: [{ type: 'callback', callback: () => ({}) }],
    })
    expect(
      gate.canSpeculativelyExecuteTool(
        { id: 'spec-read-2', name: 'read_file', arguments: { path: 'readme.png' } },
        readTool,
      ),
    ).toBe(false)

    // 2. web is NOT read-after-write sensitive to local file mutations
    const isRawSensitive = (runtime.engine as any).isReadAfterWriteSensitiveToolCall.bind(runtime.engine)
    expect(isRawSensitive({ id: '2', name: 'web', arguments: { action: 'search' } })).toBe(false)
    expect(isRawSensitive({ id: '3', name: 'web', arguments: { action: 'fetch' } })).toBe(false)
  })

  it('budgets huge stdout + stderr independently while spilling full output', async () => {
    const root = makeWorkspace()

    // run_command budgets huge stdout AND huge stderr independently while spilling full output
    const executor = new NodeToolExecutor(root)
    const hugeStdout = [
      'STDOUT_HEAD_BANNER_START',
      ...Array.from({ length: 400 }, (_, i) => `stdout_line_${i}_${'a'.repeat(80)}`),
      'STDOUT_TRAILING_TEST_SUMMARY: 1 failed, 399 passed',
    ].join('\n')
    const hugeStderr = [
      'STDERR_INITIAL_EXCEPTION: TypeError: Cannot read properties of undefined',
      ...Array.from({ length: 300 }, (_, i) => `stderr_frame_${i}_${'b'.repeat(80)}`),
      'STDERR_FINAL_FATAL_SUMMARY: Process crashed with exit code 1',
    ].join('\n')

    vi.spyOn(executor, 'runCommand').mockResolvedValue({
      success: true,
      data: { stdout: hugeStdout, stderr: hugeStderr, exitCode: 1 },
    })

    const engine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', gitEnabled: false, workspacePath: root },
      executor,
      new DefaultAgentStateProvider({
        provider: 'custom',
        apiKey: 'fixture',
        baseUrl: 'http://fixture.invalid/v1',
        model: 'fixture',
        contextWindow: 128_000,
        maxTokens: 4096,
      }, root),
    )
    engines.push(engine)
    const exec = (engine as any).executeSingleTool.bind(engine)

    const res = await exec({
      id: 'cmd-dual-stream',
      name: 'run_command',
      arguments: { command: 'npm test' },
    })
    expect(res.isError).toBe(false)
    expect(res.output.length).toBeLessThanOrEqual(30_000)
    expect(res.output).toContain('STDOUT_HEAD_BANNER_START')
    expect(res.output).toContain('STDOUT_TRAILING_TEST_SUMMARY: 1 failed, 399 passed')
    expect(res.output).toContain('STDERR_INITIAL_EXCEPTION: TypeError: Cannot read properties of undefined')
    expect(res.output).toContain('STDERR_FINAL_FATAL_SUMMARY: Process crashed with exit code 1')
    expect(res.outputSource?.spillPath).toBeDefined()
  })

  it('isolates fresh subagents from parent compacted segments, returns zsh on darwin, invalidates parent ObservedFileRegistry on shared-workspace child edits, and synthesizes orphan crash tool_results', async () => {
    // 1. Default shell on darwin is zsh
    expect(getDefaultShell('darwin')).toBe('zsh')
    expect(getDefaultShell('win32')).toBe('powershell')

    // 2. Crash rehydration synthesizes error tool_result for unsettled orphan toolCalls
    const rehydrator = new AgentSessionRehydrator()
    const rehydrated = rehydrator.rehydrateMessages([
      { id: 'u1', role: 'user', content: 'Edit file', timestamp: 1 },
      {
        id: 'a-crashed',
        role: 'assistant',
        content: 'Calling tool before crash...',
        timestamp: 2,
        metadata: {
          toolCalls: [{ id: 'orphan-tc-1', name: 'run_command', arguments: { command: 'npm test' } }],
        },
      },
    ], { systemTurns: [], taskManager: new TaskManager() })

    expect(rehydrated).toHaveLength(3)
    expect(rehydrated[2]?.role).toBe('tool_result')
    expect(rehydrated[2]?.toolResults).toEqual([
      expect.objectContaining({
        toolCallId: 'orphan-tc-1',
        name: 'run_command',
        output: 'Tool execution was interrupted before completion.',
        isError: true,
      }),
    ])

    // 3. Fresh subagent does NOT inherit parentSegments, AND shared-workspace child edits invalidate parent ObservedFileRegistry!
    const root = makeWorkspace()
    mkdirSync(join(root, 'src'), { recursive: true })
    const sharedFile = join(root, 'src', 'shared.ts')

    const runtime = createAgentRuntime({
      workspacePath: root,
      workspaceName: 'subagent-isolation',
      conversationId: 'parent-iso-conv',
      approvalPolicy: 'full',
      config: {
        provider: 'openai',
        apiKey: 'fixture',
        baseUrl: 'http://fixture.invalid/v1',
        model: 'gpt-4o',
        contextWindow: 128_000,
        maxTokens: 4096,
        gitEnabled: false,
      },
    })
    runtimes.push(runtime)

    // Seed parent with a 30K-style compacted segment AND observe src/shared.ts in parent
    runtime.engine.setContextSegments([{
      startMessageId: 'old-u',
      endMessageId: 'old-a',
      summary: 'PARENT_COMPACTED_SECRET_SEGMENT_DO_NOT_LEAK_TO_FRESH_CHILD',
      isModelGenerated: true,
      kind: 'compact',
      originalCharCount: 5000,
      isValid: true,
      createdAt: 1,
    }])

    const execParent = (call: ToolCall) => (runtime.engine as any).executeSingleTool({
      ...call,
      operationIdentity: { sessionId: runtime.engine.getSession().id, turnId: 'parent-iso-turn-1', callId: call.id },
    })
    await execParent({
      id: 'p-add',
      name: 'write_file',
      arguments: { path: 'src/shared.ts', content: 'export const shared = "v1"\n' },
    })
    expect(runtime.engine.getObservedFileRegistry().hasObserved(sharedFile, root)).toBe(true)

    // Disable readFileRange on NodeToolExecutor prototype during child run so child's edit_file is not blocked by legacy read_file-before-write enforcement.
    const origReadFileRange = NodeToolExecutor.prototype.readFileRange
    ;(NodeToolExecutor.prototype as any).readFileRange = undefined
    try {
      const childWireMessages: string[] = []
      let childStep = 0
      vi.spyOn(NodeToolExecutor.prototype, 'streamMessage').mockImplementation(async (_url, headers, body, onLine) => {
        const parsed = JSON.parse(body) as { messages?: unknown[] }
        if (headers['x-fluxagent-conversation-id'] !== 'parent-iso-conv') {
          childWireMessages.push(JSON.stringify(parsed.messages ?? []))
          childStep += 1
          if (childStep === 1) {
            onLine(`data: ${JSON.stringify({
              choices: [{
                delta: {
                  tool_calls: [{
                    index: 0,
                    id: 'child-edit-1',
                    type: 'function',
                    function: {
                      name: 'edit_file',
                      arguments: JSON.stringify({
                        path: 'src/shared.ts',
                        edits: [{ old_text: 'export const shared = "v1"', new_text: 'export const shared = "v2-from-child"' }],
                        overwrite_unread: true,
                      }),
                    },
                  }],
                },
                finish_reason: 'tool_calls',
              }],
            })}`)
            onLine('data: [DONE]')
            return { success: true, data: '' }
          }
        }
        onLine(`data: ${JSON.stringify({ choices: [{ delta: { content: 'Updated shared.ts.' }, finish_reason: 'stop' }] })}`)
        onLine('data: [DONE]')
        return { success: true, data: '' }
      })

      const spawnRes = await execParent({
        id: 'p-spawn-fresh',
        name: 'agent',
        arguments: {
          action: 'spawn',
          name: 'fresh-worker',
          agent_type: 'worker',
          objective: 'Update src/shared.ts to v2-from-child',
        },
      })
      expect(spawnRes.isError).toBe(false)
      const childId = spawnRes.output.match(/Agent ID: ([\w-]+)/)![1]!

      const controller = runtime.engine.getChildAgentController()!
      await vi.waitFor(() => {
        const snap = controller.get(childId, runtime.engine.getConversationId()!)
        expect(snap.state).toBe('idle')
      }, { timeout: 3_000 })

      // Fresh child NEVER received parent's compacted context segments!
      expect(childWireMessages.length).toBeGreaterThanOrEqual(1)
      expect(childWireMessages[0]).not.toContain('PARENT_COMPACTED_SECRET_SEGMENT_DO_NOT_LEAK_TO_FRESH_CHILD')

      // Parent's ObservedFileRegistry entry for src/shared.ts was invalidated when shared-workspace child modified it!
      expect(runtime.engine.getObservedFileRegistry().hasObserved(sharedFile, root)).toBe(false)
    } finally {
      NodeToolExecutor.prototype.readFileRange = origReadFileRange
    }
  })
})
