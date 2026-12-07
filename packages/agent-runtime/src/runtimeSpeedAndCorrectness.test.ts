import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { AgentTurn, ToolCall, ToolResult } from '@fluxos/contracts/agentTypes'
import { HookEngine } from '@fluxos/extensions/hooks/hookEngine'
import * as modelsBudgetTokens from '@fluxos/models/contextBudgetTokens'
import { ModelSurface } from '@fluxos/models/modelSurface'
import * as backgroundCommandOwnership from '@fluxos/tools/backgroundCommandOwnership'
import { NodeToolExecutor } from '@fluxos/tools/nodeToolExecutor'
import { getToolByName } from '@fluxos/tools/toolRegistry'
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

    await execDefault({ id: 'r1', name: 'read_file', arguments: { path: 'target.ts' } })
    const editDefault = await execDefault({
      id: 'e1',
      name: 'edit_file',
      arguments: { path: 'target.ts', old_content: 'export const x = 1', new_content: 'export const x = 2' },
    })
    expect(editDefault.isError).toBe(false)
    expect(editDefault.output).toContain('(File state is current in context — no need to re-read.)')
    expect(editDefault.output).not.toContain('TS9999')

    const writeDefault = await execDefault({
      id: 'w1',
      name: 'write_file',
      arguments: { path: 'added.ts', content: 'export const added = true\n' },
    })
    expect(writeDefault.isError).toBe(false)
    expect(writeDefault.output).not.toContain('TS9999')

    const patchDefault = await execDefault({
      id: 'p1',
      name: 'apply_patch',
      arguments: {
        patch: '*** Begin Patch\n*** Update File: target.ts\n@@\n-export const x = 2\n+export const x = 3\n*** End Patch',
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

    const writeOptIn = await execOptIn({
      id: 'w2',
      name: 'write_file',
      arguments: { path: 'optin.ts', content: 'export const y = 1\n' },
    })
    expect(writeOptIn.isError).toBe(false)
    expect(diagSpy).toHaveBeenCalledTimes(1)
    expect(writeOptIn.output).toContain('TS9999')
  })

  it('skips re-reading unchanged files via stat in syncObservedFilesAfterCommand and invalidates externally mutated files', async () => {
    const root = makeWorkspace()
    const fileA = join(root, 'unchanged.ts')
    const fileB = join(root, 'mutated.ts')
    writeFileSync(fileA, 'export const a = 1\n', 'utf8')
    writeFileSync(fileB, 'export const b = 1\n', 'utf8')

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

    await exec({ id: 'ra', name: 'read_file', arguments: { path: 'unchanged.ts' } })
    await exec({ id: 'rb', name: 'read_file', arguments: { path: 'mutated.ts' } })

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

    // Stale write_file or edit_file on mutated.ts without re-reading is blocked!
    const staleEdit = await exec({
      id: 'e-stale',
      name: 'edit_file',
      arguments: { path: 'mutated.ts', old_content: 'export const b = 1', new_content: 'export const b = 2' },
    })
    expect(staleEdit.isError).toBe(true)
    expect(staleEdit.output).toContain('refusing to edit unread file')
  })

  it('does not poison ObservedFileRegistry sha256 with stat-hash on read_file(byte_offset) slices', async () => {
    const root = makeWorkspace()
    const target = join(root, 'sliced.ts')
    const initialContent = `export const header = "start"\n${'// line padding\n'.repeat(300)}export const footer = "end"\n`
    writeFileSync(target, initialContent, 'utf8')

    const executor = new NodeToolExecutor(root)
    const stateProvider = new DefaultAgentStateProvider({
      provider: 'custom',
      apiKey: 'fixture',
      baseUrl: 'http://fixture.invalid/v1',
      model: 'fixture',
      contextWindow: 128_000,
      maxTokens: 4096,
    }, root)
    const engine = new AgentEngine(
      { mode: 'vibe', approvalPolicy: 'full', gitEnabled: false, workspacePath: root },
      executor,
      stateProvider,
      undefined,
      { strictReadBeforeWrite: true },
    )
    engines.push(engine)
    const exec = (engine as unknown as { executeSingleTool: (call: ToolCall) => Promise<ToolResult> }).executeSingleTool.bind(engine)

    // Partial byte_offset read (byte_limit=128 < totalBytes)
    const sliceRead = await exec({
      id: 'rb-slice',
      name: 'read_file',
      arguments: { path: 'sliced.ts', byte_offset: 0, byte_limit: 128 },
    })
    expect(sliceRead.isError).toBe(false)

    // Subsequent edit_file and write_file succeed instead of failing with "Source version changed"!
    const editRes = await exec({
      id: 'e-after-slice',
      name: 'edit_file',
      arguments: {
        path: 'sliced.ts',
        old_content: 'export const header = "start"',
        new_content: 'export const header = "updated"',
      },
    })
    expect(editRes.isError, editRes.output).toBe(false)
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

  it('unblocks speculative read-only tools under write-scoped hooks, decouples web_search/web_fetch from local writes, and enforces read-only spawn_agent in plan mode', async () => {
    const root = makeWorkspace()
    writeFileSync(join(root, 'readme.md'), '# Hello\n', 'utf8')
    const runtime = createAgentRuntime({
      workspacePath: root,
      workspaceName: 'parallel-plan-test',
      mode: 'plan',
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

    // 1. Register a PostToolUse hook matching ONLY write_file -> read_file must still be speculatively executable!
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
      matcher: '^write_file$',
      handlers: [{ type: 'callback', callback: () => ({}) }],
    })
    runtime.engine.setHookEngine(hookEngine)

    const gate = (runtime.engine as any).toolPermissionGate
    const readTool = getToolByName('read_file')!
    expect(
      gate.canSpeculativelyExecuteTool(
        { id: 'spec-read', name: 'read_file', arguments: { path: 'readme.md' } },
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
        { id: 'spec-read-2', name: 'read_file', arguments: { path: 'readme.md' } },
        readTool,
      ),
    ).toBe(false)

    // 2. web_search & web_fetch are NOT read-after-write sensitive to local file mutations
    const isRawSensitive = (runtime.engine as any).isReadAfterWriteSensitiveToolCall.bind(runtime.engine)
    expect(isRawSensitive({ id: '1', name: 'read_file', arguments: {} })).toBe(true)
    expect(isRawSensitive({ id: '2', name: 'web_search', arguments: {} })).toBe(false)
    expect(isRawSensitive({ id: '3', name: 'web_fetch', arguments: {} })).toBe(false)

    // 3. Plan mode rejects write-capable worker spawn_agent, while allowing read-only explorer spawn_agent!
    const exec = (call: ToolCall) => (runtime.engine as any).executeSingleTool({
      ...call,
      operationIdentity: { sessionId: runtime.engine.getSession().id, turnId: 'plan-turn-1', callId: call.id },
    })
    const deniedWorker = await exec({
      id: 'plan-spawn-worker',
      name: 'spawn_agent',
      arguments: { name: 'illegal-writer', agent_type: 'worker', objective: 'Modify files' },
    })
    expect(deniedWorker.isError).toBe(true)
    expect(deniedWorker.errorKind).toBe('permission')

    const deniedFullMode = await exec({
      id: 'plan-spawn-full',
      name: 'spawn_agent',
      arguments: { name: 'illegal-full', agent_type: 'explorer', capability_mode: 'full', objective: 'Try full mode' },
    })
    expect(deniedFullMode.isError).toBe(true)
    expect(deniedFullMode.errorKind).toBe('permission')

    vi.spyOn(NodeToolExecutor.prototype, 'streamMessage').mockImplementation(async (_url, _headers, _body, onLine) => {
      onLine(`data: ${JSON.stringify({ choices: [{ delta: { content: 'Read-only explorer report.' }, finish_reason: 'stop' }] })}`)
      onLine('data: [DONE]')
      return { success: true, data: '' }
    })

    const allowedExplorer = await exec({
      id: 'plan-spawn-explorer',
      name: 'spawn_agent',
      arguments: { name: 'plan-scout', agent_type: 'explorer', objective: 'Inspect architecture' },
    })
    expect(allowedExplorer.isError, allowedExplorer.output).toBe(false)
    const agentId = allowedExplorer.output.match(/Agent ID: ([\w-]+)/)![1]!
    const waited = await exec({
      id: 'plan-wait',
      name: 'wait_agents',
      arguments: { agent_ids: [agentId], mode: 'all', timeout_ms: 5_000 },
    })
    expect(waited.isError).toBe(false)
    const childSnap = runtime.engine.getChildAgentController()!.get(agentId, runtime.engine.getConversationId()!)
    expect(childSnap.effectiveCapabilityProfile).toBe('read-only')
  })

  it('fixes write_terminal canonical terminal_id lock conflict and budgets huge stdout + stderr independently', async () => {
    const root = makeWorkspace()

    // 1. write_terminal with canonicalized terminal_id (no session_id) must NOT hit background_conflict!
    const bgSpy = vi.spyOn(backgroundCommandOwnership, 'listOwnedBackgroundCommands').mockReturnValue([
      {
        sessionId: 'pty-bg-session-42',
        workspace: root,
        cwd: root,
      } as any,
    ])
    try {
      const writeTerminalTool = getToolByName('write_terminal')!
      const release = await acquireToolWriteAsync(
        { id: 'wt-1', name: 'write_terminal', arguments: { terminal_id: 'pty-bg-session-42', data: 'print(1)\n' } },
        writeTerminalTool,
        { workspacePath: root, sessionId: 's1' },
      )
      expect(release).toBeTypeOf('function')
      release()
    } finally {
      bgSpy.mockRestore()
    }

    // 2. run_command budgets huge stdout AND huge stderr independently while spilling full output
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
      arguments: { command: 'npm test', expected_exit_codes: [0, 1] },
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

    // 3. Fresh subagent (fork_context: false) does NOT inherit parentSegments, AND shared-workspace child edits invalidate parent ObservedFileRegistry!
    const root = makeWorkspace()
    mkdirSync(join(root, 'src'), { recursive: true })
    const sharedFile = join(root, 'src', 'shared.ts')
    writeFileSync(sharedFile, 'export const shared = "v1"\n', 'utf8')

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
    await execParent({ id: 'p-read', name: 'read_file', arguments: { path: 'src/shared.ts' } })
    expect(runtime.engine.getObservedFileRegistry().hasObserved(sharedFile, root)).toBe(true)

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
                  id: 'child-read-1',
                  type: 'function',
                  function: { name: 'read_file', arguments: JSON.stringify({ path: 'src/shared.ts' }) },
                }],
              },
              finish_reason: 'tool_calls',
            }],
          })}`)
          onLine('data: [DONE]')
          return { success: true, data: '' }
        }
        if (childStep === 2) {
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
                      old_content: 'export const shared = "v1"',
                      new_content: 'export const shared = "v2-from-child"',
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
      name: 'spawn_agent',
      arguments: {
        name: 'fresh-worker',
        agent_type: 'worker',
        fork_context: false,
        objective: 'Update src/shared.ts to v2-from-child',
      },
    })
    expect(spawnRes.isError).toBe(false)
    const childId = spawnRes.output.match(/Agent ID: ([\w-]+)/)![1]!

    await execParent({
      id: 'p-wait-fresh',
      name: 'wait_agents',
      arguments: { agent_ids: [childId], mode: 'all', timeout_ms: 10_000 },
    })

    // Fresh child NEVER received parent's compacted context segments!
    expect(childWireMessages.length).toBeGreaterThanOrEqual(1)
    expect(childWireMessages[0]).not.toContain('PARENT_COMPACTED_SECRET_SEGMENT_DO_NOT_LEAK_TO_FRESH_CHILD')

    // Parent's ObservedFileRegistry entry for src/shared.ts was invalidated when shared-workspace child modified it!
    expect(runtime.engine.getObservedFileRegistry().hasObserved(sharedFile, root)).toBe(false)
  })
})
