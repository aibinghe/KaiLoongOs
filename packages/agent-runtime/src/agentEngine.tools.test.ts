import { describe, expect, it, vi } from 'vitest'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { NodeToolExecutor } from '@kailoongos/tools/nodeToolExecutor'
import type { ToolCall, ToolResult } from '@kailoongos/contracts/agentTypes'
import type { ToolExecutor } from '@kailoongos/contracts/toolExecutor'
import { AgentEngine } from './agentEngine'
import { collectContinuationHandoffFacts } from './contextCompaction'
import { createAgentRunInterruption } from './runtime/runControl'
import { DefaultAgentStateProvider } from './runtime/stateProvider'
import type { WorkExecutionTracker } from './workExecutionTracker'

function harness(executor = {} as ToolExecutor) {
  const workspacePath = process.cwd()
  const engine = new AgentEngine({
    mode: 'vibe', approvalPolicy: 'full', workspacePath, gitEnabled: false,
  }, executor, new DefaultAgentStateProvider({
    provider: 'custom', apiKey: 'test', baseUrl: 'http://example.test', model: 'test-model',
    contextWindow: 100_000, maxTokens: 4096,
  }, workspacePath))
  const internals = engine as unknown as {
    executeSingleTool(toolCall: ToolCall, signal?: AbortSignal): Promise<ToolResult>
    executeToolCalls(toolCalls: ToolCall[]): Promise<ToolResult[]>
    dispatchTool(name: string, args: Record<string, unknown>, id: string, signal?: AbortSignal): Promise<string>
    fileBeforeSnapshots: Map<string, string | null>
    workExecution: WorkExecutionTracker
  }
  return { engine, internals }
}

describe('AgentEngine tool lifecycle integration', () => {
  it('routes discovered memory actions through the same checked gateway', async () => {
    const memoryRemember = vi.fn().mockResolvedValue({ success: true, data: { id: 'm1' } })
    const memoryForget = vi.fn().mockResolvedValue({ success: true })
    const { engine, internals } = harness({ memoryRemember, memoryForget } as unknown as ToolExecutor)
    let sequence = 0
    const invoke = async (name: string, args: Record<string, unknown>) => (await internals.executeToolCalls([
      { id: 'deferred-' + ++sequence, name: 'call_tool', arguments: { name, arguments: args } },
    ]))[0]!
    try {
      expect((await invoke('memory', { action: 'remember', text: 'test fact' })).isError).toBe(false)
      expect(memoryRemember).toHaveBeenCalledWith(expect.objectContaining({ text: 'test fact' }))
      expect((await invoke('memory', { action: 'forget', id: 'm1' })).isError).toBe(false)
      expect(memoryForget).toHaveBeenCalledWith(expect.objectContaining({ id: 'm1' }))
      engine.setDisabledTools(['memory'])
      expect(await invoke('memory', { action: 'list' })).toMatchObject({ isError: true, errorKind: 'permission' })
    } finally { engine.destroy() }
  })

  it('rejects stale edits and keeps a failed batch atomic', async () => {
    const root = mkdtempSync(join(tmpdir(), 'fluxagent-tools-'))
    const executor = new NodeToolExecutor(root, { capabilityProfile: 'workspace-write' })
    const engine = new AgentEngine({
      mode: 'vibe', approvalPolicy: 'full', workspacePath: root, gitEnabled: false,
    }, executor, new DefaultAgentStateProvider({
      provider: 'custom', apiKey: 'test', baseUrl: 'http://example.test', model: 'test-model', contextWindow: 100_000, maxTokens: 4096,
    }, root))
    const internal = engine as unknown as { executeToolCalls(calls: ToolCall[]): Promise<ToolResult[]> }
    let id = 0
    const run = async (name: string, args: Record<string, unknown>) => (await internal.executeToolCalls([{ id: 'file-' + ++id, name, arguments: args }]))[0]!
    const path = 'sample.ts'
    const file = join(root, path)
    const original = 'export function hello() { return 1 }'
    const edit = { old_text: 'hello', new_text: 'goodbye' }
    try {
      writeFileSync(file, original)
      expect((await run('read_file', { path })).isError).toBe(false)
      expect((await run('edit_file', { path, edits: [edit, { old_text: 'absent', new_text: 'x' }] })).isError).toBe(true)
      expect(readFileSync(file, 'utf8')).toBe(original)
      writeFileSync(file, original + ' // external')
      expect((await run('edit_file', { path, edits: [edit] })).output).toMatch(/version changed/i)
      expect((await run('write_file', { path, content: 'replacement' })).output).toMatch(/version changed/i)
      expect(readFileSync(file, 'utf8')).toBe(original + ' // external')
    } finally {
      engine.destroy()
      rmSync(root, { recursive: true, force: true })
    }
  }, 15000)

  it('does not report a terminal exit from a graceful interrupt and an empty listing', async () => {
    const ptyKill = vi.fn().mockResolvedValue({ success: false, error: 'process termination unconfirmed' })
    const executor = { ptyKill, ptyInterruptCommand: vi.fn().mockResolvedValue({ success: true }),
      ptyList: vi.fn().mockResolvedValue({ success: true, data: [], sessions: [] }) } as unknown as ToolExecutor
    const { engine, internals } = harness(executor)
    try {
      const result = await internals.executeSingleTool({ id: 'stop', name: 'terminal', arguments: { action: 'kill', terminal_id: 'fixture-terminal' } })
      expect(ptyKill).toHaveBeenCalledWith('fixture-terminal')
      expect(result).toMatchObject({ isError: true, recovery: { effects: 'unknown', retry: 'after_inspection' } })
      expect(result.output).toContain('process termination unconfirmed')
    } finally { engine.destroy() }
  })

  it('keeps a live background command protected from file writes until confirmed stop', async () => {
    const root = mkdtempSync(join(tmpdir(), 'fluxagent-owned-command-'))
    const executor = new NodeToolExecutor(root, { capabilityProfile: 'danger-full-access', runtimeLogsRoot: join(root, 'logs') })
    const engine = new AgentEngine({ mode: 'vibe', approvalPolicy: 'full', capabilityProfile: 'danger-full-access', workspacePath: root, gitEnabled: false }, executor,
      new DefaultAgentStateProvider({ provider: 'custom', apiKey: 'fixture', baseUrl: 'http://127.0.0.1:9/v1', model: 'fixture', contextWindow: 20_000, maxTokens: 1_000 }, root))
    const internal = engine as unknown as { executeSingleTool(call: ToolCall): Promise<ToolResult> }
    const apply = (id: string) => internal.executeSingleTool({ id, name: 'edit_file', arguments: { path: 'target.txt', edits: [{ old_text: 'old', new_text: 'new' }], overwrite_unread: true } })
    try {
      writeFileSync(join(root, 'target.txt'), 'old\n')
      writeFileSync(join(root, 'process.cjs'), "require('node:fs').writeFileSync('ready', 'started'); setInterval(() => {}, 1000)")
      const began = await internal.executeSingleTool({ id: 'begin', name: 'run_command', arguments: { command: 'node process.cjs', run_in_background: true } })
      expect(began).toMatchObject({ isError: false, data: { process: { state: 'running' } } })
      const sessionId = began.data?.kind === 'command' ? began.data.sessionId : undefined
      expect(sessionId).toBeTruthy()
      await vi.waitFor(() => expect(existsSync(join(root, 'ready'))).toBe(true), { timeout: 3_000 })
      expect(await apply('while-running')).toMatchObject({ isError: true, recovery: { effects: 'none' }, output: expect.stringContaining('Write conflict') })
      expect(readFileSync(join(root, 'target.txt'), 'utf8')).toBe('old\n')
      const stop = await executor.ptyKill(sessionId!)
      expect(stop).toMatchObject({ success: true })
      expect(await apply('after-stop')).toMatchObject({ isError: false })
      expect(readFileSync(join(root, 'target.txt'), 'utf8')).toBe('new\n')
    } finally {
      try { await executor.ptyKillAll() } finally {
        engine.destroy()
        rmSync(root, { recursive: true, force: true })
      }
    }
  }, 10_000)

  it('executes npm test and pytest commands directly without rewriting or plugin injection and tracks background exits cleanly', async () => {
    const root = mkdtempSync(join(tmpdir(), 'fluxagent-npm-execution-'))
    const conversationId = 'test-command-fixture'
    const executor = new NodeToolExecutor(root, { ownerSessionId: conversationId, capabilityProfile: 'danger-full-access', runtimeLogsRoot: join(root, 'logs') })
    const engine = new AgentEngine({ mode: 'vibe', approvalPolicy: 'full', capabilityProfile: 'danger-full-access', conversationId, workspacePath: root, gitEnabled: false }, executor,
      new DefaultAgentStateProvider({ provider: 'custom', apiKey: 'fixture', baseUrl: 'http://127.0.0.1:9/v1', model: 'fixture', contextWindow: 20_000, maxTokens: 1_000 }, root))
    const internal = engine as unknown as { executeSingleTool(call: ToolCall): Promise<ToolResult> }
    try {
      writeFileSync(join(root, 'package.json'), JSON.stringify({ scripts: { test: 'node --test' } }))
      const testFile = join(root, 'arithmetic.test.mjs')
      writeFileSync(testFile, "import test from 'node:test'; test('fails', () => { throw Error('expected failure') })")

      const foregroundByDefault = await internal.executeSingleTool({ id: 'fg-default', name: 'run_command', arguments: { command: 'npm test' } })
      expect(foregroundByDefault).toMatchObject({
        isError: false,
        output: expect.stringContaining('Process exited with code 1'),
        data: {
          command: 'npm test',
          process: { state: 'exited', exitCode: 1 },
        },
      })

      const plainBg = await internal.executeSingleTool({ id: 'plain-bg', name: 'run_command', arguments: { command: 'npm test', run_in_background: true } })
      expect(plainBg).toMatchObject({ isError: false, data: { command: 'npm test', process: { state: 'running' } } })
      const plainBgId = plainBg.data?.kind === 'command' ? plainBg.data.sessionId! : ''
      await vi.waitFor(async () => {
        expect((await executor.ptyGetBuffer(plainBgId)).session?.exitCode).toBe(1)
      }, { timeout: 4_000 })

      const pollCall: ToolCall = { id: 'poll', name: 'terminal', arguments: {
        action: 'read', terminal_id: plainBgId, tail_lines: 40,
      } }
      const poll = await internal.executeSingleTool(pollCall)
      expect(poll).toMatchObject({ isError: false, data: {
        command: 'npm test',
        process: { state: 'exited', exitCode: 1 },
      } })
      const handoff = collectContinuationHandoffFacts([
        { id: 'poll-turn', role: 'assistant', content: '', timestamp: 1, toolCalls: [pollCall], toolResults: [poll] },
      ], [], { workspacePath: root })
      expect(handoff.commands).toMatchObject([{ command: 'npm test', tool: 'terminal', status: 'error' }])

      writeFileSync(testFile, "import test from 'node:test'; test('passes', () => {})")
      const passing = await internal.executeSingleTool({ id: 'pass', name: 'run_command', arguments: { command: 'npm run test', run_in_background: false } })
      expect(passing).toMatchObject({ isError: false, data: {
        command: 'npm run test',
        process: { state: 'exited', exitCode: 0 },
      } })

      const runSpy = vi.spyOn(executor, 'runCommand')
      const ordinaryPytest = await internal.executeSingleTool({
        id: 'ordinary-pytest',
        name: 'run_command',
        arguments: { command: 'node -e "process.exit(0)" && echo pytest' },
      })
      expect(ordinaryPytest.isError).toBe(false)
      expect(runSpy.mock.calls.at(-1)).toHaveLength(9)
      runSpy.mockRestore()
    } finally {
      try { await executor.ptyKillAll() } finally {
        engine.destroy()
        rmSync(root, { recursive: true, force: true })
      }
    }
  }, 15_000)

  it('edit_file writes literal dollar markers and rejects stale source_version', async () => {
    const { createHash } = await import('node:crypto')
    const workspacePath = mkdtempSync(join(tmpdir(), 'fluxagent-literal-edit-'))
    const source = 'prefix\nTARGET\nsuffix\n'
    const replacement = ['$&', '$$', '$`', "$'", '$1', '$<name>'].join(' ')
    const expected = `prefix\n${replacement}\nsuffix\n`
    writeFileSync(join(workspacePath, 'sample.txt'), source)
    const sourceVersion = createHash('sha256').update(source).digest('hex')
    const executor = new NodeToolExecutor(workspacePath, { capabilityProfile: 'danger-full-access' })
    const engine = new AgentEngine({
      mode: 'vibe', approvalPolicy: 'full', capabilityProfile: 'danger-full-access', workspacePath, gitEnabled: false,
    }, executor, new DefaultAgentStateProvider({
      provider: 'custom', apiKey: 'test', baseUrl: 'http://example.test', model: 'test-model', contextWindow: 100_000, maxTokens: 4096,
    }, workspacePath))
    const internal = engine as unknown as { executeToolCalls(calls: ToolCall[]): Promise<ToolResult[]> }
    try {
      const args = {
        path: 'sample.txt',
        edits: [{ old_text: 'TARGET', new_text: replacement }],
        source_version: sourceVersion,
        overwrite_unread: true,
      }
      const [result] = await internal.executeToolCalls([{ id: 'literal-edit', name: 'edit_file', arguments: args }])
      expect(result).toMatchObject({ isError: false })
      expect(readFileSync(join(workspacePath, 'sample.txt'), 'utf8')).toBe(expected)

      const external = source + 'user comment\n'
      writeFileSync(join(workspacePath, 'sample.txt'), external)
      const [stale] = await internal.executeToolCalls([{ id: 'stale-edit', name: 'edit_file', arguments: args }])
      expect(stale).toMatchObject({ isError: true, errorKind: 'validation', recovery: { effects: 'none' } })
      expect(readFileSync(join(workspacePath, 'sample.txt'), 'utf8')).toBe(external)
    } finally {
      engine.destroy()
      rmSync(workspacePath, { recursive: true, force: true })
    }
  })

  it('passes an explicit cancellation signal to the adapter and rejects its late success', async () => {
    const { engine, internals } = harness()
    const controller = new AbortController()
    let markStarted!: () => void
    const started = new Promise<void>(resolve => { markStarted = resolve })
    let finish!: (output: string) => void
    const dispatch = vi.spyOn(internals, 'dispatchTool').mockImplementation(() => {
      markStarted()
      return new Promise(resolve => { finish = resolve })
    })

    try {
      const call = { id: 'explicit-signal', name: 'read_file', arguments: { path: 'file.png' } }
      const pending = internals.executeSingleTool(call, controller.signal)
      await started
      expect(dispatch.mock.calls[0][3]).toBe(controller.signal)
      controller.abort(createAgentRunInterruption('stop'))
      finish('late source content')
      await expect(pending).resolves.toMatchObject({
        toolCallId: call.id, isError: true, errorKind: 'abort', interruption: { kind: 'stop' },
      })
    } finally {
      engine.destroy()
    }
  })

  it('settles task activity and releases file snapshots even when a result observer throws', async () => {
    const { engine, internals } = harness()
    const observerError = new Error('result subscriber failed')
    internals.workExecution.startRun('tool-run', 'Read source')
    vi.spyOn(internals, 'dispatchTool').mockImplementation(async () => {
      internals.fileBeforeSnapshots.set('file.ts', 'old source')
      return 'source content'
    })
    engine.subscribe(event => {
      if (event.type === 'tool:result') throw observerError
    })

    try {
      await expect(internals.executeToolCalls([
        { id: 'read', name: 'read_file', arguments: { path: 'file.png' } },
      ])).rejects.toBe(observerError)
      expect(internals.fileBeforeSnapshots.size).toBe(0)
      expect(engine.getWorkExecutionSnapshot().runs[0].activities['activity-read']).toMatchObject({
        status: 'completed', result: 'source content',
      })
    } finally {
      engine.destroy()
    }
  })
})
