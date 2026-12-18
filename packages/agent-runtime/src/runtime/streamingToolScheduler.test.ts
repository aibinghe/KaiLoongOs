import { afterEach, describe, expect, it, vi } from 'vitest'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { NodeToolExecutor } from '@kailoongos/tools/nodeToolExecutor'
import { AgentEngine, type AgentEventType } from '../agentEngine'
import { DefaultAgentStateProvider } from './stateProvider'
import { StreamingToolScheduler } from './streamingToolScheduler'
import { getToolByName } from '@kailoongos/tools/toolRegistry'

const tempDirs: string[] = []
const engines: AgentEngine[] = []

afterEach(() => {
  vi.restoreAllMocks()
  for (const engine of engines.splice(0)) engine.destroy()
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function createWorkspaceFixture(protocol: 'messages' | 'responses' | 'chat/completions' = 'messages') {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'flux-speculative-stream-')))
  tempDirs.push(root)
  writeFileSync(join(root, 'alpha.ts'), 'export const alpha = 10\n')
  writeFileSync(join(root, 'beta.ts'), 'export const beta = 20\n')
  writeFileSync(join(root, 'alpha.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]))
  writeFileSync(join(root, 'beta.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]))

  const executor = new NodeToolExecutor(root)
  const provider = protocol === 'messages' ? 'anthropic' : 'openai'
  const stateProvider = new DefaultAgentStateProvider(
    {
      provider,
      apiKey: 'fixture-key',
      baseUrl: 'http://fixture.invalid/v1',
      model: 'fixture-model',
      contextWindow: 100_000,
      maxTokens: 4096,
      modelCapabilities: { supportedEndpoints: [`/${protocol}`] },
    },
    root,
  )
  const engine = new AgentEngine(
    {
      mode: 'vibe',
      approvalPolicy: 'full',
      gitEnabled: false,
      workspacePath: root,
    },
    executor,
    stateProvider,
  )
  engines.push(engine)
  return { root, executor, engine }
}

describe('StreamingToolScheduler & AgentEngine mid-stream speculative execution', () => {
  it.each(['messages', 'responses', 'chat/completions'] as const)(
    'starts concurrency-safe read_file calls mid-stream before the stream finishes on %s',
    async protocol => {
      const { executor, engine } = createWorkspaceFixture(protocol)
      let readStartedMidStream = false
      let releaseStreamTail!: () => void
      const streamTailGate = new Promise<void>(resolve => {
        releaseStreamTail = resolve
      })

      const originalDispatch = (engine as any).dispatchTool.bind(engine)
      const readSpy = vi.spyOn(engine as any, 'dispatchTool').mockImplementation(async (...args: any[]) => {
        if (args[0] === 'read_file') {
          readStartedMidStream = true
          releaseStreamTail()
        }
        return originalDispatch(...args)
      })

      let round = 0
      vi.spyOn(executor, 'streamMessage').mockImplementation(async (_url, _headers, _body, onLine) => {
        round += 1
        const emit = (payload: unknown) => onLine(`data: ${JSON.stringify(payload)}`)
        if (round === 1) {
          if (protocol === 'messages') {
            emit({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'tc-1', name: 'read_file', input: {} } })
            emit({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"path":"alpha.png"}' } })
            emit({ type: 'content_block_stop', index: 0 })
            await streamTailGate
            expect(readStartedMidStream).toBe(true)
            emit({ type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 12 } })
            emit({ type: 'message_stop' })
          } else if (protocol === 'responses') {
            emit({
              type: 'response.output_item.done',
              output_index: 0,
              item: { type: 'function_call', call_id: 'tc-1', name: 'read_file', arguments: '{"path":"alpha.png"}' },
            })
            await streamTailGate
            expect(readStartedMidStream).toBe(true)
            emit({
              type: 'response.completed',
              response: {
                output: [{ type: 'function_call', call_id: 'tc-1', name: 'read_file', arguments: '{"path":"alpha.png"}' }],
              },
            })
          } else {
            emit({
              choices: [{
                delta: {
                  tool_calls: [{ index: 0, id: 'tc-1', type: 'function', function: { name: 'read_file', arguments: '{"path":"alpha.png"}' } }],
                },
                finish_reason: null,
              }],
            })
            // Second tool call delta at index 1 closes index 0 mid-stream!
            emit({
              choices: [{
                delta: {
                  tool_calls: [{ index: 1, id: 'tc-2', type: 'function', function: { name: 'read_file', arguments: '{"path":"beta.png"}' } }],
                },
                finish_reason: null,
              }],
            })
            await streamTailGate
            expect(readStartedMidStream).toBe(true)
            emit({ choices: [{ delta: {}, finish_reason: 'tool_calls' }] })
            onLine('data: [DONE]')
          }
          return { success: true, data: '' }
        }

        if (protocol === 'messages') {
          emit({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })
          emit({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Read complete.' } })
          emit({ type: 'message_stop' })
        } else if (protocol === 'responses') {
          emit({
            type: 'response.completed',
            response: { output: [{ type: 'message', content: [{ type: 'output_text', text: 'Read complete.' }] }] },
          })
        } else {
          emit({ choices: [{ delta: { content: 'Read complete.' }, finish_reason: 'stop' }] })
          onLine('data: [DONE]')
        }
        return { success: true, data: '' }
      })

      const turns = await engine.run('Inspect alpha.png')
      expect(readStartedMidStream).toBe(true)
      // Must NOT re-execute the already-started speculative read after the stream ends
      expect(readSpy).toHaveBeenCalledTimes(protocol === 'chat/completions' ? 2 : 1)
      const toolResults = turns.flatMap(t => t.toolResults ?? [])
      expect(toolResults[0]?.output).toContain('Loaded image alpha.png')
    },
  )

  it('enforces a strict read-after-write barrier so reads after write_file wait for the write', async () => {
    const { root, executor, engine } = createWorkspaceFixture('messages')
    const executionOrder: string[] = []
    const origDispatch = (engine as any).dispatchTool.bind(engine)
    const origWrite = executor.writeFile.bind(executor)

    vi.spyOn(engine as any, 'dispatchTool').mockImplementation(async (name: string, args: Record<string, unknown>, ...rest: any[]) => {
      if (name === 'read_file') {
        executionOrder.push(`read:${String(args.path).includes('alpha') ? 'alpha' : 'beta'}`)
      }
      return origDispatch(name, args, ...rest)
    })
    vi.spyOn(executor, 'writeFile').mockImplementation(async (path, content, meta) => {
      executionOrder.push('write:gamma')
      return origWrite(path, content, meta)
    })

    let round = 0
    vi.spyOn(executor, 'streamMessage').mockImplementation(async (_url, _headers, _body, onLine) => {
      round += 1
      const emit = (payload: unknown) => onLine(`data: ${JSON.stringify(payload)}`)
      if (round === 1) {
        // 0: speculative read
        emit({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'c0', name: 'read_file', input: {} } })
        emit({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"path":"alpha.png"}' } })
        emit({ type: 'content_block_stop', index: 0 })
        await new Promise(r => setTimeout(r, 15))
        // Read #0 already ran mid-stream
        expect(executionOrder).toEqual(['read:alpha'])

        // 1: mutating write_file -> triggers barrier!
        emit({ type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'c1', name: 'write_file', input: {} } })
        emit({
          type: 'content_block_delta',
          index: 1,
          delta: {
            type: 'input_json_delta',
            partial_json: JSON.stringify({
              path: 'gamma.ts',
              content: 'export const gamma = 99\n',
            }),
          },
        })
        emit({ type: 'content_block_stop', index: 1 })

        // 2: read_file AFTER barrier -> MUST NOT execute mid-stream!
        emit({ type: 'content_block_start', index: 2, content_block: { type: 'tool_use', id: 'c2', name: 'read_file', input: {} } })
        emit({ type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '{"path":"beta.png"}' } })
        emit({ type: 'content_block_stop', index: 2 })
        await new Promise(r => setTimeout(r, 15))
        expect(executionOrder).toEqual(['read:alpha'])

        emit({ type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 30 } })
        emit({ type: 'message_stop' })
        return { success: true, data: '' }
      }
      emit({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })
      emit({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Updated and verified.' } })
      emit({ type: 'message_stop' })
      return { success: true, data: '' }
    })

    const turns = await engine.run('Read, patch, and re-read')
    expect(executionOrder).toEqual(['read:alpha', 'write:gamma', 'read:beta'])
    expect(readFileSync(join(root, 'gamma.ts'), 'utf8')).toBe('export const gamma = 99\n')

    const results = turns.flatMap(t => t.toolResults ?? [])
    expect(results.map(r => r.toolCallId)).toEqual(['c0', 'c1', 'c2'])
    expect(results[0]?.output).toContain('Loaded image alpha.png')
    expect(results[1]?.isError).toBe(false)
    expect(results[2]?.output).toContain('Loaded image beta.png')
  })

  it('caps concurrent mid-stream executions at maxParallelToolCalls and aborts cleanly on discard()', async () => {
    let active = 0
    let maxObservedActive = 0
    const abortedIds: string[] = []
    const gates: Array<() => void> = []

    const scheduler = new StreamingToolScheduler({
      maxParallelToolCalls: 2,
      resolveTool: name => getToolByName(name),
      canSpeculativelyExecute: () => true,
      executeSpeculative: (call, signal) =>
        new Promise((resolve, reject) => {
          active += 1
          maxObservedActive = Math.max(maxObservedActive, active)
          const onAbort = () => {
            active = Math.max(0, active - 1)
            abortedIds.push(call.id)
            reject(signal.reason ?? new Error('aborted'))
          }
          signal.addEventListener('abort', onAbort, { once: true })
          gates.push(() => {
            signal.removeEventListener('abort', onAbort)
            active = Math.max(0, active - 1)
            resolve({ toolCallId: call.id, name: call.name, output: `ok:${call.id}`, isError: false })
          })
        }),
    })

    for (let i = 0; i < 4; i += 1) {
      expect(
        scheduler.onToolCallReady({
          index: i,
          id: `read-${i}`,
          name: 'read_file',
          argumentsJson: JSON.stringify({ path: `file-${i}.png` }),
        }),
      ).toBe(true)
    }

    expect(maxObservedActive).toBe(2)
    expect(scheduler.getStats()).toMatchObject({ admittedCount: 4, inFlightCount: 2, hasSeenBarrier: false })

    // Complete one in-flight call; queued read-2 starts while max concurrency remains 2
    gates.shift()!()
    await new Promise(r => setTimeout(r, 10))
    expect(maxObservedActive).toBe(2)

    // Discard mid-stream (simulating stream error / fallback)
    scheduler.discard()
    expect(scheduler.discarded).toBe(true)
    expect(abortedIds).toEqual(['read-1', 'read-2'])

    // Also verify AgentEngine emits zero orphaned tool:call / tool:result events when stream fails mid-way
    const { executor, engine } = createWorkspaceFixture('messages')
    const observedEvents: AgentEventType['type'][] = []
    engine.subscribe(ev => observedEvents.push(ev.type))

    let speculativeSignal: AbortSignal | undefined
    vi.spyOn(engine as any, 'dispatchTool').mockImplementation((_name: string, _args: unknown, _id: string, signal?: AbortSignal) => {
      speculativeSignal = signal
      return new Promise(resolve => {
        signal?.addEventListener('abort', () => resolve({ isError: true, errorKind: 'abort', output: 'aborted' }), { once: true })
      })
    })
    vi.spyOn(executor, 'streamMessage').mockImplementation(async (_url, _headers, _body, onLine) => {
      onLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: ' orphan-1', name: 'read_file', input: {} } })}`)
      onLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"path":"alpha.png"}' } })}`)
      onLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`)
      await new Promise(r => setTimeout(r, 10))
      return { success: false, status: 500, error: 'upstream stream terminated abruptly' }
    })

    await expect(engine.run('Search files')).rejects.toThrow()
    expect(speculativeSignal?.aborted).toBe(true)
    expect(observedEvents).not.toContain('tool:call')
    expect(observedEvents).not.toContain('tool:result')
  })
})
