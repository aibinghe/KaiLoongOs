import { describe, expect, it, vi } from 'vitest'
import { AnthropicStreamParser } from './anthropicStream'
import { completeModelExchange } from './completion'
import { extractStructuredReasoningDelta } from './messageTransforms'

function createParser() {
  const onTextDelta = vi.fn()
  const onReasoningDelta = vi.fn()
  const onToolCallDelta = vi.fn()
  const onToolCallReady = vi.fn()
  const onUsage = vi.fn()
  const parser = new AnthropicStreamParser({
    extractReasoningDelta: delta => {
      const value = delta as { type?: string; thinking?: string }
      return value?.type === 'thinking_delta' ? value.thinking || '' : ''
    },
    onTextDelta,
    onReasoningDelta,
    onToolCallDelta,
    onToolCallReady,
    onUsage,
  })
  return { parser, onTextDelta, onReasoningDelta, onToolCallDelta, onToolCallReady, onUsage }
}

describe('AnthropicStreamParser', () => {
  it('assembles text, reasoning, signatures, and tool arguments', () => {
    const { parser, onTextDelta, onReasoningDelta, onToolCallDelta } = createParser()

    parser.handleLine('event: content_block_start')
    parser.handleLine(`data: ${JSON.stringify({ index: 0, content_block: { type: 'thinking', thinking: '' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: 'plan' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'text', text: 'hello ' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: 'world' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 2, content_block: { type: 'tool_use', id: 'tool-1', name: 'read_file', input: {} } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '{"path":"a.ts"}' } })}`)

    expect(parser.snapshot()).toMatchObject({
      text: 'hello world',
      reasoning: 'plan',
      rawReasoningBlocks: [{ type: 'thinking', thinking: 'plan', signature: 'sig' }],
      toolCalls: [{ id: 'tool-1', name: 'read_file', argumentsJson: '{"path":"a.ts"}' }],
      receivedData: true,
    })
    expect(onTextDelta).toHaveBeenCalledTimes(2)
    expect(onReasoningDelta).toHaveBeenCalledWith('plan')
    expect(onToolCallDelta).toHaveBeenCalledWith({
      id: 'tool-1',
      name: 'read_file',
      argumentsJson: '{"path":"a.ts"}',
    })
  })

  it('tracks usage and output-limit termination', () => {
    const { parser, onUsage } = createParser()

    parser.handleLine(`data: ${JSON.stringify({ type: 'message_start', message: { usage: { input_tokens: 10, cache_read_input_tokens: 3, cache_creation_input_tokens: 2 } } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'max_tokens' }, usage: { output_tokens: 5 } })}`)

    expect(parser.snapshot()).toMatchObject({
      inputTokens: 10,
      outputTokens: 5,
      cacheReadTokens: 3,
      cacheCreationTokens: 2,
      sawTerminalEvent: true,
      interrupted: true,
    })
    expect(onUsage).toHaveBeenLastCalledWith({
      input: 15,
      output: 5,
      cached: 3,
      cacheWrite: 2,
      total: 20,
      source: 'provider',
    })
  })

  it('ignores malformed data while preserving stream receipt', () => {
    const { parser } = createParser()

    parser.handleLine('data: not-json')

    expect(parser.snapshot()).toMatchObject({ receivedData: true, text: '', reasoning: '' })
  })

  it('surfaces Anthropic stop_reason refusal as streamFailure when no content is emitted', () => {
    const { parser } = createParser()

    parser.handleLine(`data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_refused', usage: { input_tokens: 120, output_tokens: 0 } } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'refusal' }, usage: { output_tokens: 0 } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)

    expect(parser.snapshot()).toMatchObject({
      inputTokens: 120,
      outputTokens: 0,
      sawTerminalEvent: true,
      interrupted: true,
      streamFailure: 'Model refused or filtered the request (stop_reason: refusal)',
    })
  })

  it('emits onToolCallReady immediately on content_block_stop at most once in exact tool order', () => {
    const { parser, onToolCallReady } = createParser()

    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'text', text: 'Checking files...' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 1 })}`)
    expect(onToolCallReady).not.toHaveBeenCalled()

    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 2, content_block: { type: 'tool_use', id: 'toolu_a', name: 'read_file', input: {} } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '{"path":"a.ts"}' } })}`)
    expect(onToolCallReady).not.toHaveBeenCalled()

    // Mid-stream closure of tool 0 BEFORE tool 1 even finishes streaming
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 2 })}`)
    expect(onToolCallReady).toHaveBeenCalledTimes(1)
    expect(onToolCallReady).toHaveBeenLastCalledWith({
      index: 0,
      id: 'toolu_a',
      name: 'read_file',
      argumentsJson: '{"path":"a.ts"}',
    })

    // Zero-arg tool_use block (empty argumentsJson -> '{}')
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 3, content_block: { type: 'tool_use', id: 'toolu_b', name: 'git_status', input: {} } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 3 })}`)
    // Duplicate stop and terminal message_stop must not re-emit
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 3 })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 15 } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)

    expect(onToolCallReady).toHaveBeenCalledTimes(2)
    expect(onToolCallReady.mock.calls.map(c => c[0])).toEqual([
      { index: 0, id: 'toolu_a', name: 'read_file', argumentsJson: '{"path":"a.ts"}' },
      { index: 1, id: 'toolu_b', name: 'git_status', argumentsJson: '{}' },
    ])
  })

  it('preserves standalone whitespace reasoning chunks, concatenates multi-chunk signature_delta, and resets pendingSseEventType on [DONE]', () => {
    const parser = new AnthropicStreamParser({
      extractReasoningDelta: delta => extractStructuredReasoningDelta(delta, { allowTypedText: true }),
    })

    parser.handleLine('event: error')
    parser.handleLine('data: [DONE]')
    // Stale event: error must NOT poison the next valid JSON event
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: 'line1' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: '\n' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: '  ' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: 'line2' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_part_1_' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_part_2' } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 10 } })}`)
    parser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)

    const snap = parser.snapshot()
    expect(snap.streamFailure).toBe('')
    expect(snap.reasoning).toBe('line1\n  line2')
    expect(snap.rawReasoningBlocks).toEqual([
      { type: 'thinking', thinking: 'line1\n  line2', signature: 'sig_part_1_sig_part_2' },
    ])
  })

  it('upgrades zero message_start input_tokens on positive message_delta input_tokens and clamps negative/NaN usage safely', () => {
    const { parser, onUsage } = createParser()

    parser.handleLine(`data: ${JSON.stringify({
      type: 'message_start',
      message: { usage: { input_tokens: 0, output_tokens: 0, cache_read_input_tokens: -5 } },
    })}`)
    parser.handleLine(`data: ${JSON.stringify({
      type: 'message_delta',
      delta: { stop_reason: 'end_turn' },
      usage: { input_tokens: 340, output_tokens: 25, cache_read_input_tokens: Number.NaN, cache_creation_input_tokens: -10 },
    })}`)

    expect(parser.snapshot()).toMatchObject({
      inputTokens: 340,
      outputTokens: 25,
      cacheReadTokens: 0,
      cacheCreationTokens: 0,
    })
    expect(onUsage).toHaveBeenLastCalledWith({
      input: 340,
      output: 25,
      cached: 0,
      cacheWrite: 0,
      total: 365,
      source: 'provider',
    })
  })

  it('handles model_context_window_exceeded, pause_turn, refusal after partial text, and closed zero-arg {} tools on max_tokens', () => {
    // 1. model_context_window_exceeded
    const { parser: ctxParser, onToolCallReady: ctxReady } = createParser()
    ctxParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'toolu_trunc', name: 'write_file', input: {} } })}`)
    ctxParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"path":"x.ts"' } })}`)
    ctxParser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'model_context_window_exceeded' }, usage: { output_tokens: 50 } })}`)
    ctxParser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)
    expect(ctxReady).not.toHaveBeenCalled()
    expect(ctxParser.snapshot()).toMatchObject({
      interrupted: true,
      streamFailure: expect.stringContaining('context_length_exceeded'),
    })

    // 2. pause_turn
    const { parser: pauseParser } = createParser()
    pauseParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: 'Continuing...' } })}`)
    pauseParser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'pause_turn' }, usage: { output_tokens: 4 } })}`)
    pauseParser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)
    expect(pauseParser.snapshot()).toMatchObject({
      text: 'Continuing...',
      interrupted: true,
      streamFailure: '',
    })

    // 3. refusal even after partial text
    const { parser: refusalParser } = createParser()
    refusalParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: 'I cannot help with' } })}`)
    refusalParser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'refusal' }, usage: { output_tokens: 6 } })}`)
    refusalParser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)
    expect(refusalParser.snapshot()).toMatchObject({
      text: 'I cannot help with',
      interrupted: true,
      streamFailure: 'Model refused or filtered the request (stop_reason: refusal)',
    })

    // 4. Closed zero-arg tool call survives max_tokens while unclosed empty-arg tool goes to truncatedToolCalls
    const { parser: maxTokParser } = createParser()
    maxTokParser.handleLine(`data: ${JSON.stringify({ type: 'message_start', message: { usage: { input_tokens: 0, cache_read_input_tokens: 500, cache_creation_input_tokens: 20 } } })}`)
    maxTokParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'toolu_closed', name: 'git_status', input: {} } })}`)
    maxTokParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`)
    maxTokParser.handleLine(`data: ${JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'toolu_unclosed', name: 'read_file', input: {} } })}`)
    maxTokParser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'max_tokens' }, usage: { output_tokens: 0 } })}`)
    maxTokParser.handleLine(`data: ${JSON.stringify({ type: 'message_stop' })}`)

    const completion = completeModelExchange({
      request: { protocol: 'anthropic_messages', url: 'https://api.anthropic.com/v1/messages', headers: {}, body: {}, reasoning: null, prompt: { system: '', tools: [], messages: [] } },
      result: { success: true, data: '' },
      stream: maxTokParser.snapshot(),
      receivedStreamData: true,
      serializedBody: '{}',
      requestStartedAt: 1,
      responseReceivedAt: 2,
    })
    expect(completion.interrupted).toBe(true)
    expect(completion.reasoningTokenCount).toBe(0)
    expect(completion.shouldRecordUsage).toBe(true)
    expect(completion.tokens).toMatchObject({ input: 520, cached: 500, cacheWrite: 20 })
    expect(completion.toolCalls).toEqual([{ id: 'toolu_closed', name: 'git_status', arguments: {} }])
    expect(completion.truncatedToolCalls).toEqual([{ id: 'toolu_unclosed', name: 'read_file' }])
  })
})
