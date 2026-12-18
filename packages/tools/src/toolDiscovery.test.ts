import { describe, expect, it } from 'vitest'
import type { ToolCall } from '@kailoongos/contracts/agentTypes'
import { decodeDeferredToolCall } from './toolDiscovery'
import { getAllTools, getResidentToolsForMode, getToolByName, getToolsForMode, isResidentToolName, validateToolArgs } from './toolRegistry'
import { toolsToAnthropicFormat, toolsToOpenAIFormat } from '../../models/src/toolSchemas'

const residentNames = [
  'call_tool',
  'edit_file',
  'read_file',
  'run_command',
  'tool_search',
  'write_file',
]
const wrapper = (args: unknown): ToolCall => ({ id: 'call-1', name: 'call_tool', arguments: args as Record<string, unknown> })

describe('resident request schemas', () => {
  it('keeps a deterministic UTF-16 sorted core and the full catalog available for lookup', () => {
    expect(getResidentToolsForMode('vibe').map(tool => tool.name)).toEqual(residentNames)
    expect(getAllTools().filter(tool => tool.access.exposure === 'resident').map(tool => tool.name).sort()).toEqual(residentNames)
    for (const tool of getAllTools()) expect(isResidentToolName(tool.name)).toBe(tool.access.exposure === 'resident')
    expect(isResidentToolName('terminal')).toBe(false)
    expect(isResidentToolName('future_tool')).toBe(false)
    expect(getToolByName('terminal')?.access.exposure).toBe('deferred')
    expect(getToolByName('web')?.access.exposure).toBe('deferred')
    expect(getToolByName('read_file')?.access.exposure).toBe('resident')
    expect(getToolByName('edit_file')?.access.exposure).toBe('resident')
    expect(getToolByName('git_commit')).toBeUndefined()
    expect(getToolsForMode('vibe').some(tool => tool.name === 'agent')).toBe(true)
  })

  it('supports disabledTools filtering and preserves tool concurrency metadata', () => {
    const vibe = getResidentToolsForMode('vibe')
    expect(getToolByName('read_file')?.isConcurrencySafe).toBe(true)
    expect(getToolByName('web')?.isConcurrencySafe).toBe(true)
    const terminal = getToolByName('terminal')
    expect(terminal?.parameters.map(p => p.name)).toContain('tail_lines')
    expect(terminal?.isConcurrencySafeFor?.({ action: 'read', terminal_id: 'term_1' })).toBe(true)
    expect(terminal?.isConcurrencySafeFor?.({ action: 'read', terminal_id: 'term_1', chars: '' })).toBe(true)
    expect(terminal?.isConcurrencySafeFor?.({ action: 'read', terminal_id: 'term_1', chars: 'y\n' })).toBe(false)
    expect(terminal?.isConcurrencySafeFor?.({ action: 'list' })).toBe(true)

    expect(getResidentToolsForMode('vibe', { disabledTools: ['write_file', 'web'] })).toEqual(
      vibe.filter(tool => tool.name !== 'write_file'),
    )
  })

  it.each([
    ['OpenAI non-strict', (tools: ReturnType<typeof getAllTools>) => toolsToOpenAIFormat(tools, { strict: false })],
    ['OpenAI strict', (tools: ReturnType<typeof getAllTools>) => toolsToOpenAIFormat(tools, { strict: true })],
    ['Anthropic', toolsToAnthropicFormat],
  ] as const)('reduces %s serialized schema bytes by well over half vs full catalog', (_name, convert) => {
    const full = Buffer.byteLength(JSON.stringify(convert(getAllTools())))
    const resident = Buffer.byteLength(JSON.stringify(convert(getResidentToolsForMode('vibe'))))
    expect(resident).toBeLessThan(full / 2)
  })

  it('requires a focused search and bounds its schema count', () => {
    expect(getToolByName('tool_search')?.parameters.find(parameter => parameter.name === 'limit')?.default).toBe(5)
    expect(validateToolArgs('tool_search', { query: 'git commit' }).valid).toBe(true)
    for (const query of ['', '  ', '\n']) expect(validateToolArgs('tool_search', { query }).valid).toBe(false)
    for (const limit of [0, 9, 1.5, NaN]) expect(validateToolArgs('tool_search', { query: 'git', limit }).valid).toBe(false)
    for (const limit of [1, 5, 8]) expect(validateToolArgs('tool_search', { query: 'git', limit }).valid).toBe(true)
  })
})

describe('deferred invocation decoding', () => {
  it('unwraps structured arguments and preserves operation identity', () => {
    const objectCall = wrapper({ name: 'git_commit', arguments: { message: 'fix', paths: ['a.ts'] } })
    objectCall.operationIdentity = { sessionId: 'session', turnId: 'turn', callId: objectCall.id }
    const decodedObject = decodeDeferredToolCall(objectCall)
    expect(decodedObject).toEqual({
      ...objectCall,
      name: 'git_commit',
      arguments: { message: 'fix', paths: ['a.ts'] },
      modelInvocation: { name: 'call_tool', arguments: objectCall.arguments },
    })
    expect(validateToolArgs('call_tool', objectCall.arguments).valid).toBe(true)

    expect(decodedObject.operationIdentity).toBe(objectCall.operationIdentity)
  })

  it('does not authorize unknown names or validate a target schema', () => {
    const decoded = decodeDeferredToolCall(wrapper({ name: 'catalog__future', arguments: { unexpected: true } }))
    expect(decoded.name).toBe('catalog__future')
    expect(decoded.arguments).toEqual({ unexpected: true })
    const direct: ToolCall = { id: 'direct', name: 'read_file', arguments: { path: 'a' } }
    expect(decodeDeferredToolCall(direct)).toBe(direct)
    expect(decodeDeferredToolCall(decoded)).toBe(decoded)
  })

  it('retains already captured wire metadata', () => {
    const call = wrapper({ name: 'git_status', arguments: {} })
    call.modelInvocation = { name: 'call_tool', arguments: { name: 'git_status', arguments: {} } }
    expect(decodeDeferredToolCall(call).modelInvocation).toBe(call.modelInvocation)
  })

  it.each([
    null, [], {}, { name: 'memory' }, { name: 'memory', arguments: {}, arguments_json: '{}' }, { name: '', arguments: {} }, { name: ' ', arguments: {} },
    { name: ' git_status ', arguments: {} }, { name: 1, arguments: {} },
    { name: 'call_tool', arguments: {} }, { name: 'tool_search', arguments: {} },
    { name: 'git_status', arguments: {}, extra: true },
    { name: 'git_status', arguments: null }, { name: 'git_status', arguments: [] }, { name: 'git_status', arguments: 'text' },
    { name: 'git_status', arguments_json: {} }, { name: 'git_status', arguments_json: '' },
    ...['{', 'null', '[]', '1', 'true', '"text"'].map(arguments_json => ({ name: 'git_status', arguments_json })),
  ])('rejects malformed or nested envelopes without mutation: %j', args => {
    const call = wrapper(args)
    expect(() => decodeDeferredToolCall(call)).toThrow('call_tool')
    expect(call.arguments).toBe(args)
    if (args && typeof args === 'object' && !Array.isArray(args)) expect(validateToolArgs('call_tool', args).valid).toBe(false)
  })
})
