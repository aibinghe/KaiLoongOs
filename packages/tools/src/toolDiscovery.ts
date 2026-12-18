import type { ToolCall } from '@kailoongos/contracts/agentTypes'

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

/** Expand a model envelope only. Target lookup, authorization and effects belong to the normal tool lifecycle. */
export function decodeDeferredToolCall(call: ToolCall): ToolCall {
  if (call.name !== 'call_tool') return call
  const envelope = call.arguments
  if (!isPlainObject(envelope)) {
    throw new Error('call_tool arguments must be an object containing name and arguments')
  }
  const unexpected = Object.keys(envelope).find(key => key !== 'name' && key !== 'arguments')
  if (unexpected) throw new Error(`Unexpected call_tool parameter: ${unexpected}`)
  if (typeof envelope.name !== 'string' || !envelope.name.trim()) throw new Error('call_tool name must be a nonempty tool name')
  if (envelope.name !== envelope.name.trim()) throw new Error('call_tool name must match the exact tool name without surrounding whitespace')
  if (envelope.name === 'call_tool' || envelope.name === 'tool_search') throw new Error(`call_tool cannot invoke ${envelope.name}`)

  if (!Object.prototype.hasOwnProperty.call(envelope, 'arguments') || !isPlainObject(envelope.arguments)) {
    throw new Error('call_tool requires an arguments object, {} for no arguments')
  }

  return {
    ...call,
    name: envelope.name,
    arguments: { ...envelope.arguments },
    modelInvocation: call.modelInvocation ?? { name: call.name, arguments: { ...envelope } },
  }
}
