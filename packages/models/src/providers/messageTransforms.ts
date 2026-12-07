export type AnthropicCacheControl = { type: 'ephemeral'; ttl?: '1h' }

export function withAnthropicMessageCacheControl(
  messages: Array<Record<string, unknown>>,
  cacheControl: AnthropicCacheControl = { type: 'ephemeral' },
): Array<Record<string, unknown>> {
  return withRecentMessageCacheControl(messages, 2, cacheControl)
}

export function withOpenRouterCacheControl(messages: Array<Record<string, unknown>>): Array<Record<string, unknown>> {
  const withSystemCache = messages.map((message, index) => {
    if (index !== 0 || message.role !== 'system' || typeof message.content !== 'string' || message.content.length === 0) {
      return message
    }
    return {
      ...message,
      content: [{
        type: 'text',
        text: message.content,
        cache_control: { type: 'ephemeral' },
      }],
    }
  })
  return withLastMessageCacheControl(withSystemCache)
}

export function withLastMessageCacheControl(messages: Array<Record<string, unknown>>): Array<Record<string, unknown>> {
  return withRecentMessageCacheControl(messages, 1)
}

export function withRecentMessageCacheControl(
  messages: Array<Record<string, unknown>>,
  maxMessages: number,
  cacheControl: AnthropicCacheControl = { type: 'ephemeral' },
): Array<Record<string, unknown>> {
  const result: Array<Record<string, unknown>> = messages.map(message => ({
    ...message,
    content: Array.isArray(message.content) ? [...message.content] : message.content,
  }))

  let marked = 0
  for (let i = result.length - 1; i >= 0; i--) {
    if (result[i].role === 'system') continue
    const next = addCacheControlToMessage(result[i], cacheControl)
    if (next === result[i]) continue
    result[i] = next
    marked += 1
    if (marked >= maxMessages) break
  }

  return result
}

export function addCacheControlToMessage(
  message: Record<string, unknown>,
  cacheControl: AnthropicCacheControl = { type: 'ephemeral' },
): Record<string, unknown> {
  const marker: AnthropicCacheControl = { ...cacheControl }
  const content = message.content

  if (typeof content === 'string') {
    if (content.length === 0) return message
    return {
      ...message,
      content: [{
        type: 'text',
        text: content,
        cache_control: marker,
      }],
    }
  }

  if (Array.isArray(content)) {
    const blocks = content.map(block => (
      block && typeof block === 'object'
        ? { ...(block as Record<string, unknown>) }
        : block
    ))

    for (let i = blocks.length - 1; i >= 0; i--) {
      const block = blocks[i]
      if (!block || typeof block !== 'object') continue
      const record = block as Record<string, unknown>
      const type = record.type
      if (type === 'thinking' || type === 'redacted_thinking') {
        continue
      }
      if (type === 'text' && (typeof record.text !== 'string' || record.text.length === 0)) {
        continue
      }
      blocks[i] = {
        ...record,
        cache_control: marker,
      }
      return {
        ...message,
        content: blocks,
      }
    }
  }

  return message
}

export function extractStructuredReasoningDelta(delta: unknown, options?: { allowTypedText?: boolean }): string {
  if (!delta || typeof delta !== 'object') return ''
  const value = delta as Record<string, unknown>
  const candidates = [
    value.reasoning_content,
    value.reasoning,
    value.reasoning_text,
    value.thinking,
    value.thought,
  ]

  if (options?.allowTypedText && typeof value.type === 'string' && /reason|think|thought|analysis/i.test(value.type)) {
    candidates.push(value.text)
  }

  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.length > 0) {
      return candidate
    }
  }
  return ''
}

