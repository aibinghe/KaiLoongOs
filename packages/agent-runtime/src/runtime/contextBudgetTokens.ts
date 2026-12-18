import { countContextTextTokens } from '@kailoongos/models/contextBudgetTokens'
import { MODEL_MESSAGE_TOKEN_OVERHEAD } from '@kailoongos/models/tokenCounter'

export { countContextTextTokens }

/** Fixed vision token budget per inline image payload (matches modelRequestBudget.ts). */
export const INLINE_IMAGE_ESTIMATED_TOKENS = 1_500

const DATA_URI_BASE64_RE = /^data:[^;]{1,80};base64,/i
const MIN_RAW_BASE64_FIELD_CHARS = 128
const MAX_SERIALIZED_BPE_CACHE_ENTRIES = 2_048
const MAX_CACHED_SERIALIZED_CHARS = 256 * 1024

interface MessageTokenMemoEntry {
  role: unknown
  content: string
  toolCallId: unknown
  name: unknown
  tokens: number
}

const SIMPLE_MESSAGE_KEYS = new Set([
  'role',
  'content',
  'tool_call_id',
  'name',
  'cache_control',
  'isSyntheticContext',
])

const messageObjectTokenMemo = new WeakMap<object, MessageTokenMemoEntry>()
const serializedTextBpeCache = new Map<string, number>()

function isSimpleStringMessage(message: Record<string, unknown>): message is Record<string, unknown> & { content: string } {
  if (typeof message.content !== 'string' || DATA_URI_BASE64_RE.test(message.content)) return false
  for (const key of Object.keys(message)) {
    if (!SIMPLE_MESSAGE_KEYS.has(key)) return false
  }
  return true
}

function getCachedSerializedBpe(serialized: string): number | undefined {
  const hit = serializedTextBpeCache.get(serialized)
  if (hit === undefined) return undefined
  // Refresh LRU order
  serializedTextBpeCache.delete(serialized)
  serializedTextBpeCache.set(serialized, hit)
  return hit
}

function setCachedSerializedBpe(serialized: string, tokens: number): void {
  if (serialized.length > MAX_CACHED_SERIALIZED_CHARS) return
  if (serializedTextBpeCache.has(serialized)) {
    serializedTextBpeCache.delete(serialized)
  } else if (serializedTextBpeCache.size >= MAX_SERIALIZED_BPE_CACHE_ENTRIES) {
    const oldestKey = serializedTextBpeCache.keys().next().value
    if (oldestKey !== undefined) serializedTextBpeCache.delete(oldestKey)
  }
  serializedTextBpeCache.set(serialized, tokens)
}

function sanitizeValueForTokenCounting(
  value: unknown,
  state: { imageCount: number },
  depth: number,
  visited: WeakSet<object>,
): unknown {
  if (value === null || value === undefined || depth > 24) return value
  if (typeof value === 'string') {
    if (DATA_URI_BASE64_RE.test(value)) {
      state.imageCount += 1
      return ''
    }
    return value
  }
  if (typeof value !== 'object') return value
  if (visited.has(value)) return undefined
  visited.add(value)

  try {
    if (Array.isArray(value)) {
      return value.map(item => sanitizeValueForTokenCounting(item, state, depth + 1, visited))
    }

    const record = value as Record<string, unknown>
    const blockType = typeof record.type === 'string' ? record.type.toLowerCase() : ''

    if (blockType === 'image' || blockType === 'image_url' || blockType === 'input_image') {
      state.imageCount += 1
      return { type: blockType }
    }

    if (
      blockType === 'base64'
      && typeof record.data === 'string'
      && record.data.length > MIN_RAW_BASE64_FIELD_CHARS
    ) {
      state.imageCount += 1
      return { type: 'base64' }
    }

    const sanitized: Record<string, unknown> = {}
    for (const [key, child] of Object.entries(record)) {
      if (key === 'cache_control' || key === 'isSyntheticContext' || child === undefined) continue
      if (key === 'base64' && typeof child === 'string' && child.length > MIN_RAW_BASE64_FIELD_CHARS) {
        state.imageCount += 1
        continue
      }
      sanitized[key] = sanitizeValueForTokenCounting(child, state, depth + 1, visited)
    }
    return sanitized
  } finally {
    visited.delete(value)
  }
}

/**
 * Return token costs for rendered messages in message order.
 * Inline base64 image payloads are stripped before BPE tokenization and billed
 * at a fixed per-image vision estimate so screenshots cannot inflate BPE counts.
 */
export async function countContextMessageTokens(
  messages: readonly Record<string, unknown>[],
  signal?: AbortSignal,
): Promise<number[]> {
  signal?.throwIfAborted()
  if (messages.length === 0) return []

  const results = new Array<number>(messages.length)
  const simpleFlags = new Array<boolean>(messages.length)
  const uncachedTexts: string[] = []
  const uncachedIndicesByText = new Map<string, number[]>()
  const mediaTokensPerMessage = new Array<number>(messages.length).fill(0)

  for (let index = 0; index < messages.length; index += 1) {
    const message = messages[index]!
    const isSimple = isSimpleStringMessage(message)
    simpleFlags[index] = isSimple
    if (isSimple) {
      const memo = messageObjectTokenMemo.get(message)
      if (
        memo
        && memo.role === message.role
        && memo.content === message.content
        && memo.toolCallId === message.tool_call_id
        && memo.name === message.name
      ) {
        results[index] = memo.tokens
        continue
      }
    }

    const state = { imageCount: 0 }
    const sanitized = sanitizeValueForTokenCounting(message, state, 0, new WeakSet())
    const serialized = JSON.stringify(sanitized) ?? ''
    const mediaTokens = state.imageCount * INLINE_IMAGE_ESTIMATED_TOKENS
    mediaTokensPerMessage[index] = mediaTokens

    const cachedBpe = getCachedSerializedBpe(serialized)
    if (cachedBpe !== undefined) {
      const total = cachedBpe + MODEL_MESSAGE_TOKEN_OVERHEAD + mediaTokens
      results[index] = total
      if (isSimple) {
        messageObjectTokenMemo.set(message, {
          role: message.role,
          content: message.content as string,
          toolCallId: message.tool_call_id,
          name: message.name,
          tokens: total,
        })
      }
      continue
    }

    const waiting = uncachedIndicesByText.get(serialized)
    if (waiting) {
      waiting.push(index)
    } else {
      uncachedTexts.push(serialized)
      uncachedIndicesByText.set(serialized, [index])
    }
  }

  if (uncachedTexts.length > 0) {
    const bpeCounts = await countContextTextTokens(uncachedTexts, signal)
    for (let uIdx = 0; uIdx < uncachedTexts.length; uIdx += 1) {
      const text = uncachedTexts[uIdx]!
      const bpeTokens = bpeCounts[uIdx]!
      setCachedSerializedBpe(text, bpeTokens)
      const msgIndices = uncachedIndicesByText.get(text)!
      for (const msgIdx of msgIndices) {
        const total = bpeTokens + MODEL_MESSAGE_TOKEN_OVERHEAD + mediaTokensPerMessage[msgIdx]!
        results[msgIdx] = total
        if (simpleFlags[msgIdx]) {
          const message = messages[msgIdx]!
          messageObjectTokenMemo.set(message, {
            role: message.role,
            content: message.content as string,
            toolCallId: message.tool_call_id,
            name: message.name,
            tokens: total,
          })
        }
      }
    }
  }

  return results
}
