import { countContextTextTokens } from '@fluxos/models/contextBudgetTokens'
import { MODEL_MESSAGE_TOKEN_OVERHEAD } from '@fluxos/models/tokenCounter'

export { countContextTextTokens }

/** Fixed vision token budget per inline image payload (matches modelRequestBudget.ts). */
export const INLINE_IMAGE_ESTIMATED_TOKENS = 1_500

const DATA_URI_BASE64_RE = /^data:[^;]{1,80};base64,/i
const MIN_RAW_BASE64_FIELD_CHARS = 128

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
  const serialized: string[] = []
  const mediaTokensPerMessage: number[] = []
  for (const message of messages) {
    const state = { imageCount: 0 }
    const sanitized = sanitizeValueForTokenCounting(message, state, 0, new WeakSet())
    serialized.push(JSON.stringify(sanitized) ?? '')
    mediaTokensPerMessage.push(state.imageCount * INLINE_IMAGE_ESTIMATED_TOKENS)
  }
  const counts = await countContextTextTokens(serialized, signal)
  return counts.map((tokens, index) => tokens + MODEL_MESSAGE_TOKEN_OVERHEAD + mediaTokensPerMessage[index]!)
}
