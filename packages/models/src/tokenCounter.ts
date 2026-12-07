import { getEncoding, type Tiktoken, type TiktokenEncoding } from 'js-tiktoken'
import { createHash } from 'node:crypto'

export type TokenCountSource = 'provider' | 'tokenizer' | 'unavailable'

export interface TokenCountResult {
  tokens: number
  source: TokenCountSource
  tokenizer?: string
  reason?: string
}

interface CountOptions {
  provider?: string
  model?: string
}

// No model-name knowledge in the kernel: one generic encoding counts every
// model; exact counts come from provider usage.
const TOKENIZER_ENCODING: TiktokenEncoding = 'o200k_base'
const encoderCache = new Map<TiktokenEncoding, Tiktoken>()
const MAX_CACHED_COUNTS = 4096
const MAX_INLINE_CACHE_KEY = 1024
export const MODEL_MESSAGE_TOKEN_OVERHEAD = 4
export const INLINE_VISION_IMAGE_TOKENS = 1_500
const DATA_URI_GLOBAL_RE = /data:[^;,"'\s]{1,80};base64,[A-Za-z0-9+/=]{256,}/gi
const ANTHROPIC_BASE64_JSON_RE = /("type"\s*:\s*"base64"[^}]{0,120}?"data"\s*:\s*")[A-Za-z0-9+/=]{256,}(")/gi
const DATA_URI_PREFIX_RE = /^data:[^;]{1,80};base64,/i
const tokenCounts = new Map<string, number>()

interface MemoizedObjectTokenEntry {
  contentRef: unknown
  contentLength: number
  toolCallsRef: unknown
  tokens: number
}

const objectTokenMemo = new WeakMap<object, MemoizedObjectTokenEntry>()

function snapshotObjectGuard(record: Record<string, unknown>): Omit<MemoizedObjectTokenEntry, 'tokens'> {
  const content = record.content
  return {
    contentRef: content,
    contentLength: Array.isArray(content) ? content.length : (typeof content === 'string' ? content.length : -1),
    toolCallsRef: record.tool_calls,
  }
}

export function getMemoizedMessageTokens(message: Record<string, unknown>): number | undefined {
  const cached = objectTokenMemo.get(message)
  if (!cached) return undefined
  const guard = snapshotObjectGuard(message)
  if (
    cached.contentRef !== guard.contentRef
    || cached.contentLength !== guard.contentLength
    || cached.toolCallsRef !== guard.toolCallsRef
  ) {
    return undefined
  }
  return cached.tokens
}

export function setMemoizedMessageTokens(message: Record<string, unknown>, tokens: number): void {
  const guard = snapshotObjectGuard(message)
  objectTokenMemo.set(message, { ...guard, tokens })
}

export function stripInlineBase64ImagesFromText(raw: string): { sanitizedText: string; mediaTokens: number } {
  if (raw.length <= 256 || (!raw.includes(';base64,') && !(raw.includes('"base64"') && raw.includes('"data"')))) {
    return { sanitizedText: raw, mediaTokens: 0 }
  }
  let mediaTokens = 0
  let sanitized = raw
  if (sanitized.includes(';base64,')) {
    sanitized = sanitized.replace(DATA_URI_GLOBAL_RE, () => {
      mediaTokens += INLINE_VISION_IMAGE_TOKENS
      return '[inline_image]'
    })
  }
  if (sanitized.includes('"base64"') && sanitized.includes('"data"')) {
    sanitized = sanitized.replace(ANTHROPIC_BASE64_JSON_RE, (_match, prefix: string, suffix: string) => {
      mediaTokens += INLINE_VISION_IMAGE_TOKENS
      return `${prefix}[inline_image]${suffix}`
    })
  }
  return { sanitizedText: sanitized, mediaTokens }
}

function containsInlineVisionPayload(value: unknown, depth = 0): boolean {
  if (!value || depth > 20) return false
  if (typeof value === 'string') {
    return value.length > 256 && (DATA_URI_PREFIX_RE.test(value) || value.includes(';base64,'))
  }
  if (typeof value !== 'object') return false
  if (Array.isArray(value)) {
    return value.some(entry => containsInlineVisionPayload(entry, depth + 1))
  }
  const record = value as Record<string, unknown>
  const type = typeof record.type === 'string' ? record.type.toLowerCase() : ''
  if (type === 'image' || type === 'image_url' || type === 'input_image') return true
  if (type === 'base64' && typeof record.data === 'string' && record.data.length > 256) return true
  for (const child of Object.values(record)) {
    if (containsInlineVisionPayload(child, depth + 1)) return true
  }
  return false
}

export function prepareValueForTokenCounting(value: unknown): { sanitizedText: string; mediaTokens: number } {
  if (typeof value === 'string') {
    return stripInlineBase64ImagesFromText(value)
  }
  if (!value || typeof value !== 'object') {
    return { sanitizedText: JSON.stringify(value ?? ''), mediaTokens: 0 }
  }
  if (!containsInlineVisionPayload(value)) {
    return { sanitizedText: JSON.stringify(value) ?? '', mediaTokens: 0 }
  }
  let mediaTokens = 0
  const sanitizeNode = (node: unknown, depth: number): unknown => {
    if (node === null || node === undefined || depth > 20) return node
    if (typeof node === 'string') {
      if (node.length > 256 && DATA_URI_PREFIX_RE.test(node)) {
        mediaTokens += INLINE_VISION_IMAGE_TOKENS
        return '[inline_image]'
      }
      if (node.length > 256 && node.includes(';base64,')) {
        const stripped = stripInlineBase64ImagesFromText(node)
        mediaTokens += stripped.mediaTokens
        return stripped.sanitizedText
      }
      return node
    }
    if (typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(item => sanitizeNode(item, depth + 1))
    const record = node as Record<string, unknown>
    const type = typeof record.type === 'string' ? record.type.toLowerCase() : ''
    if (type === 'image' || type === 'image_url' || type === 'input_image') {
      mediaTokens += INLINE_VISION_IMAGE_TOKENS
      return { type: record.type }
    }
    if (type === 'base64' && typeof record.data === 'string' && record.data.length > 256) {
      mediaTokens += INLINE_VISION_IMAGE_TOKENS
      return { type: 'base64' }
    }
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(record)) {
      out[k] = sanitizeNode(v, depth + 1)
    }
    return out
  }
  const cleaned = sanitizeNode(value, 0)
  return { sanitizedText: JSON.stringify(cleaned) ?? '', mediaTokens }
}

function getEncoder(name: TiktokenEncoding): Tiktoken {
  const cached = encoderCache.get(name)
  if (cached) return cached
  const encoder = getEncoding(name)
  encoderCache.set(name, encoder)
  return encoder
}

export function countTextTokens(text: string, options: CountOptions = {}): TokenCountResult {
  void options
  const { sanitizedText: input, mediaTokens } = stripInlineBase64ImagesFromText(text || '')
  // Long tool outputs are revisited each round. Keep the cache bounded without
  // making a long history evict all of its own previously encoded messages.
  const key = input.length <= MAX_INLINE_CACHE_KEY
    ? `s:${input}`
    : `h:${input.length}:${createHash('sha256').update(input, 'utf16le').digest('base64')}`
  let tokens = tokenCounts.get(key)
  if (tokens !== undefined) {
    tokenCounts.delete(key)
  } else {
    tokens = getEncoder(TOKENIZER_ENCODING).encode(input).length
    if (tokenCounts.size >= MAX_CACHED_COUNTS) tokenCounts.delete(tokenCounts.keys().next().value!)
  }
  tokenCounts.set(key, tokens)
  return {
    tokens: tokens + mediaTokens,
    source: 'tokenizer',
    tokenizer: TOKENIZER_ENCODING,
  }
}

export function countValueTokens(value: unknown, options: CountOptions = {}): TokenCountResult {
  if (typeof value === 'string') return countTextTokens(value, options)
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const record = value as Record<string, unknown>
    const memoized = getMemoizedMessageTokens(record)
    if (memoized !== undefined) {
      return { tokens: memoized, source: 'tokenizer', tokenizer: TOKENIZER_ENCODING }
    }
    const { sanitizedText, mediaTokens } = prepareValueForTokenCounting(record)
    const counted = countTextTokens(sanitizedText, options)
    if (counted.source !== 'unavailable') {
      const total = counted.tokens + mediaTokens
      setMemoizedMessageTokens(record, total)
      return { ...counted, tokens: total }
    }
    return counted
  }
  const { sanitizedText, mediaTokens } = prepareValueForTokenCounting(value)
  const counted = countTextTokens(sanitizedText, options)
  if (counted.source === 'unavailable') return counted
  return { ...counted, tokens: counted.tokens + mediaTokens }
}

export function countMessagesTokens(messages: Array<Record<string, unknown>>, options: CountOptions = {}): TokenCountResult {
  let total = 0
  for (const message of messages) {
    const count = countValueTokens(message, options)
    if (count.source === 'unavailable') return count
    total += count.tokens + MODEL_MESSAGE_TOKEN_OVERHEAD
  }
  return { tokens: total, source: 'tokenizer', tokenizer: TOKENIZER_ENCODING }
}

export function countTurnishTokens(value: unknown, options: CountOptions = {}): TokenCountResult {
  return countValueTokens(value, options)
}

/**
 * Fast O(N) character-class-calibrated token estimator for synchronous guardrails
 * before provider usage arrives. Accounts for CJK ideographs (~0.68 tok/char),
 * JSON/code punctuation density (~0.46 tok/char), and ASCII prose (~0.27 tok/char).
 */
export function estimateFastTextTokens(text: string): number {
  if (!text) return 0
  let cjkChars = 0
  let structuralChars = 0
  let asciiChars = 0
  let otherChars = 0
  const len = text.length
  // Sample stride on massive >256KB blobs so synchronous checks stay < 0.5ms
  const stride = len > 262_144 ? Math.ceil(len / 131_072) : 1
  for (let i = 0; i < len; i += stride) {
    const code = text.charCodeAt(i)
    if (
      (code >= 0x3400 && code <= 0x9fff)
      || (code >= 0xf900 && code <= 0xfaff)
      || (code >= 0x3000 && code <= 0x30ff)
      || (code >= 0xac00 && code <= 0xd7af)
    ) {
      cjkChars += 1
    } else if (
      code === 0x7b || code === 0x7d || code === 0x5b || code === 0x5d
      || code === 0x3a || code === 0x2c || code === 0x22 || code === 0x3b
      || code === 0x3c || code === 0x3e || code === 0x2f || code === 0x5c
    ) {
      structuralChars += 1
    } else if (code < 0x80) {
      asciiChars += 1
    } else {
      otherChars += 1
    }
  }
  const weighted = (cjkChars * 0.72 + structuralChars * 0.48 + asciiChars * 0.27 + otherChars * 0.55) * stride
  return Math.max(1, Math.ceil(weighted))
}
