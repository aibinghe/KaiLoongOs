import type { ModelCapabilities } from '@kailoongos/contracts/modelConfigTypes'

const NON_AGENT_TOKENS = new Set([
  'embed',
  'embedding',
  'embeddings',
  'tts',
  'whisper',
  'transcribe',
  'transcriber',
  'transcription',
  'moderation',
  'rerank',
  'reranker',
  'dall',
  'sora',
  'imagen',
  'image',
])

function extractBareSlug(rawModel?: string): string {
  const trimmed = String(rawModel || '').trim().toLowerCase()
  const slashIdx = trimmed.lastIndexOf('/')
  return slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed
}

export function stripCalendarDateStamps(slug: string): string {
  return slug
    // YYYY-MM-DD or YYYY.MM.DD or YYYY_MM_DD
    .replace(/(?:^|[-_.:])20\d{2}[-_.:](?:0[1-9]|1[0-2])[-_.:](?:0[1-9]|[12]\d|3[01])(?=$|[-_.:])/g, '')
    // Compact YYYYMMDD (e.g. -20250514)
    .replace(/(?:^|[-_.:])20\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?=$|[-_.:])/g, '')
    // YYYY-MM (e.g. -2025-05)
    .replace(/(?:^|[-_.:])20\d{2}[-_.:](?:0[1-9]|1[0-2])(?=$|[-_.:])/g, '')
    // Trailing MMDD calendar stamp (e.g. -0813, -0528, -0324)
    .replace(/[-_.:](?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$/g, '')
}

/**
 * Normalizes model IDs and human display names ("Claude Sonnet 4.6",
 * "anthropic/claude-sonnet-4.6-20260217", "[VIP] Claude-Sonnet-4-6-latest")
 * into a comparable canonical slug ("claude-sonnet-4-6").
 */
export function normalizeComparableModelSlug(rawModel?: string): string {
  const trimmed = String(rawModel || '').trim().toLowerCase()
  if (!trimmed) return ''
  const segment = trimmed.slice(trimmed.lastIndexOf('/') + 1)
  const untagged = segment
    .replace(/^(?:\[[^\]]+\]\s*)+/, '')
    .replace(/\s*\([^)]*\)\s*$/g, '')
    .trim()
  const hyphenated = untagged
    .replace(/[\s_]+/g, '-')
    .replace(/(\d)\.(\d)/g, '$1-$2')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
  return stripCalendarDateStamps(hyphenated.replace(/-latest$/i, ''))
}

export function isNonAgentUtility(model?: string): boolean {
  const slug = stripCalendarDateStamps(extractBareSlug(model))
  if (!slug) return false
  return slug.split(/[-_.:]+/).some(token => NON_AGENT_TOKENS.has(token))
}

/**
 * Wire-protocol helper for OpenAI Responses-preferred families (codex, o-series, gpt-5+).
 */
export function isModernOpenAIResponsesModel(model?: string): boolean {
  const slug = stripCalendarDateStamps(extractBareSlug(model))
  if (!slug) return false
  if (/(?:^|[-_.:])codex(?=$|[-_.:])/.test(slug)) return true
  if (/^o[1-9]\d*(?:$|[-_.:])/.test(slug)) return true
  if (/^gpt[-_.:]?([5-9]|\d{2,})(?:$|[-_.:a-z])/.test(slug)) return true
  return false
}

export function looksLikeClaudeModel(model?: string): boolean {
  return /(?:^|[\s/_.:-])claude(?:$|[\s/_.:-])/i.test(String(model || '').trim())
}

export function parseClaudeVersion(model?: string): { major: number; minor: number } | null {
  if (!looksLikeClaudeModel(model)) return null
  const slug = normalizeComparableModelSlug(model)
  if (!slug) return null
  // Tier-first (e.g. claude-sonnet-4, claude-sonnet-4-5, claude-opus-4-6, claude-opus-5-5)
  const tierFirst = /(?:^|-)claude-[a-z]+-(\d+)(?:-(\d+))?(?:$|-[a-z])/.exec(slug)
  if (tierFirst?.[1]) {
    const major = Number(tierFirst[1])
    const rawMinor = tierFirst[2] !== undefined ? Number(tierFirst[2]) : 0
    return { major, minor: rawMinor < 100 ? rawMinor : 0 }
  }
  // Version-first (e.g. claude-3-7-sonnet, claude-4-5-sonnet, claude-5)
  const versionFirst = /(?:^|-)claude-(\d+)(?:-(\d+))?(?:$|-[a-z])/.exec(slug)
  if (versionFirst?.[1]) {
    const major = Number(versionFirst[1])
    const rawMinor = versionFirst[2] !== undefined ? Number(versionFirst[2]) : 0
    return { major, minor: rawMinor < 100 ? rawMinor : 0 }
  }
  return null
}

/**
 * Pre-4.6 Claude models (`claude-3-7-*`, `claude-sonnet-4`, `claude-opus-4`,
 * `claude-*-4-1`, `claude-*-4-5`) require manual token-budget thinking
 * (`thinking: { type: 'enabled', budget_tokens }`) rather than `adaptive`.
 */
export function isClaudeLegacyBudgetModel(model?: string): boolean {
  const version = parseClaudeVersion(model)
  if (!version) return false
  return version.major < 4 || (version.major === 4 && version.minor < 6)
}

/**
 * Claude 4.6+ and Claude 5+ (`claude-*-4-6`, `claude-*-4.6`, `claude-*-4-7`, `claude-*-5*`)
 * support `thinking: { type: 'adaptive' }` + `output_config: { effort }`.
 */
export function isClaudeAdaptiveModel(model?: string): boolean {
  if (!looksLikeClaudeModel(model)) return false
  const version = parseClaudeVersion(model)
  if (!version) return true
  return version.major > 4 || (version.major === 4 && version.minor >= 6)
}

/**
 * On Anthropic Claude, `'xhigh'` effort is only supported on Claude 4.7+ and 5+;
 * Claude <= 4.6 supports `['low', 'medium', 'high', 'max']`.
 */
export function supportsClaudeXHighEffort(model?: string): boolean {
  if (!looksLikeClaudeModel(model)) return true
  const version = parseClaudeVersion(model)
  if (!version) return true
  return version.major > 4 || (version.major === 4 && version.minor >= 7)
}

/**
 * GPT-5.1+ and GPT-6+ support `text: { verbosity: 'low' }` by default on `/v1/responses`
 * (unlike o-series `o3`/`o4-mini` and base `gpt-5`).
 */
export function supportsOpenAIVerbosityByDefault(model?: string): boolean {
  const slug = stripCalendarDateStamps(extractBareSlug(model))
  if (!slug) return false
  const match = /^gpt[-_.:]?(\d+)(?:[-_.](\d+))?(?:$|[-_.:a-z])/.exec(slug)
  if (!match?.[1]) return false
  const major = Number(match[1])
  const minor = match[2] !== undefined ? Number(match[2]) : 0
  return major >= 6 || (major === 5 && minor >= 1)
}

export function looksLikeDeepSeekModel(model?: string): boolean {
  return /(?:^|[\s/_.:-])deepseek(?:$|[\s/_.:-])/i.test(String(model || '').trim())
}

export function looksLikeKimiModel(model?: string): boolean {
  return /(?:^|[\s/_.:-])(?:kimi|moonshot(?:ai)?)(?:$|[\s/_.:0-9-])/i.test(String(model || '').trim())
}

export function looksLikeGlmModel(model?: string): boolean {
  return /(?:^|[\s/_.:-])(?:glm|chatglm|zhipu(?:ai)?|zai)(?:$|[\s/_.:0-9-])/i.test(String(model || '').trim())
}

/**
 * Wire-protocol helper for DeepSeek reasoning/Pro models (`deepseek-reasoner`, `deepseek-r1`, `deepseek-*-pro`).
 */
export function isDeepSeekProFamily(model?: string): boolean {
  const normalized = String(model || '').trim()
  return /(?:^|[/_.:-])deepseek(?:[-_.:]?(?:v\d+(?:\.\d+)?[-_.:]?)?(?:pro|reasoner)|[-_.:]?r\d+)(?:$|[/_.:-])/i.test(normalized)
}

/**
 * Wire-protocol helper for DeepSeek Chat/Flash models (`deepseek-chat`, `deepseek-flash`).
 */
export function isDeepSeekFlashFamily(model?: string): boolean {
  const normalized = String(model || '').trim()
  return /(?:^|[/_.:-])deepseek(?:[-_.:]?(?:v\d+(?:\.\d+)?[-_.:]?)?(?:flash|chat))(?:$|[/_.:-])/i.test(normalized)
}

/**
 * Wire-protocol helper for DeepSeek Flash variants (excludes `deepseek-chat`).
 */
export function isDeepSeekFlashVariant(model?: string): boolean {
  return /(?:^|[/_.:-])deepseek[-_.:]?(?:v\d+(?:\.\d+)?[-_.:]?)?flash(?:$|[/_.:-])/i.test(String(model || '').trim())
}

export type OpenAICacheLifetimeMode = 'options_30m' | 'retention_24h' | 'none'

/**
 * Determines OpenAI prompt-cache lifetime wire format from explicit capabilities first,
 * falling back only to known OpenAI prompt-cache retention families.
 */
export function resolveOpenAICacheLifetimeMode(
  model?: string,
  capabilities?: ModelCapabilities,
): OpenAICacheLifetimeMode {
  const params = capabilities?.supportedParameters?.map(p => p.toLowerCase())
  if (params?.includes('prompt_cache_options')) return 'options_30m'
  if (params?.includes('prompt_cache_retention')) return 'retention_24h'

  const slug = stripCalendarDateStamps(extractBareSlug(model))
  if (!slug) return 'none'

  if (
    /^gpt-4\.1(?:$|[-_.:])/.test(slug)
    || /^gpt[-_.:]?([5-9]|\d{2,})(?:$|[-_.:a-z])/.test(slug)
  ) {
    return 'retention_24h'
  }

  return 'none'
}
