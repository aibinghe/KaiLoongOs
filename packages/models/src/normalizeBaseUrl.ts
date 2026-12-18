import type { FluxAgentProvider } from '@kailoongos/contracts/modelConfigTypes'

/**
 * Normalize an OpenAI-compatible base URL.
 *
 * Many users paste URLs like `https://api.example.com` or
 * `https://api.example.com/` without the `/v1` suffix. This function
 * ensures the URL ends with `/v1` so callers can simply append
 * `/models`, `/chat/completions`, etc.
 *
 * Rules:
 * - Strips trailing slash
 * - If the path already contains a version segment (e.g. `/v1`, `/v2`),
 *   leaves it as-is
 * - Otherwise appends `/v1`
 *
 * Examples:
 *   https://api.example.com       → https://api.example.com/v1
 *   https://api.example.com/      → https://api.example.com/v1
 *   https://api.openai.com/v1     → https://api.openai.com/v1
 *   https://proxy.com/api/v1      → https://proxy.com/api/v1
 *   https://proxy.com/custom-path → https://proxy.com/custom-path/v1
 */
export function normalizeBaseUrl(url: string): string {
  // Strip trailing slashes
  const cleaned = url.trim().replace(/\/+$/, '')

  // Normalize /v1/anthropic → /anthropic/v1 for Anthropic-compatible gateways (e.g. DeepSeek)
  if (/\/v\d+\/anthropic$/i.test(cleaned)) {
    return `${cleaned.replace(/\/v\d+\/anthropic$/i, '')}/anthropic/v1`
  }

  // Normalize bare .../anthropic → .../anthropic/v1
  if (/\/anthropic$/i.test(cleaned)) {
    return `${cleaned}/v1`
  }

  // Extract pathname (without matching hostnames like v1.example.com) to check
  // whether the URL already contains a version segment such as /v1, /v2, /v1beta, /v1alpha.
  let pathname = cleaned
  const schemeIdx = cleaned.indexOf('://')
  if (schemeIdx >= 0) {
    const slashIdx = cleaned.indexOf('/', schemeIdx + 3)
    pathname = slashIdx >= 0 ? cleaned.slice(slashIdx) : ''
  }
  if (/\/v\d+(?:alpha\d*|beta\d*)?(?:\/|$)/i.test(pathname)) {
    return cleaned
  }

  // Otherwise, append /v1
  return `${cleaned}/v1`
}

/**
 * Returns true when baseUrl explicitly targets an `/anthropic` compatible route
 * (e.g. `https://api.deepseek.com/anthropic` or `https://gateway.example.com/anthropic/v1`).
 */
export function isAnthropicEndpointUrl(baseUrl?: string): boolean {
  if (!baseUrl?.trim()) return false
  try {
    const parsed = new URL(baseUrl.trim())
    return /(?:^|\/)anthropic(?:\/|$)/i.test(parsed.pathname)
  } catch {
    return /(?:^|\/)anthropic(?:\/|$)/i.test(baseUrl.trim())
  }
}

export type InferredModelVendor =
  | FluxAgentProvider
  | 'google'
  | 'xai'
  | 'groq'
  | 'mistral'
  | 'dashscope'

const FIRST_PARTY_VENDOR_HOSTS: ReadonlyMap<string, InferredModelVendor> = new Map([
  ['api.deepseek.com', 'deepseek'],
  ['api.openai.com', 'openai'],
  ['api.anthropic.com', 'anthropic'],
  ['openrouter.ai', 'openrouter'],
  ['api.moonshot.cn', 'kimi'],
  ['api.moonshot.ai', 'kimi'],
  ['api.kimi.com', 'kimi'],
  ['open.bigmodel.cn', 'glm'],
  ['api.z.ai', 'glm'],
  ['generativelanguage.googleapis.com', 'google'],
  ['aiplatform.googleapis.com', 'google'],
  ['api.x.ai', 'xai'],
  ['api.groq.com', 'groq'],
  ['api.mistral.ai', 'mistral'],
  ['dashscope.aliyuncs.com', 'dashscope'],
  ['dashscope-intl.aliyuncs.com', 'dashscope'],
  ['dashscope-us.aliyuncs.com', 'dashscope'],
])

const FLUX_PROVIDER_SET: ReadonlySet<string> = new Set([
  'openai',
  'anthropic',
  'deepseek',
  'kimi',
  'glm',
  'openrouter',
  'custom',
])

export function inferVendorFromBaseUrl(baseUrl?: string): InferredModelVendor | null {
  if (!baseUrl?.trim()) return null
  let host = ''
  try {
    host = new URL(baseUrl.trim()).hostname.toLowerCase()
  } catch {
    return null
  }
  const exact = FIRST_PARTY_VENDOR_HOSTS.get(host)
  if (exact) return exact
  if (host.endsWith('.openai.com')) return 'openai'
  if (host.endsWith('.anthropic.com')) return 'anthropic'
  if (host.endsWith('.deepseek.com')) return 'deepseek'
  if (host.endsWith('.openrouter.ai')) return 'openrouter'
  if (host.endsWith('.moonshot.cn') || host.endsWith('.moonshot.ai') || host.endsWith('.kimi.com')) return 'kimi'
  if (host.endsWith('.bigmodel.cn') || host.endsWith('.z.ai')) return 'glm'
  if (host.endsWith('.googleapis.com') && (host.includes('generativelanguage') || host.includes('aiplatform'))) return 'google'
  if (host.endsWith('.x.ai')) return 'xai'
  if (host.endsWith('.groq.com')) return 'groq'
  if (host.endsWith('.mistral.ai')) return 'mistral'
  if (host.endsWith('.dashscope.aliyuncs.com')) return 'dashscope'
  return null
}

/**
 * Infer a known first-party provider identifier from an explicit API URL host.
 * Known third-party OpenAI-compatible hosts (Google/Gemini, xAI, Groq, Mistral, DashScope)
 * resolve to `'custom'` so OpenAI/Anthropic first-party-only wire flags are not leaked.
 */
export function inferProviderFromBaseUrl(
  baseUrl: string,
  fallback: FluxAgentProvider = 'custom',
): FluxAgentProvider {
  const vendor = inferVendorFromBaseUrl(baseUrl)
  if (!vendor) return fallback
  if (FLUX_PROVIDER_SET.has(vendor)) return vendor as FluxAgentProvider
  return 'custom'
}
