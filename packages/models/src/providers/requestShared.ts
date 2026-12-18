import type { ReasoningEffort } from '@kailoongos/contracts/agentTypes'
import type { APIConfig } from '@kailoongos/contracts/stateTypes'
import type { Result } from '@kailoongos/contracts/toolExecutor'
import { createFluxAgentRequestHeaders } from '../clientIdentity'
import { looksLikeDeepSeekModel, type ModelProtocol } from '../modelProtocol'
import { recordLearnedMaxOutputTokens } from '../modelRequestBudget'
import { inferProviderFromBaseUrl, inferVendorFromBaseUrl } from '../normalizeBaseUrl'
import { toolsToOpenAIFormat, externalToolSchema } from '../toolSchemas'
import { clampRejectedMaxTokens, downgradeReasoningEffort, extractUnsupportedRequestParam, isReasoningEffortValueError,
  removeAnthropicCompatibleRequestParam, removeOpenAICompatibleRequestParam } from '../requestCompatibility'
import type { ModelRequestInput, PreparedModelRequest } from './providerAdapter'

const downgradedRequestEfforts = new WeakMap<PreparedModelRequest, ReasoningEffort>()

export function consumeDowngradedReasoningEffort(request: PreparedModelRequest): ReasoningEffort | undefined {
  const effort = downgradedRequestEfforts.get(request)
  downgradedRequestEfforts.delete(request)
  return effort
}

export function requestHeaders(config: APIConfig, protocol: ModelProtocol, trace: Record<string, string> = {}, turn = true): Record<string, string> {
  const anthropic = protocol === 'anthropic_messages'
  const effectiveProvider = inferProviderFromBaseUrl(config.baseUrl, config.provider)
  const headers = createFluxAgentRequestHeaders({
    'Content-Type': 'application/json',
    ...(anthropic ? { 'x-api-key': config.apiKey, 'anthropic-version': '2023-06-01',
      ...(effectiveProvider === 'anthropic' ? {} : { Authorization: `Bearer ${config.apiKey}` }),
    } : { Authorization: `Bearer ${config.apiKey}` }),
    ...config.customHeaders,
    ...trace,
  })
  // Existing Messages turn routes did not include OpenRouter attribution; summaries did.
  if (effectiveProvider === 'openrouter' && (!anthropic || !turn)) {
    headers['HTTP-Referer'] = 'https://fluxagent.dev'
    headers['X-Title'] = 'KaiLoong Harness'
  }
  return headers
}

export function isFirstPartyOpenAIEndpoint(config: Pick<APIConfig, 'provider' | 'baseUrl'>): boolean {
  const effectiveProvider = inferProviderFromBaseUrl(config.baseUrl, config.provider)
  if (effectiveProvider !== 'openai') return false
  if (!config.baseUrl?.trim()) return true
  const vendor = inferVendorFromBaseUrl(config.baseUrl)
  return vendor === 'openai'
}

export function openAITools(input: ModelRequestInput): object[] {
  if (input.config.modelCapabilities?.tools === false) return []
  const effectiveProvider = inferProviderFromBaseUrl(input.config.baseUrl, input.config.provider)
  return [...toolsToOpenAIFormat(input.tools, effectiveProvider === 'openai' ? { strict: true } : undefined),
    ...input.externalTools.map(tool => ({ type: 'function', function: {
      name: tool.name, description: tool.description, parameters: externalToolSchema(tool),
    } }))]
}

export function usesDefaultToolChoice(config: APIConfig): boolean {
  const effectiveProvider = inferProviderFromBaseUrl(config.baseUrl, config.provider)
  return effectiveProvider === 'deepseek' || looksLikeDeepSeekModel(config.defaultModel)
}

export function usesPromptCacheKey(config: APIConfig): boolean {
  if (isFirstPartyOpenAIEndpoint(config)) return true
  const params = config.modelCapabilities?.supportedParameters
  if (!params?.length) return false
  return params.some(param => /^prompt_cache_(?:key|options|retention)$/i.test(param.trim()))
}

export function reviseRejectedRequest(request: PreparedModelRequest, result: Result<string>): string | undefined {
  const { protocol, body, headers } = request
  if (result.status !== 400 && result.status !== 422) return
  const clamped = clampRejectedMaxTokens(body, result.error)
  if (clamped) {
    if (clamped.kind === 'model_limit') {
      recordLearnedMaxOutputTokens(request.url, String(body.model || ''), clamped.to)
    }
    return `${protocol === 'openai_responses' ? 'Responses endpoint' : protocol === 'anthropic_messages' ? 'Messages endpoint' : 'Provider'} rejected ${clamped.field}=${clamped.from}; retrying with ${clamped.to}.`
  }
  if (result.status === 422 && protocol !== 'anthropic_messages') return
  if (isReasoningEffortValueError(result.error)) {
    const fallback = downgradeReasoningEffort(body)
    if (fallback) {
      downgradedRequestEfforts.set(request, fallback.to)
      const label = protocol === 'openai_responses'
        ? 'Responses endpoint'
        : protocol === 'anthropic_messages'
          ? 'Messages endpoint'
          : 'Provider'
      return `${label} rejected reasoning effort ${fallback.from}; retrying with ${fallback.to}.`
    }
  }
  const param = extractUnsupportedRequestParam(result.error)
  if (!param) return
  if (protocol === 'anthropic_messages') {
    if (removeAnthropicCompatibleRequestParam(body, headers, param)) return `Messages endpoint rejected "${param}"; retrying without that optional feature.`
  } else if (removeOpenAICompatibleRequestParam(body, param)) {
    return `${protocol === 'openai_responses' ? 'Responses endpoint' : 'Provider'} rejected "${param}"; retrying without that request parameter.`
  }
}
