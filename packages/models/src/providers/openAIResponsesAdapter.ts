import { supportsOpenAIVerbosityByDefault } from '../modelFamily'
import { buildModelProtocolUrl, looksLikeResponsesPreferredModel, toResponsesInput, toResponsesTools } from '../modelProtocol'
import { normalizeOpenAIToolMessages } from '../modelMessages'
import { resolveNativeReasoningRequest } from '../modelRegistry'
import { combineMaxOutputTokens, estimateRequestInputTokens, getLearnedMaxOutputTokens, resolveRequestMaxTokens } from '../modelRequestBudget'
import { inferProviderFromBaseUrl } from '../normalizeBaseUrl'
import { isReasoningSamplingActive, setOpenAIPromptCacheLifetime, shouldOmitSamplingTemperature, supportsSamplingTemperature } from '../requestCompatibility'
import { completeModelExchange } from './completion'
import { prepareSummary, readSummary } from './summary'
import { isFirstPartyOpenAIEndpoint, requestHeaders, openAITools, usesDefaultToolChoice, usesPromptCacheKey, reviseRejectedRequest } from './requestShared'
import type { ModelProviderAdapter, ModelRequestInput, PreparedModelRequest } from './providerAdapter'
import { OpenAIResponsesStreamParser } from './openAIResponsesStream'
import { stripSystemStaticBoundary } from './systemPromptBoundary'

function prepare(input: ModelRequestInput): PreparedModelRequest {
  const { config, model, settings, messages } = input
  const protocol = 'openai_responses'
  const effectiveProvider = inferProviderFromBaseUrl(config.baseUrl, config.provider)
  const effectiveConfig = { ...config, provider: effectiveProvider }
  const url = buildModelProtocolUrl(config.baseUrl, protocol, effectiveProvider)
  const headers = requestHeaders(config, protocol, input.traceHeaders)
  const chatTools = openAITools(input)
  const customToolInputs: Record<string, string> = config.modelCapabilities?.responsesCustomTools === true
    && chatTools.some(tool => (tool as { function?: { name?: string } }).function?.name === 'apply_patch')
    ? { apply_patch: 'patch' } : {}
  const responseTools = toResponsesTools(chatTools, customToolInputs)
  const instructions = stripSystemStaticBoundary(
    messages
      .filter(message => message.role === 'system' || message.role === 'developer')
      .map(message => typeof message.content === 'string' ? message.content : '')
      .filter(Boolean)
      .join('\n\n'),
  )
  const reasoningRequest = resolveNativeReasoningRequest(config.defaultModel, config.reasoning, effectiveProvider, config.modelCapabilities)
  const reasoningEffort = reasoningRequest?.enabled === false
    ? 'none'
    : (reasoningRequest?.reasoningEffort ?? reasoningRequest?.outputConfig?.effort)
  const reasoningDisabled = config.reasoning?.enabled === false
    || config.modelCapabilities?.reasoning === false
    || reasoningRequest?.enabled === false
    || reasoningEffort === 'none'
  const isResponsesReasoningModel = !reasoningDisabled && (
    looksLikeResponsesPreferredModel(config.defaultModel)
    || config.modelCapabilities?.reasoning === true
    || Boolean(reasoningEffort)
    || (config.reasoning?.enabled === true && config.reasoning.effort !== 'none')
  )
  const normalizedMessages = normalizeOpenAIToolMessages(messages, {
    provider: effectiveProvider,
    model: config.defaultModel,
    reasoningEnabled: isResponsesReasoningModel,
    interleavedReasoningField: config.modelCapabilities?.interleavedReasoningField,
  })
  const inputMessages = toResponsesInput(normalizedMessages, customToolInputs, {
    stateless: true,
    reasoningEnabled: isResponsesReasoningModel,
  })
  const maxTokens = resolveRequestMaxTokens(
    settings.maxTokens || config.maxTokens,
    combineMaxOutputTokens(
      model?.maxOutputTokens ?? config.maxOutputTokens,
      getLearnedMaxOutputTokens(url, config.defaultModel),
    ),
    {
      contextWindow: model?.contextWindow ?? config.contextWindow,
      estimatedInputTokens: estimateRequestInputTokens({
        systemPrompt: instructions,
        tools: responseTools,
        messages: inputMessages,
      }),
    },
  )
  const body: Record<string, unknown> = {
    model: config.defaultModel,
    instructions,
    input: inputMessages,
    stream: true,
    store: false,
  }
  const configuredVerbosity = (settings as { verbosity?: unknown; textVerbosity?: unknown } | undefined)?.verbosity
    ?? (settings as { textVerbosity?: unknown } | undefined)?.textVerbosity
    ?? (config as { verbosity?: unknown; textVerbosity?: unknown } | undefined)?.verbosity
    ?? (config as { textVerbosity?: unknown } | undefined)?.textVerbosity
  if (typeof configuredVerbosity === 'string' && /^(?:low|medium|high)$/i.test(configuredVerbosity.trim())) {
    body.text = { verbosity: configuredVerbosity.trim().toLowerCase() }
  } else if (supportsOpenAIVerbosityByDefault(config.defaultModel)) {
    body.text = { verbosity: 'low' }
  }

  const reasoningActive = isResponsesReasoningModel || isReasoningSamplingActive(effectiveConfig)
  const candidateTemperature = reasoningActive
    ? (reasoningRequest?.omitTemperature ? undefined : config.temperature)
    : (config.temperature ?? settings.temperature)
  if (
    !reasoningRequest?.omitTemperature
    && !shouldOmitSamplingTemperature(effectiveConfig)
    && supportsSamplingTemperature(effectiveConfig)
    && typeof candidateTemperature === 'number'
    && Number.isFinite(candidateTemperature)
  ) {
    body.temperature = candidateTemperature
  }
  if (maxTokens > 0) body.max_output_tokens = maxTokens
  if (reasoningEffort) {
    body.reasoning = reasoningEffort === 'none'
      ? { effort: 'none' }
      : { effort: reasoningEffort, summary: 'detailed' }
  }
  if (body.store === false && isResponsesReasoningModel && (Boolean(reasoningEffort) || reasoningRequest?.enabled || looksLikeResponsesPreferredModel(config.defaultModel))) {
    body.include = ['reasoning.encrypted_content']
  }
  if (reasoningRequest?.omitTemperature) delete body.temperature
  if (responseTools.length > 0) {
    body.tools = responseTools
    // Keep the tools prefix identical for every request.
    if (!usesDefaultToolChoice(effectiveConfig)) {
      body.tool_choice = 'auto'
    }
    body.parallel_tool_calls = Object.keys(customToolInputs).length === 0
  }
  if (usesPromptCacheKey(config)) {
    body.prompt_cache_key = input.promptCacheKey(config.defaultModel, responseTools)
    if (isFirstPartyOpenAIEndpoint(config) || config.modelCapabilities?.supportedParameters?.some(p => /^prompt_cache_(?:options|retention)$/i.test(p))) {
      setOpenAIPromptCacheLifetime(body, config.defaultModel, config.modelCapabilities)
    }
  }

  return { protocol, url, headers, body, reasoning: reasoningRequest, customToolInputs, prompt: { system: instructions, tools: responseTools, messages: inputMessages } }
}

export const openAIResponsesAdapter: ModelProviderAdapter = {
  protocol: 'openai_responses',
  messageFormat: 'openai',
  prepare,
  createStream: (request, callbacks) => new OpenAIResponsesStreamParser(callbacks, request.customToolInputs),
  reviseRejectedRequest,
  complete: completeModelExchange,
  prepareSummary: input => prepareSummary('openai_responses', input),
  readSummary: payload => readSummary('openai_responses', payload),
}
