import { applyCachedParamRemovals } from '../endpointCapabilityCache'
import { isDeepSeekProFamily } from '../modelFamily'
import { buildModelProtocolUrl, toResponsesInput, type ModelProtocol } from '../modelProtocol'
import {
  combineMaxOutputTokens,
  fitThinkingBudget,
  getLearnedMaxOutputTokens,
  MAX_MODEL_OUTPUT_TOKENS,
} from '../modelRequestBudget'
import { extractModelResponseText } from '../modelResponseText'
import { setOpenAIChatMaxTokens } from '../requestCompatibility'
import { addCacheControlToMessage, type AnthropicCacheControl } from './messageTransforms'
import { requestHeaders, usesDefaultToolChoice } from './requestShared'
import { AnthropicStreamParser } from './anthropicStream'
import { OpenAIChatStreamParser } from './openAIChatStream'
import { OpenAIResponsesStreamParser } from './openAIResponsesStream'
import { stripSystemStaticBoundary } from './systemPromptBoundary'
import type { ModelSummaryInput, ModelSummaryResponse, PreparedModelRequest } from './providerAdapter'

const MAX_ANTHROPIC_CACHE_CONTROL_BLOCKS = 4

function isAnthropicCacheControl(value: unknown): value is AnthropicCacheControl {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const record = value as Record<string, unknown>
  if (record.type !== 'ephemeral') return false
  return record.ttl === undefined || record.ttl === '1h'
}

function detectAnthropicCacheControl(
  body: Record<string, unknown>,
  config: ModelSummaryInput['config'],
): AnthropicCacheControl {
  const inspect = (value: unknown): AnthropicCacheControl | undefined => {
    if (Array.isArray(value)) {
      for (const item of value) {
        const found = inspect(item)
        if (found?.ttl === '1h') return found
      }
      return undefined
    }
    if (!value || typeof value !== 'object') return undefined
    const record = value as Record<string, unknown>
    if (isAnthropicCacheControl(record.cache_control) && record.cache_control.ttl === '1h') {
      return { type: 'ephemeral', ttl: '1h' }
    }
    if (Array.isArray(record.content)) {
      const found = inspect(record.content)
      if (found?.ttl === '1h') return found
    }
    return undefined
  }
  for (const key of ['tools', 'system', 'messages']) {
    const found = inspect(body[key])
    if (found) return found
  }
  if ((config as { cacheTtl?: unknown }).cacheTtl === '1h') {
    return { type: 'ephemeral', ttl: '1h' }
  }
  return { type: 'ephemeral' }
}

function messageHasCacheControl(message: Record<string, unknown>): boolean {
  if (Object.prototype.hasOwnProperty.call(message, 'cache_control')) return true
  if (Array.isArray(message.content)) {
    return message.content.some(
      block => Boolean(block && typeof block === 'object' && Object.prototype.hasOwnProperty.call(block, 'cache_control')),
    )
  }
  return false
}

function ensureTrailingBreakpointBeforeIndex(
  messages: unknown[],
  beforeIndex: number,
  cacheControl: AnthropicCacheControl,
): void {
  for (let i = beforeIndex - 1; i >= 0; i -= 1) {
    const entry = messages[i]
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue
    const msg = entry as Record<string, unknown>
    if (msg.role === 'system') continue
    if (messageHasCacheControl(msg)) return
    const marked = addCacheControlToMessage(msg, cacheControl)
    if (messageHasCacheControl(marked)) {
      messages[i] = marked
      return
    }
  }
}

function capAnthropicCacheControlBlocks(body: Record<string, unknown>, maxBlocks = MAX_ANTHROPIC_CACHE_CONTROL_BLOCKS): void {
  const toolHolders: Array<Record<string, unknown>> = []
  const systemHolders: Array<Record<string, unknown>> = []
  const messageHolders: Array<Record<string, unknown>> = []

  if (Array.isArray(body.tools)) {
    for (const tool of body.tools) {
      if (tool && typeof tool === 'object' && !Array.isArray(tool) && Object.prototype.hasOwnProperty.call(tool, 'cache_control')) {
        toolHolders.push(tool as Record<string, unknown>)
      }
    }
  }

  if (Array.isArray(body.system)) {
    for (const block of body.system) {
      if (block && typeof block === 'object' && !Array.isArray(block) && Object.prototype.hasOwnProperty.call(block, 'cache_control')) {
        systemHolders.push(block as Record<string, unknown>)
      }
    }
  }

  if (Array.isArray(body.messages)) {
    for (const message of body.messages) {
      if (!message || typeof message !== 'object' || Array.isArray(message)) continue
      const msgRecord = message as Record<string, unknown>
      if (Object.prototype.hasOwnProperty.call(msgRecord, 'cache_control')) {
        messageHolders.push(msgRecord)
      }
      if (Array.isArray(msgRecord.content)) {
        for (const block of msgRecord.content) {
          if (block && typeof block === 'object' && !Array.isArray(block) && Object.prototype.hasOwnProperty.call(block, 'cache_control')) {
            messageHolders.push(block as Record<string, unknown>)
          }
        }
      }
    }
  }

  const total = () => toolHolders.length + systemHolders.length + messageHolders.length
  if (total() <= maxBlocks) return

  // Only the final tool breakpoint caches the entire tool catalog prefix.
  while (toolHolders.length > 1) {
    const earliestTool = toolHolders.shift()!
    delete earliestTool.cache_control
  }

  // Drop earlier message breakpoints first, preserving the final warmPrefix history breakpoint.
  while (total() > maxBlocks && messageHolders.length > 1) {
    const earliestMessage = messageHolders.shift()!
    delete earliestMessage.cache_control
  }

  // If system + tools + 1 message still exceeds maxBlocks, trim trailing dynamic system breakpoints before static root.
  while (total() > maxBlocks && systemHolders.length > 1) {
    const trailingSystem = systemHolders.pop()!
    delete trailingSystem.cache_control
  }

  // Final deterministic guard if total still exceeds maxBlocks.
  for (const pool of [messageHolders, systemHolders, toolHolders]) {
    while (total() > maxBlocks && pool.length > 0) {
      const holder = pool.shift()!
      delete holder.cache_control
    }
  }
}

function supportsSummaryExplicitToolChoice(
  config: ModelSummaryInput['config'],
  body: Record<string, unknown>,
  protocol: ModelProtocol,
): boolean {
  if (config.modelCapabilities?.tools === false) return false
  const supportedParams = config.modelCapabilities?.supportedParameters
  if (supportedParams?.length && !supportedParams.some(param => param.trim().toLowerCase() === 'tool_choice')) {
    return false
  }
  if (usesDefaultToolChoice(config) || isDeepSeekProFamily(config.defaultModel)) return false
  if (protocol !== 'anthropic_messages') {
    const thinking = body.thinking
    if (
      thinking
      && typeof thinking === 'object'
      && !Array.isArray(thinking)
      && (thinking as Record<string, unknown>).type === 'enabled'
    ) {
      return false
    }
  }
  return true
}

export function prepareSummary(protocol: ModelProtocol, input: ModelSummaryInput): Pick<PreparedModelRequest, 'url' | 'headers' | 'body'> {
  const { config, prompt, maxTokens, systemPrompt, warmPrefix } = input
  const url = buildModelProtocolUrl(config.baseUrl, protocol, config.provider)
  let body: Record<string, unknown>
  if (warmPrefix) {
    body = JSON.parse(JSON.stringify(warmPrefix))
    body.model = config.defaultModel
    if (protocol === 'openai_responses') {
      body.input = [...((body.input as unknown[]) || []), ...toResponsesInput([{ role: 'user', content: prompt }])]
      body.max_output_tokens = maxTokens
      body.store = false
      if (Array.isArray(body.tools) && body.tools.length > 0 && supportsSummaryExplicitToolChoice(config, body, protocol)) {
        body.tool_choice = 'none'
      } else {
        delete body.tool_choice
      }
    } else if (protocol === 'anthropic_messages') {
      const prefixCacheControl = detectAnthropicCacheControl(body, config)
      const priorMessages = Array.isArray(body.messages) ? [...(body.messages as unknown[])] : []
      const lastMessage = priorMessages.at(-1)
      if (
        lastMessage
        && typeof lastMessage === 'object'
        && !Array.isArray(lastMessage)
        && (lastMessage as Record<string, unknown>).role === 'user'
      ) {
        const lastRecord = lastMessage as Record<string, unknown>
        const messageLevelCacheControl = isAnthropicCacheControl(lastRecord.cache_control)
          ? { ...lastRecord.cache_control }
          : undefined
        // Strip message-level cache_control so the appended compaction prompt never triggers a cache write.
        delete lastRecord.cache_control

        let priorBlocks: unknown[] = []
        if (typeof lastRecord.content === 'string') {
          if (lastRecord.content.length > 0) {
            priorBlocks = [{ type: 'text', text: lastRecord.content }]
          }
        } else if (Array.isArray(lastRecord.content)) {
          priorBlocks = lastRecord.content.map(block => (
            block && typeof block === 'object'
              ? { ...(block as Record<string, unknown>) }
              : block
          ))
        }

        if (priorBlocks.length > 0) {
          const alreadyHasBreakpoint = priorBlocks.some(
            block => Boolean(block && typeof block === 'object' && Object.prototype.hasOwnProperty.call(block, 'cache_control')),
          )
          if (!alreadyHasBreakpoint) {
            const marker = messageLevelCacheControl ?? prefixCacheControl
            for (let i = priorBlocks.length - 1; i >= 0; i -= 1) {
              const block = priorBlocks[i]
              if (!block || typeof block !== 'object') continue
              const record = block as Record<string, unknown>
              const type = record.type
              if (type === 'thinking' || type === 'redacted_thinking') continue
              if (type === 'text' && (typeof record.text !== 'string' || record.text.length === 0)) continue
              priorBlocks[i] = {
                ...record,
                cache_control: { ...marker },
              }
              break
            }
          }
          lastRecord.content = [...priorBlocks, { type: 'text', text: prompt }]
        } else {
          lastRecord.content = [{ type: 'text', text: prompt }]
          ensureTrailingBreakpointBeforeIndex(priorMessages, priorMessages.length - 1, prefixCacheControl)
        }
        body.messages = priorMessages
      } else {
        const nextMessages: unknown[] = [...priorMessages, { role: 'user', content: prompt }]
        ensureTrailingBreakpointBeforeIndex(nextMessages, nextMessages.length - 1, prefixCacheControl)
        body.messages = nextMessages
      }

      const priorMaxTokens = typeof body.max_tokens === 'number' && Number.isFinite(body.max_tokens) && body.max_tokens > 0
        ? Math.floor(body.max_tokens)
        : undefined
      const requestedMaxTokens = Math.max(1, Math.floor(maxTokens))
      body.max_tokens = requestedMaxTokens
      if (body.thinking && typeof body.thinking === 'object' && !Array.isArray(body.thinking)) {
        const thinking = body.thinking as Record<string, unknown>
        if (
          thinking.type === 'enabled'
          && typeof thinking.budget_tokens === 'number'
          && Number.isFinite(thinking.budget_tokens)
          && thinking.budget_tokens > 0
        ) {
          const budgetTokens = Math.floor(thinking.budget_tokens)
          if (requestedMaxTokens <= budgetTokens) {
            // Preserve thinking.budget_tokens untouched to avoid busting Anthropic's prefix cache;
            // raise max_tokens above budget_tokens within the model ceiling instead.
            const modelCeiling = combineMaxOutputTokens(
              config.maxOutputTokens,
              getLearnedMaxOutputTokens(url, config.defaultModel),
            )
            const effectiveCeiling = priorMaxTokens && priorMaxTokens > budgetTokens
              ? (modelCeiling !== undefined ? Math.min(modelCeiling, priorMaxTokens) : priorMaxTokens)
              : (modelCeiling ?? MAX_MODEL_OUTPUT_TOKENS)
            if (effectiveCeiling > budgetTokens) {
              const desiredMaxTokens = budgetTokens + Math.max(requestedMaxTokens, 1_024)
              body.max_tokens = Math.min(desiredMaxTokens, effectiveCeiling)
            } else {
              body.max_tokens = effectiveCeiling
              const fitted = fitThinkingBudget(budgetTokens, effectiveCeiling)
              if (fitted >= 1_024) {
                thinking.budget_tokens = fitted
              } else {
                delete body.thinking
              }
            }
          }
        }
      }

      if (Array.isArray(body.tools) && body.tools.length > 0) {
        if (supportsSummaryExplicitToolChoice(config, body, protocol)) {
          body.tool_choice = { type: 'none' }
        } else {
          delete body.tool_choice
        }
      } else {
        delete body.tool_choice
      }

      capAnthropicCacheControlBlocks(body, MAX_ANTHROPIC_CACHE_CONTROL_BLOCKS)
    } else {
      body.messages = [...((body.messages as unknown[]) || []), { role: 'user', content: prompt }]
      setOpenAIChatMaxTokens(body, maxTokens, config.provider, config.defaultModel)
      delete body.stream_options
      if (Array.isArray(body.tools) && body.tools.length > 0 && supportsSummaryExplicitToolChoice(config, body, protocol)) {
        body.tool_choice = 'none'
      } else {
        delete body.tool_choice
      }
    }
    body.stream = false
  } else if (protocol === 'anthropic_messages') {
    body = { model: config.defaultModel, system: stripSystemStaticBoundary(systemPrompt), messages: [{ role: 'user', content: prompt }], max_tokens: maxTokens }
  } else if (protocol === 'openai_responses') {
    body = { model: config.defaultModel, instructions: stripSystemStaticBoundary(systemPrompt), input: toResponsesInput([{ role: 'user', content: prompt }]), max_output_tokens: maxTokens, store: false }
  } else {
    body = { model: config.defaultModel, messages: [{ role: 'system', content: stripSystemStaticBoundary(systemPrompt) }, { role: 'user', content: prompt }], max_tokens: maxTokens, stream: false }
  }
  if (protocol === 'openai_chat') setOpenAIChatMaxTokens(body, maxTokens, config.provider, config.defaultModel)
  const headers = requestHeaders(config, protocol, {}, false)
  applyCachedParamRemovals(config, { protocol, body, headers, url })
  return { body, headers, url }
}

export function readSummary(protocol: ModelProtocol, raw: string): ModelSummaryResponse {
  if (/^(?:data:|event:)/m.test(raw)) {
    const response: ModelSummaryResponse = { text: '', structured: true, usage: [] }
    const callbacks = { extractReasoningDelta: () => '', onUsage: (usage: ModelSummaryResponse['usage'][number]) => { response.usage.push(usage) },
      onResponseId: (id: string) => { response.responseId = id } }
    const parser = protocol === 'anthropic_messages' ? new AnthropicStreamParser(callbacks)
      : protocol === 'openai_responses' ? new OpenAIResponsesStreamParser(callbacks) : new OpenAIChatStreamParser(callbacks)
    for (const line of raw.split(/\r?\n/)) parser.handleLine(line)
    const state = parser.snapshot()
    if (!state.sawTerminalEvent || ('interrupted' in state && state.interrupted)
      || ('streamFailure' in state && state.streamFailure) || !state.text.trim()) throw new Error('Summary stream was incomplete or failed')
    response.text = state.text
    return response
  }
  const response: ModelSummaryResponse = { text: extractModelResponseText(protocol, raw), structured: false, usage: [] }
  try {
    const payload = JSON.parse(raw)
    if (typeof payload.id === 'string') response.responseId = payload.id
    response.structured = true
    const onUsage = (usage: ModelSummaryResponse['usage'][number]) => { response.usage.push(usage) }
    if (protocol === 'openai_responses') new OpenAIResponsesStreamParser({ onUsage }).handleLine(`data: ${JSON.stringify({ type: 'response.completed', response: payload })}`)
    else if (protocol === 'openai_chat') new OpenAIChatStreamParser({ onUsage, extractReasoningDelta: () => '' }).handleLine(`data: ${raw}`)
    else {
      const parser = new AnthropicStreamParser({ onUsage, extractReasoningDelta: () => '' })
      parser.handleLine(`data: ${JSON.stringify({ type: 'message_start', message: payload })}`)
      parser.handleLine(`data: ${JSON.stringify({ type: 'message_delta', usage: payload.usage })}`)
    }
  } catch { /* Plain response text is accepted by the existing summary contract. */ }
  return response
}
