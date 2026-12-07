import { describe, expect, it } from 'vitest'
import { createEmptyConfig, setConfigValue } from './config'
import {
  isClaudeAdaptiveModel,
  isClaudeLegacyBudgetModel,
  isDeepSeekFlashFamily,
  isDeepSeekFlashVariant,
  isDeepSeekProFamily,
  isModernOpenAIResponsesModel,
  isNonAgentUtility,
  looksLikeClaudeModel,
  looksLikeDeepSeekModel,
  looksLikeGlmModel,
  looksLikeKimiModel,
  normalizeComparableModelSlug,
  resolveOpenAICacheLifetimeMode,
  stripCalendarDateStamps,
  supportsClaudeXHighEffort,
  supportsOpenAIVerbosityByDefault,
} from './modelFamily'

describe('modelFamily wire-protocol and explicit metadata helpers', () => {
  it('recognizes OpenAI Responses-preferred models and DeepSeek wire-protocol families', () => {
    expect(isModernOpenAIResponsesModel('gpt-5')).toBe(true)
    expect(isModernOpenAIResponsesModel('gpt-5-mini')).toBe(true)
    expect(isModernOpenAIResponsesModel('openai/gpt-5-codex')).toBe(true)
    expect(isModernOpenAIResponsesModel('codex-mini-latest')).toBe(true)
    expect(isModernOpenAIResponsesModel('o3-mini')).toBe(true)
    expect(isModernOpenAIResponsesModel('o4-mini')).toBe(true)
    expect(isModernOpenAIResponsesModel('gpt-4o')).toBe(false)
    expect(isModernOpenAIResponsesModel('gpt-4.1')).toBe(false)
    expect(isModernOpenAIResponsesModel('gpt-compatible-model')).toBe(false)

    expect(isDeepSeekProFamily('deepseek-reasoner')).toBe(true)
    expect(isDeepSeekProFamily('deepseek-r1')).toBe(true)
    expect(isDeepSeekFlashFamily('deepseek-chat')).toBe(true)
    expect(isDeepSeekFlashFamily('deepseek-flash')).toBe(true)
  })

  it('resolves OpenAI prompt cache lifetime from explicit capabilities first, then known retention families', () => {
    expect(resolveOpenAICacheLifetimeMode('custom-gateway-model', {
      supportedParameters: ['tools', 'prompt_cache_options'],
    })).toBe('options_30m')
    expect(resolveOpenAICacheLifetimeMode('custom-gateway-model', {
      supportedParameters: ['tools', 'prompt_cache_retention'],
    })).toBe('retention_24h')

    expect(resolveOpenAICacheLifetimeMode('gpt-4.1')).toBe('retention_24h')
    expect(resolveOpenAICacheLifetimeMode('gpt-5')).toBe('retention_24h')
    expect(resolveOpenAICacheLifetimeMode('gpt-6.2')).toBe('retention_24h')
    expect(resolveOpenAICacheLifetimeMode('openai/gpt-5-codex')).toBe('retention_24h')
    expect(resolveOpenAICacheLifetimeMode('o3')).toBe('none')
    expect(resolveOpenAICacheLifetimeMode('o3-mini')).toBe('none')
    expect(resolveOpenAICacheLifetimeMode('o4-mini')).toBe('none')
    expect(resolveOpenAICacheLifetimeMode('codex-mini-latest')).toBe('none')
    expect(resolveOpenAICacheLifetimeMode('gpt-4o')).toBe('none')
    expect(resolveOpenAICacheLifetimeMode('custom-gateway-model')).toBe('none')
  })

  it('splits Claude 4.6+ adaptive vs legacy pre-4.6 budget models, Claude xhigh gating, and GPT-5.1+/6+ verbosity', () => {
    for (const legacy of ['claude-3-7-sonnet-20250219', 'claude-sonnet-4', 'claude-opus-4-20250514', 'claude-opus-4-1', 'claude-sonnet-4-5', 'claude-haiku-4.5']) {
      expect(isClaudeLegacyBudgetModel(legacy), legacy).toBe(true)
      expect(isClaudeAdaptiveModel(legacy), legacy).toBe(false)
      expect(supportsClaudeXHighEffort(legacy), legacy).toBe(false)
    }
    for (const adaptive46 of ['claude-sonnet-4-6', 'claude-opus-4.6', 'anthropic/claude-sonnet-4.6-20260217']) {
      expect(isClaudeLegacyBudgetModel(adaptive46), adaptive46).toBe(false)
      expect(isClaudeAdaptiveModel(adaptive46), adaptive46).toBe(true)
      expect(supportsClaudeXHighEffort(adaptive46), adaptive46).toBe(false)
    }
    for (const adaptive47Plus of ['claude-opus-4-7', 'claude-sonnet-4.7', 'claude-sonnet-5', 'claude-opus-5-5']) {
      expect(isClaudeLegacyBudgetModel(adaptive47Plus), adaptive47Plus).toBe(false)
      expect(isClaudeAdaptiveModel(adaptive47Plus), adaptive47Plus).toBe(true)
      expect(supportsClaudeXHighEffort(adaptive47Plus), adaptive47Plus).toBe(true)
    }
    expect(normalizeComparableModelSlug('Claude Sonnet 4.6')).toBe('claude-sonnet-4-6')
    expect(normalizeComparableModelSlug('anthropic/claude-sonnet-4.6-20260217')).toBe('claude-sonnet-4-6')

    expect(supportsOpenAIVerbosityByDefault('o4-mini')).toBe(false)
    expect(supportsOpenAIVerbosityByDefault('gpt-5')).toBe(false)
    expect(supportsOpenAIVerbosityByDefault('gpt-5.1')).toBe(true)
    expect(supportsOpenAIVerbosityByDefault('gpt-5.2-codex')).toBe(true)
    expect(supportsOpenAIVerbosityByDefault('gpt-6')).toBe(true)
  })

  it('supports configuring and clearing subAgentModels role and tier slots via setConfigValue', () => {
    let cfg = {
      ...createEmptyConfig(),
      provider: 'openai' as const,
      apiKey: 'sk-test',
      baseUrl: 'https://api.openai.com/v1',
      model: 'gpt-5',
    }
    cfg = setConfigValue(cfg, 'subAgentModel.fast', 'gpt-5-mini')
    cfg = setConfigValue(cfg, 'subAgentModel:reviewer', 'claude-sonnet-4-5')
    expect(cfg.subAgentModels).toEqual({
      fast: 'gpt-5-mini',
      reviewer: 'claude-sonnet-4-5',
    })

    cfg = setConfigValue(cfg, 'subAgentModel.fast', 'inherit')
    expect(cfg.subAgentModels).toEqual({
      reviewer: 'claude-sonnet-4-5',
    })

    cfg = setConfigValue(cfg, 'subAgentModel.reviewer', 'off')
    expect(cfg.subAgentModels).toBeUndefined()
  })

  it('exposes vendor predicates, flash variant gating, non-agent utility filtering, and date stripping', () => {
    expect(looksLikeKimiModel('moonshotai/kimi-k2')).toBe(true)
    expect(looksLikeKimiModel('moonshot-v1-32k')).toBe(true)
    expect(looksLikeDeepSeekModel('deepseek/deepseek-reasoner')).toBe(true)
    expect(looksLikeClaudeModel('anthropic/claude-sonnet-4-5')).toBe(true)
    expect(looksLikeGlmModel('glm-4.5')).toBe(true)
    expect(looksLikeGlmModel('chatglm3-6b')).toBe(true)
    expect(looksLikeGlmModel('zhipuai/glm-4.5')).toBe(true)
    expect(looksLikeGlmModel('zai/glm-4.5-air')).toBe(true)
    expect(looksLikeGlmModel('gpt-5')).toBe(false)

    expect(isDeepSeekFlashVariant('deepseek-flash')).toBe(true)
    expect(isDeepSeekFlashVariant('deepseek-chat')).toBe(false)

    expect(isNonAgentUtility('text-embedding-3-small')).toBe(true)
    expect(isNonAgentUtility('dall-e-3')).toBe(true)
    expect(isNonAgentUtility('gpt-image-1')).toBe(true)
    expect(isNonAgentUtility('gpt-5')).toBe(false)

    expect(stripCalendarDateStamps('claude-sonnet-4-5-20250929')).toBe('claude-sonnet-4-5')
    expect(stripCalendarDateStamps('deepseek-reasoner-0528')).toBe('deepseek-reasoner')
  })
})
