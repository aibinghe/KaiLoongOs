import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import {
  resolveCapabilityProfileForApproval,
  type AgentMode,
  type AgentTurn,
  type ApprovalPolicy,
  type CapabilityProfile,
} from '@kailoongos/contracts/agentTypes'
import {
  normalizeSentinelGrantScope,
  type SentinelGrantScope,
} from '@kailoongos/contracts/personalAgentTypes'
import type {
  ContextCompactionState,
  ContextReservoirEntry,
  ContextSegment,
} from '@kailoongos/contracts/stateTypes'
import {
  DEFAULT_CONTEXT_WINDOW,
  DEFAULT_MAX_TOKENS,
  loadConfig,
  type FluxAgentConfig,
  type FluxAgentProvider,
} from '@kailoongos/models/config'
import { inferProviderFromBaseUrl, normalizeBaseUrl } from '@kailoongos/models/normalizeBaseUrl'
import {
  DEFAULT_PROFILE,
  loadProfile,
  normalizeProfile,
  type FluxAgentProfile,
} from '@kailoongos/models/profile'
import { writeFileAtomicSync } from '@kailoongos/platform/fileIO'
import { validateSchemaValue } from '@kailoongos/platform/schemaValidation'
import type { AgentEventType } from './agentEngine'
import { createAgentRuntime } from './runtime/agentRuntime'
import { createSessionId } from './runtime/sessionRegistry'
import type { AgentRuntimeConfig } from './runtime/stateProvider'

export type FluxSdkApprovalDecision = SentinelGrantScope

export interface FluxSdkApprovalRequest {
  requestId: string
  toolName?: string
  command?: string
  path?: string
  input?: Record<string, unknown>
  question: string
  reason?: string
  options?: string[]
  bypassImmune?: boolean
}

export interface FluxSdkQueryOptions {
  workspacePath?: string
  provider?: FluxAgentProvider
  apiKey?: string
  baseUrl?: string
  model?: string
  contextWindow?: number
  maxTokens?: number
  mode?: AgentMode
  approvalPolicy?: ApprovalPolicy
  capabilityProfile?: CapabilityProfile
  onApprovalRequest?: (req: FluxSdkApprovalRequest) => Promise<FluxSdkApprovalDecision> | FluxSdkApprovalDecision
  drainSteering?: () => string[]
  systemPrompt?: string
  appendSystemPrompt?: string
  allowedTools?: string[]
  disallowedTools?: string[]
  maxTurns?: number
  signal?: AbortSignal
  sessionId?: string
  runtimeStoragePath?: string
  persistSession?: boolean
  connectMcp?: boolean
  jsonSchema?: Record<string, unknown>
}

export interface FluxSdkUsage {
  input: number
  output: number
  cached: number
  total: number
  inputTokens: number
  outputTokens: number
  cachedTokens: number
  totalTokens: number
}

export type FluxSdkSubAgentEvent = Extract<
  AgentEventType,
  { type: 'subagent:start' | 'subagent:progress' | 'subagent:end' | 'child-agent:update' }
>

export type FluxSdkEvent<TOutput = unknown> =
  | {
      type: 'init'
      sessionId: string
      model: string
      workspacePath: string
    }
  | {
      type: 'text_delta'
      delta: string
    }
  | {
      type: 'thinking_delta'
      delta: string
    }
  | {
      type: 'tool_start'
      toolCallId: string
      name: string
      input: Record<string, unknown>
    }
  | {
      type: 'tool_result'
      toolCallId: string
      name: string
      output: string
      isError: boolean
    }
  | {
      type: 'subagent'
      event: FluxSdkSubAgentEvent
    }
  | {
      type: 'steered'
      instructions: string[]
    }
  | {
      type: 'result'
      sessionId: string
      text: string
      structuredOutput: TOutput | undefined
      turns: number
      usage: FluxSdkUsage
      durationMs: number
    }

export interface FluxSdkResult<TOutput = unknown> {
  sessionId: string
  text: string
  structuredOutput: TOutput | undefined
  turns: number
  usage: FluxSdkUsage
  durationMs: number
}

export class FluxSdkSchemaValidationError extends Error {
  readonly rawText: string
  readonly violations: string[]

  constructor(message: string, rawText: string, violations: string[] = []) {
    super(message)
    this.name = 'FluxSdkSchemaValidationError'
    this.rawText = rawText
    this.violations = violations
  }
}

interface PersistedSdkSessionSnapshot {
  version: 1
  sessionId: string
  workspacePath: string
  model: string
  createdAt: number
  updatedAt: number
  turns: AgentTurn[]
  contextSegments?: ContextSegment[]
  contextReservoir?: ContextReservoirEntry[]
  contextCompactionState?: ContextCompactionState | null
}

const NO_INTERACTIVE_USER_MESSAGE =
  'The user is not available in this programmatic SDK run. Continue autonomously without user input, or explain what information is needed.'

const DEFAULT_PROVIDER_BASE_URLS: Partial<Record<FluxAgentProvider, string>> = {
  openai: 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com',
  deepseek: 'https://api.deepseek.com/v1',
  openrouter: 'https://openrouter.ai/api/v1',
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function stripShellComments(command: string): string {
  let out = ''
  let inSingle = false
  let inDouble = false
  let escaped = false
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!
    if (escaped) {
      out += ch
      escaped = false
      continue
    }
    if (ch === '\\' && !inSingle) {
      out += ch
      escaped = true
      continue
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle
      out += ch
      continue
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble
      out += ch
      continue
    }
    if (!inSingle && !inDouble && ch === '#' && (i === 0 || /\s/.test(command[i - 1]!))) {
      const nextNewline = command.indexOf('\n', i)
      if (nextNewline === -1) break
      i = nextNewline - 1
      continue
    }
    out += ch
  }
  return out
}

function hasShellChainingOrSubstitution(command: string): boolean {
  let inSingle = false
  let inDouble = false
  let escaped = false
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!
    if (ch === '\n' || ch === '\r') return true
    if (escaped) {
      escaped = false
      continue
    }
    if (ch === '\\' && !inSingle) {
      escaped = true
      continue
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle
      continue
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble
      continue
    }
    if (!inSingle) {
      if (ch === '`') return true
      if (ch === '$' && command[i + 1] === '(') return true
    }
    if (!inSingle && !inDouble) {
      if (ch === ';' || ch === '|' || ch === '&') return true
      if ((ch === '<' || ch === '>') && command[i + 1] === '(') return true
    }
  }
  return false
}

/**
 * Extracts a canonical site/target scope key (`host:<hostname>` or `path:<target>`)
 * from an approval request and optional tool arguments so `'allow-for-site'`
 * grants match subsequent operations on the same domain or target path.
 */
export function extractApprovalSiteKey(
  req: Pick<FluxSdkApprovalRequest, 'path' | 'command' | 'toolName'>,
  input?: Record<string, unknown>,
  workspacePath?: string,
): string | null {
  const isCommandTool =
    typeof req.command === 'string'
    || req.toolName === 'run_command'
    || req.toolName === 'write_terminal'

  if (isCommandTool) {
    if (typeof req.command !== 'string') return null
    const strippedCommand = stripShellComments(req.command).trim()
    if (!strippedCommand || hasShellChainingOrSubstitution(strippedCommand)) {
      return null
    }
    const urlRegex = /https?:\/\/[^\s"'`<>]+/gi
    const commandHosts = new Set<string>()
    let match: RegExpExecArray | null
    while ((match = urlRegex.exec(strippedCommand)) !== null) {
      try {
        const parsed = new URL(match[0])
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          const host = parsed.hostname.toLowerCase().replace(/^www\./, '')
          if (host) commandHosts.add(host)
        }
      } catch {
        // Ignore non-URL tokens
      }
    }
    if (commandHosts.size !== 1) return null
    return `host:${[...commandHosts][0]!}`
  }

  const urlCandidates: unknown[] = [
    input?.url,
    input?.uri,
    input?.href,
    input?.endpoint,
    input?.origin,
    input?.target,
    req.path,
  ]

  const distinctUrlHosts = new Set<string>()
  for (const candidate of urlCandidates) {
    if (typeof candidate !== 'string' || !candidate.trim()) continue
    try {
      const parsed = new URL(candidate.trim())
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        const host = parsed.hostname.toLowerCase().replace(/^www\./, '')
        if (host) distinctUrlHosts.add(host)
      }
    } catch {
      // Not a URL; continue checking other candidates
    }
  }
  if (distinctUrlHosts.size > 1) return null
  if (distinctUrlHosts.size === 1) return `host:${[...distinctUrlHosts][0]!}`

  for (const hostField of [input?.host, input?.domain, input?.site]) {
    if (typeof hostField === 'string' && hostField.trim() && !hostField.includes('/')) {
      return `host:${hostField.trim().toLowerCase().replace(/^www\./, '')}`
    }
  }

  if (typeof input?.to === 'string' && input.to.includes('@')) {
    const domainPart = input.to.split('@').pop()?.trim().toLowerCase()
    if (domainPart && !domainPart.includes(' ')) {
      return `host:${domainPart}`
    }
  }

  const pathCandidate =
    req.path
    ?? (typeof input?.path === 'string' ? input.path : undefined)
    ?? (typeof input?.file_path === 'string' ? input.file_path : undefined)
    ?? (typeof input?.directory === 'string' ? input.directory : undefined)

  if (typeof pathCandidate === 'string' && pathCandidate.trim()) {
    const trimmedPath = pathCandidate.trim()
    const normalizedSlashes = trimmedPath.replace(/\\/g, '/').replace(/\/+$/, '')
    if (!normalizedSlashes || normalizedSlashes === '.' || normalizedSlashes === './') {
      return null
    }
    if (workspacePath && resolve(workspacePath, trimmedPath) === resolve(workspacePath)) {
      return null
    }
    return `path:${normalizedSlashes}`
  }

  return null
}

export function validateSdkJsonSchema(
  value: unknown,
  schema: Record<string, unknown>,
  path = '$',
): string[] {
  const result = validateSchemaValue(schema, value, path)
  return result.valid ? [] : [result.error ?? `${path}: schema validation failed`]
}

export function stripJsonCodeFence(rawText: string): string {
  const trimmed = rawText.trim()
  if (!trimmed) return ''

  const fullFenceMatch = /^```(?:json|jsonc)?[ \t]*\r?\n([\s\S]*?)\r?\n?```\s*$/i.exec(trimmed)
  if (fullFenceMatch) {
    return fullFenceMatch[1]!.trim()
  }

  const singleLineFenceMatch = /^```(?:json|jsonc)?[ \t]+([\s\S]*?)[ \t]*```\s*$/i.exec(trimmed)
  if (singleLineFenceMatch) {
    return singleLineFenceMatch[1]!.trim()
  }

  return trimmed
}

function parseStructuredOutput<TOutput>(rawText: string, schema: Record<string, unknown>): TOutput {
  const stripped = stripJsonCodeFence(rawText)
  let parsed: unknown
  let parsedOk = false

  if (stripped) {
    try {
      parsed = JSON.parse(stripped)
      parsedOk = true
    } catch {
      const embeddedFenceMatch = /```(?:json|jsonc)?[ \t]*\r?\n([\s\S]*?)\r?\n?```/i.exec(rawText)
      if (embeddedFenceMatch) {
        try {
          parsed = JSON.parse(embeddedFenceMatch[1]!.trim())
          parsedOk = true
        } catch {
          // Fall through to descriptive error below
        }
      }
    }
  }

  if (!parsedOk) {
    throw new FluxSdkSchemaValidationError(
      `Model response is not valid JSON for structured output: ${rawText.slice(0, 200)}`,
      rawText,
    )
  }

  const violations = validateSdkJsonSchema(parsed, schema)
  if (violations.length > 0) {
    throw new FluxSdkSchemaValidationError(
      `Structured output failed JSON Schema validation: ${violations.join('; ')}`,
      rawText,
      violations,
    )
  }

  return parsed as TOutput
}

function toAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason
  if (reason instanceof Error) return reason
  if (typeof DOMException !== 'undefined') {
    return new DOMException(typeof reason === 'string' && reason ? reason : 'The operation was aborted.', 'AbortError')
  }
  const fallback = new Error(typeof reason === 'string' && reason ? reason : 'The operation was aborted.')
  fallback.name = 'AbortError'
  return fallback
}

function isAbortLikeError(error: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true
  if (!error) return false
  if ((error as { aborted?: boolean }).aborted === true) return true
  if (error instanceof Error && error.name === 'AbortError') return true
  if (typeof DOMException !== 'undefined' && error instanceof DOMException && error.name === 'AbortError') return true
  return false
}

function resolveEnvModelFallback(providerHint?: FluxAgentProvider): {
  provider?: FluxAgentProvider
  apiKey?: string
  baseUrl?: string
  model?: string
} {
  const env = process.env
  const fluxKey = env.FLUXAGENT_API_KEY?.trim()
  const fluxBase = env.FLUXAGENT_BASE_URL?.trim()
  const fluxModel = env.FLUXAGENT_MODEL?.trim()

  if (providerHint === 'anthropic' || (!providerHint && !fluxKey && env.ANTHROPIC_API_KEY?.trim())) {
    return {
      provider: 'anthropic',
      apiKey: fluxKey || env.ANTHROPIC_API_KEY?.trim(),
      baseUrl: fluxBase || env.ANTHROPIC_BASE_URL?.trim() || DEFAULT_PROVIDER_BASE_URLS.anthropic,
      model: fluxModel,
    }
  }
  if (providerHint === 'deepseek' || (!providerHint && !fluxKey && env.DEEPSEEK_API_KEY?.trim())) {
    return {
      provider: 'deepseek',
      apiKey: fluxKey || env.DEEPSEEK_API_KEY?.trim(),
      baseUrl: fluxBase || env.DEEPSEEK_BASE_URL?.trim() || DEFAULT_PROVIDER_BASE_URLS.deepseek,
      model: fluxModel,
    }
  }
  if (providerHint === 'openai' || (!providerHint && !fluxKey && env.OPENAI_API_KEY?.trim())) {
    return {
      provider: 'openai',
      apiKey: fluxKey || env.OPENAI_API_KEY?.trim(),
      baseUrl: fluxBase || env.OPENAI_BASE_URL?.trim() || DEFAULT_PROVIDER_BASE_URLS.openai,
      model: fluxModel,
    }
  }

  return {
    provider: providerHint,
    apiKey: fluxKey,
    baseUrl: fluxBase,
    model: fluxModel,
  }
}

async function resolveSdkRuntimeConfig(
  options: FluxSdkQueryOptions,
  approvalPolicy: ApprovalPolicy,
): Promise<{ config: AgentRuntimeConfig; profile: FluxAgentProfile }> {
  const hasExplicitFullConnection = Boolean(
    options.provider
    && options.apiKey?.trim()
    && options.baseUrl?.trim()
    && options.model?.trim(),
  )

  let diskConfig: FluxAgentConfig | undefined
  if (!hasExplicitFullConnection) {
    try {
      diskConfig = await loadConfig()
    } catch (error) {
      if (!(options.apiKey?.trim() && options.baseUrl?.trim() && options.model?.trim())) {
        throw error
      }
    }
  }

  const envFallback = resolveEnvModelFallback(options.provider ?? diskConfig?.provider)
  const rawBaseUrl = (
    options.baseUrl?.trim()
    || diskConfig?.baseUrl?.trim()
    || envFallback.baseUrl
    || (options.provider ? DEFAULT_PROVIDER_BASE_URLS[options.provider] : undefined)
    || ''
  )
  const baseUrl = rawBaseUrl ? normalizeBaseUrl(rawBaseUrl) : ''
  const provider: FluxAgentProvider =
    options.provider
    ?? (baseUrl ? inferProviderFromBaseUrl(baseUrl, diskConfig?.provider ?? envFallback.provider ?? 'custom') : (diskConfig?.provider ?? envFallback.provider ?? 'custom'))
  const apiKey = options.apiKey?.trim() || diskConfig?.apiKey?.trim() || envFallback.apiKey || ''
  const model = options.model?.trim() || diskConfig?.model?.trim() || envFallback.model || ''

  if (!apiKey || !baseUrl || !model) {
    const missing = [
      !apiKey ? 'apiKey' : null,
      !baseUrl ? 'baseUrl' : null,
      !model ? 'model' : null,
    ].filter(Boolean).join(', ')
    throw new Error(
      `FluxSDK model configuration is missing required field(s): ${missing}. Provide them in FluxSdkQueryOptions or configure ~/.fluxagent/config.json.`,
    )
  }

  const capabilityProfile = options.capabilityProfile ?? resolveCapabilityProfileForApproval(
    approvalPolicy,
    diskConfig?.capabilityProfile,
  )

  let profile: FluxAgentProfile
  if (options.systemPrompt !== undefined) {
    profile = normalizeProfile(DEFAULT_PROFILE)
  } else {
    try {
      profile = loadProfile()
    } catch {
      profile = normalizeProfile(DEFAULT_PROFILE)
    }
  }

  const config: AgentRuntimeConfig = {
    provider,
    apiKey,
    baseUrl,
    model,
    contextWindow: options.contextWindow ?? diskConfig?.contextWindow ?? DEFAULT_CONTEXT_WINDOW,
    maxTokens: options.maxTokens ?? diskConfig?.maxTokens ?? DEFAULT_MAX_TOKENS,
    maxOutputTokens: diskConfig?.maxOutputTokens,
    modelCapabilities: diskConfig?.modelCapabilities,
    approvalPolicy,
    capabilityProfile,
    sandbox: diskConfig?.sandbox,
    gitEnabled: diskConfig?.gitEnabled ?? true,
    reasoning: diskConfig?.reasoning,
    subAgentModels: diskConfig?.subAgentModels,
    apiConfigs: diskConfig?.apiConfigs,
    activeApiConfigId: diskConfig?.activeApiConfigId,
  }

  return { config, profile }
}

function sdkSessionSnapshotPath(storageRoot: string, sessionId: string): string {
  const key = createHash('sha256').update(sessionId).digest('hex').slice(0, 32)
  return join(storageRoot, 'sdk-sessions', `${key}.json`)
}

function loadSdkSessionSnapshot(storageRoot: string, sessionId: string): PersistedSdkSessionSnapshot | null {
  const filePath = sdkSessionSnapshotPath(storageRoot, sessionId)
  if (!existsSync(filePath)) return null
  try {
    const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as PersistedSdkSessionSnapshot
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.turns)) return null
    return parsed
  } catch {
    return null
  }
}

function saveSdkSessionSnapshot(
  storageRoot: string,
  snapshot: PersistedSdkSessionSnapshot,
): void {
  const filePath = sdkSessionSnapshotPath(storageRoot, snapshot.sessionId)
  mkdirSync(dirname(filePath), { recursive: true })
  writeFileAtomicSync(filePath, JSON.stringify(snapshot, null, 2), 0o600)
}

class AsyncEventChannel<T> {
  private readonly buffer: T[] = []
  private closed = false
  private failure: unknown = undefined
  private hasFailure = false
  private pendingResolve: ((step: IteratorResult<T, void>) => void) | null = null
  private pendingReject: ((error: unknown) => void) | null = null

  push(item: T): void {
    if (this.closed || this.hasFailure) return
    if (this.pendingResolve) {
      const resolve = this.pendingResolve
      this.pendingResolve = null
      this.pendingReject = null
      resolve({ value: item, done: false })
      return
    }
    this.buffer.push(item)
  }

  close(): void {
    if (this.closed || this.hasFailure) return
    this.closed = true
    if (this.pendingResolve) {
      const resolve = this.pendingResolve
      this.pendingResolve = null
      this.pendingReject = null
      resolve({ value: undefined, done: true })
    }
  }

  fail(error: unknown): void {
    if (this.closed || this.hasFailure) return
    this.hasFailure = true
    this.failure = error
    if (this.pendingReject) {
      const reject = this.pendingReject
      this.pendingResolve = null
      this.pendingReject = null
      reject(error)
    }
  }

  pull(): Promise<IteratorResult<T, void>> {
    if (this.buffer.length > 0) {
      const next = this.buffer.shift()!
      return Promise.resolve({ value: next, done: false })
    }
    if (this.hasFailure) {
      return Promise.reject(this.failure)
    }
    if (this.closed) {
      return Promise.resolve({ value: undefined, done: true })
    }
    return new Promise<IteratorResult<T, void>>((resolve, reject) => {
      this.pendingResolve = resolve
      this.pendingReject = reject
    })
  }

  [Symbol.asyncIterator](): AsyncIterator<T, void, void> {
    return {
      next: () => this.pull(),
    }
  }
}

function buildUsageSummary(
  providerTotals: { input: number; output: number; cached: number },
  turns: readonly AgentTurn[],
): FluxSdkUsage {
  let input = providerTotals.input
  let output = providerTotals.output
  let cached = providerTotals.cached

  if (input === 0 && output === 0 && cached === 0) {
    for (const turn of turns) {
      if (turn.role !== 'assistant') continue
      input += turn.metadata?.tokens?.input ?? 0
      output += turn.metadata?.tokens?.output ?? 0
      cached += turn.metadata?.tokens?.cached ?? 0
    }
  }

  const total = input + output + cached
  return {
    input,
    output,
    cached,
    total,
    inputTokens: input,
    outputTokens: output,
    cachedTokens: cached,
    totalTokens: total,
  }
}

/**
 * Streams an autonomous FluxAgent execution as strongly typed SDK events,
 * returning the final `FluxSdkResult` and deterministically releasing all
 * runtime resources (workers, PTYs, MCP servers, child agents) on completion,
 * cancellation, or early consumer `break`.
 */
export async function* query<TOutput = unknown>(
  prompt: string,
  options: FluxSdkQueryOptions = {},
): AsyncGenerator<FluxSdkEvent<TOutput>, FluxSdkResult<TOutput>, void> {
  if (typeof prompt !== 'string' || !prompt.trim()) {
    throw new Error('FluxSDK query prompt must be a non-empty string.')
  }
  if (options.maxTurns !== undefined && (!Number.isInteger(options.maxTurns) || options.maxTurns < 1)) {
    throw new Error(`FluxSDK maxTurns must be a positive integer, got: ${String(options.maxTurns)}`)
  }
  if (options.jsonSchema !== undefined && !isPlainObject(options.jsonSchema)) {
    throw new Error('FluxSDK jsonSchema must be a plain JSON Schema object.')
  }
  if (options.signal?.aborted) {
    throw toAbortError(options.signal)
  }

  const startedAt = Date.now()
  const workspacePath = resolve(options.workspacePath || process.cwd())
  const approvalPolicy: ApprovalPolicy = options.approvalPolicy ?? 'full'
  const mode: AgentMode = options.mode ?? 'vibe'
  const persistSession = options.persistSession ?? true
  const runtimeStoragePath = resolve(options.runtimeStoragePath || join(workspacePath, '.fluxagent'))
  const sessionId = options.sessionId?.trim() || createSessionId('sdk')

  const { config: runtimeConfig, profile } = await resolveSdkRuntimeConfig(options, approvalPolicy)
  if (options.signal?.aborted) {
    throw toAbortError(options.signal)
  }

  const surfaceSystemPrompt = [options.systemPrompt?.trim(), options.appendSystemPrompt?.trim()]
    .filter((section): section is string => Boolean(section))
    .join('\n\n') || undefined

  const runtime = createAgentRuntime({
    workspacePath,
    workspaceName: basename(workspacePath) || 'workspace',
    config: runtimeConfig,
    runtimeStoragePath,
    conversationId: sessionId,
    conversationPrefix: 'sdk',
    mode,
    approvalPolicy,
    capabilityProfile: runtimeConfig.capabilityProfile,
    connectMcp: options.connectMcp ?? false,
    profile,
    surfaceSystemPrompt,
  })

  let channel = new AsyncEventChannel<FluxSdkEvent<TOutput>>()
  let unsubscribeEngine: (() => void) | null = null
  let runPromise: Promise<AgentTurn[]> | null = null
  let externalAborted = false
  let stoppedForMaxTurns = false
  let completedAssistantTurns = 0
  const grantedToolsForRun = new Set<string>()
  const grantedSitesForRun = new Set<string>()
  const toolCallInputs = new Map<string, Record<string, unknown>>()
  const deferredSteering: string[] = []

  const pullSteeringInstructions = (): string[] => {
    if (!options.drainSteering) return []
    const drained = options.drainSteering()
    if (!Array.isArray(drained) || drained.length === 0) return []
    return drained
      .filter((item): item is string => typeof item === 'string')
      .map(item => item.trim())
      .filter(Boolean)
  }

  const onExternalAbort = () => {
    externalAborted = true
    runtime.engine.abort()
    channel.fail(toAbortError(options.signal))
  }

  try {
    if (options.signal) {
      if (options.signal.aborted) {
        onExternalAbort()
        throw toAbortError(options.signal)
      }
      options.signal.addEventListener('abort', onExternalAbort, { once: true })
    }

    // Rehydrate persisted multi-turn conversation state when resuming an existing sessionId
    const existingSnapshot = options.sessionId ? loadSdkSessionSnapshot(runtimeStoragePath, sessionId) : null
    if (existingSnapshot) {
      runtime.engine.restoreFromTurns(existingSnapshot.turns, {
        emitRunState: false,
        emitRuntimeEvents: false,
      })
      if (existingSnapshot.contextSegments?.length) {
        runtime.engine.setContextSegments(existingSnapshot.contextSegments)
      }
      if (existingSnapshot.contextReservoir?.length) {
        runtime.engine.setContextReservoir(existingSnapshot.contextReservoir)
      }
      if (existingSnapshot.contextCompactionState !== undefined) {
        runtime.engine.setContextCompactionState(existingSnapshot.contextCompactionState)
      }
    }

    // Apply tool allowlist / denylist filters
    const normalizedDisallowed = options.disallowedTools
      ? [...new Set(options.disallowedTools.map(item => item.trim()).filter(Boolean))]
      : undefined
    const disallowedSet = new Set(normalizedDisallowed ?? [])
    if (options.allowedTools !== undefined) {
      const normalizedAllowed = [...new Set(options.allowedTools.map(item => item.trim()).filter(Boolean))]
        .filter(name => !disallowedSet.has(name))
      runtime.engine.setAllowedTools(normalizedAllowed)
    }
    if (normalizedDisallowed !== undefined) {
      const mergedDisabled = [...new Set([...runtime.engine.getDisabledTools(), ...normalizedDisallowed])]
      runtime.engine.setDisabledTools(mergedDisabled)
    }

    if (options.maxTurns !== undefined) {
      runtime.engine.updateRuntimeConfiguration({ maxToolRounds: options.maxTurns })
    }

    const effectivePrompt = options.jsonSchema
      ? `${prompt}\n\nIMPORTANT: Respond ONLY with valid JSON conforming to the following JSON Schema (do not include extra prose outside the JSON):\n${JSON.stringify(options.jsonSchema)}`
      : prompt

    const drainAndSubmitLiveSteering = () => {
      if (
        stoppedForMaxTurns
        || externalAborted
        || options.signal?.aborted
        || (options.maxTurns !== undefined && completedAssistantTurns >= options.maxTurns)
      ) {
        return
      }
      const midTurnSteer = pullSteeringInstructions()
      if (midTurnSteer.length === 0) return
      const accepted: string[] = []
      for (const instruction of midTurnSteer) {
        if (runtime.engine.submitSteeringMessage(instruction)) {
          accepted.push(instruction)
        } else {
          deferredSteering.push(instruction)
        }
      }
      if (accepted.length > 0) {
        channel.push({ type: 'steered', instructions: accepted })
      }
    }

    unsubscribeEngine = runtime.engine.subscribe((agentEvent: AgentEventType) => {
      if (agentEvent.type === 'stream:delta' && agentEvent.text) {
        channel.push({ type: 'text_delta', delta: agentEvent.text })
      } else if (agentEvent.type === 'stream:thinking_delta' && agentEvent.text) {
        channel.push({ type: 'thinking_delta', delta: agentEvent.text })
      } else if (agentEvent.type === 'tool:call') {
        const clonedInput = { ...agentEvent.toolCall.arguments }
        toolCallInputs.set(agentEvent.toolCall.id, clonedInput)
        channel.push({
          type: 'tool_start',
          toolCallId: agentEvent.toolCall.id,
          name: agentEvent.toolCall.name,
          input: clonedInput,
        })
      } else if (agentEvent.type === 'tool:result') {
        channel.push({
          type: 'tool_result',
          toolCallId: agentEvent.toolResult.toolCallId,
          name: agentEvent.toolResult.name,
          output: agentEvent.toolResult.output,
          isError: Boolean(agentEvent.toolResult.isError),
        })
        drainAndSubmitLiveSteering()
      } else if (
        agentEvent.type === 'subagent:start'
        || agentEvent.type === 'subagent:progress'
        || agentEvent.type === 'subagent:end'
        || agentEvent.type === 'child-agent:update'
      ) {
        channel.push({ type: 'subagent', event: agentEvent })
      } else if (
        agentEvent.type === 'turn:complete'
        && agentEvent.turn.role === 'assistant'
        && !agentEvent.turn.metadata?.internal
      ) {
        completedAssistantTurns += 1
        if (
          options.maxTurns !== undefined
          && completedAssistantTurns >= options.maxTurns
          && !stoppedForMaxTurns
          && Boolean(agentEvent.turn.toolCalls?.length)
        ) {
          stoppedForMaxTurns = true
          runtime.engine.abort()
        } else {
          drainAndSubmitLiveSteering()
        }
      } else if (agentEvent.type === 'ask:user' && agentEvent.requestId) {
        const requestId = agentEvent.requestId
        const isPermissionPrompt = agentEvent.options?.includes('deny') ?? false
        if (isPermissionPrompt) {
          const toolInput = toolCallInputs.get(requestId)
          const approvalRequest: FluxSdkApprovalRequest = {
            requestId,
            toolName: agentEvent.toolName,
            command: agentEvent.command,
            path: agentEvent.path,
            ...(toolInput ? { input: toolInput } : {}),
            question: agentEvent.question,
            reason: agentEvent.reason,
            options: agentEvent.options ? [...agentEvent.options] : undefined,
            ...(agentEvent.bypassImmune ? { bypassImmune: true } : {}),
          }
          const toolKey = approvalRequest.toolName?.trim() || ''
          const siteKey = extractApprovalSiteKey(approvalRequest, toolInput, workspacePath)
          const scopedSiteKey = toolKey && siteKey ? `${toolKey}:${siteKey}` : null
          const isSingleUseOnly =
            approvalRequest.bypassImmune === true
            || (
              Array.isArray(approvalRequest.options)
              && approvalRequest.options.length > 0
              && approvalRequest.options.every(opt => opt === 'allow-once' || opt === 'deny')
            )

          if (
            !isSingleUseOnly
            && (
              (toolKey && grantedToolsForRun.has(toolKey))
              || (scopedSiteKey && grantedSitesForRun.has(scopedSiteKey))
            )
          ) {
            setImmediate(() => {
              runtime.engine.submitAskUserResponse('allow-once', requestId)
            })
          } else {
            void Promise.resolve()
              .then(() => (options.onApprovalRequest ? options.onApprovalRequest(approvalRequest) : 'deny'))
              .catch((): FluxSdkApprovalDecision => 'deny')
              .then(decision => {
                const normalized = normalizeSentinelGrantScope(decision)
                if (!isSingleUseOnly) {
                  if ((normalized === 'allow-for-task' || normalized === 'always-allow') && toolKey) {
                    grantedToolsForRun.add(toolKey)
                  } else if (normalized === 'allow-for-site' && scopedSiteKey) {
                    grantedSitesForRun.add(scopedSiteKey)
                  }
                }
                const engineDecision = normalized === 'deny' ? 'deny' : 'allow-once'
                runtime.engine.submitAskUserResponse(engineDecision, requestId)
              })
          }
        } else {
          setImmediate(() => {
            runtime.engine.submitAskUserResponse(NO_INTERACTIVE_USER_MESSAGE, requestId)
          })
        }
      }
    })

    yield {
      type: 'init',
      sessionId,
      model: runtimeConfig.model,
      workspacePath,
    }

    let runTurns: AgentTurn[] = []
    let runFailure: unknown = undefined
    const turnCountBeforeInitialRun = runtime.engine.getSession().turns.length

    runPromise = runtime.engine.run(effectivePrompt)
    void runPromise.then(
      turns => {
        runTurns = turns
        channel.close()
      },
      error => {
        if (externalAborted || options.signal?.aborted) {
          channel.fail(toAbortError(options.signal))
          return
        }
        if (stoppedForMaxTurns && isAbortLikeError(error, options.signal)) {
          runTurns = runtime.engine.getSession().turns.slice(turnCountBeforeInitialRun)
          channel.close()
          return
        }
        runFailure = error
        channel.fail(error)
      },
    )

    for await (const event of channel) {
      yield event
    }

    if (externalAborted || options.signal?.aborted) {
      throw toAbortError(options.signal)
    }
    if (runFailure !== undefined) {
      throw runFailure
    }

    await runtime.engine.waitUntilIdle()

    while (!externalAborted && !options.signal?.aborted && !stoppedForMaxTurns) {
      if (options.maxTurns !== undefined && completedAssistantTurns >= options.maxTurns) {
        break
      }
      const postTurnSteer = [...deferredSteering.splice(0), ...pullSteeringInstructions()]
      if (postTurnSteer.length === 0) {
        break
      }

      yield { type: 'steered', instructions: postTurnSteer }

      channel = new AsyncEventChannel<FluxSdkEvent<TOutput>>()
      const joinedSteer = postTurnSteer.join('\n\n')
      const continuationPrompt = options.jsonSchema
        ? `${joinedSteer}\n\nIMPORTANT: Respond ONLY with valid JSON conforming to the following JSON Schema (do not include extra prose outside the JSON):\n${JSON.stringify(options.jsonSchema)}`
        : joinedSteer

      let continuationTurns: AgentTurn[] = []
      runFailure = undefined
      const turnCountBeforeContinuation = runtime.engine.getSession().turns.length
      runPromise = runtime.engine.run(continuationPrompt)
      void runPromise.then(
        turns => {
          continuationTurns = turns
          channel.close()
        },
        error => {
          if (externalAborted || options.signal?.aborted) {
            channel.fail(toAbortError(options.signal))
            return
          }
          if (stoppedForMaxTurns && isAbortLikeError(error, options.signal)) {
            continuationTurns = runtime.engine.getSession().turns.slice(turnCountBeforeContinuation)
            channel.close()
            return
          }
          runFailure = error
          channel.fail(error)
        },
      )

      for await (const event of channel) {
        yield event
      }

      if (externalAborted || options.signal?.aborted) {
        throw toAbortError(options.signal)
      }
      if (runFailure !== undefined) {
        throw runFailure
      }
      runTurns = [...runTurns, ...continuationTurns]
      await runtime.engine.waitUntilIdle()
    }

    if (persistSession) {
      const now = Date.now()
      saveSdkSessionSnapshot(runtimeStoragePath, {
        version: 1,
        sessionId,
        workspacePath,
        model: runtimeConfig.model,
        createdAt: existingSnapshot?.createdAt ?? startedAt,
        updatedAt: now,
        turns: runtime.engine.getFullConversationTurns(),
        contextSegments: runtime.engine.getContextSegments(),
        contextReservoir: runtime.engine.getContextReservoir(),
        contextCompactionState: runtime.engine.getContextCompactionState(),
      })
    }

    const assistantTurns = runTurns.filter(
      turn => turn.role === 'assistant' && !turn.metadata?.internal && turn.metadata?.internalKind !== 'empty_conclusion',
    )
    const text =
      [...assistantTurns].reverse().find(turn => turn.content.trim().length > 0)?.content.trim()
      ?? runtime.engine
        .getFullConversationTurns()
        .filter(turn => turn.role === 'assistant' && !turn.metadata?.internal && turn.metadata?.internalKind !== 'empty_conclusion')
        .reverse()
        .find(turn => turn.content.trim().length > 0)?.content.trim()
      ?? ''

    const structuredOutput: TOutput | undefined = options.jsonSchema
      ? parseStructuredOutput<TOutput>(text, options.jsonSchema)
      : undefined

    const turns = Math.max(completedAssistantTurns, assistantTurns.length)
    const usage = buildUsageSummary(runtime.stateProvider.getTotalTokens(), runTurns)
    const durationMs = Math.max(0, Date.now() - startedAt)

    const finalResult: FluxSdkResult<TOutput> = {
      sessionId,
      text,
      structuredOutput,
      turns,
      usage,
      durationMs,
    }

    yield {
      type: 'result',
      ...finalResult,
    }

    return finalResult
  } finally {
    options.signal?.removeEventListener('abort', onExternalAbort)
    unsubscribeEngine?.()
    runtime.engine.abort()
    await runPromise?.catch(() => undefined)
    await runtime.destroy()
  }
}

/**
 * Convenience Promise wrapper around `query(...)` that consumes the streaming
 * generator to completion and resolves with the final `FluxSdkResult`.
 */
export async function runQuery<TOutput = unknown>(
  prompt: string,
  options: FluxSdkQueryOptions = {},
): Promise<FluxSdkResult<TOutput>> {
  const generator = query<TOutput>(prompt, options)
  const consume = async (): Promise<FluxSdkResult<TOutput>> => {
    const step = await generator.next()
    return step.done ? step.value : consume()
  }
  return consume()
}
