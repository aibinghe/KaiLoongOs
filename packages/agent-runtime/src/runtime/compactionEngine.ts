import { randomUUID } from 'node:crypto'
import type {
  AgentConfig,
  AgentRunPhase,
  AgentRunState,
  AgentSession,
  AgentTool,
  AgentTurn,
  ToolCall,
  ToolResult,
} from '@kailoongos/contracts/agentTypes'
import type { HookEventName } from '@kailoongos/contracts/hookTypes'
import type {
  AgentStateProvider,
  APIConfig,
  APIModel,
  ContextCompactionCommit,
  ContextHandoff,
  ContextHandoffFacts,
  ContextReservoirEntry,
  ContextSegment,
} from '@kailoongos/contracts/stateTypes'
import type { RequestOptions, Result, ToolExecutor } from '@kailoongos/contracts/toolExecutor'
import { toolResultExecutionStatus } from '@kailoongos/contracts/toolResultData'
import type { HookEngine } from '@kailoongos/extensions/hooks/hookEngine'
import { countContextTextTokens } from '@kailoongos/models/contextBudgetTokens'
import { orderProtocolsWithCache, recordWorkingProtocol } from '@kailoongos/models/endpointCapabilityCache'
import {
  formatProtocolFailure,
  ModelProtocolRequestError,
  planModelProtocols,
  shouldFallbackProtocol,
  toProtocolAttempt,
  type ModelProtocol,
  type ModelProtocolAttempt,
} from '@kailoongos/models/modelProtocol'
import { getModelProviderAdapter } from '@kailoongos/models/modelProvider'
import { modelSurfaceSnapshotAnchor, type ModelSurface } from '@kailoongos/models/modelSurface'
import { estimateFastTextTokens } from '@kailoongos/models/tokenCounter'
import type { CacheMonitor } from '../cacheMonitor'
import {
  buildContextHandoff,
  buildContinuationEvidence,
  buildContinuationSummaryAnchors,
  buildContinuationSummaryPrompt,
  buildDeterministicContinuationSummary,
  buildWarmPrefixContinuationSummaryPrompt,
  collectContinuationHandoffFacts,
  CONTINUATION_SUMMARY_SYSTEM_PROMPT,
  continuationSummaryTokenBudget,
  escapeXml,
  validateContinuationSummary,
  type ContinuationWorkspaceSnapshot,
} from '../contextCompaction'
import { planContextCompaction, projectTurnsForModelContext } from '../contextCompactionBoundary'
import type { ContextManager } from '../contextManager'
import { autoCompactThreshold, resolveContextPolicyProfile, speculativeCompactThreshold } from '../contextPolicy'
import type { TaskManager } from '../taskManager'
import type {
  AgentContextCoordinator,
  PreservedContextFile,
} from './agentContextCoordinator'
import type { ObservedFileRegistry } from './observedFileRegistry'
import { createAgentRunInterruption, type AgentRunControl } from './runControl'
import type { ToolCallLifecycle } from './toolCallLifecycle'
import { isWorkspaceRelativeFile, observeWorkspaceFileVersions } from './workspaceFileVersions'

const CONTEXT_COMPACTION_REQUEST_TIMEOUT_MS = 45_000

export interface WarmRequestPrefix {
  protocol: ModelProtocol
  body: Record<string, unknown>
  model?: string
  baseUrl?: string
  capturedAt: number
  capturedTurnIds: Set<string>
}

export interface CompactionEngineHost {
  getConfig(): AgentConfig
  getSession(): AgentSession
  getStateProvider(): AgentStateProvider
  getToolExecutor(): ToolExecutor
  getContextCoordinator(): AgentContextCoordinator
  getContextManager(): ContextManager
  getModelSurface(): ModelSurface
  getCacheMonitor(): CacheMonitor
  getTaskManager(): TaskManager
  getToolCallLifecycle(): ToolCallLifecycle
  getObservedFiles(): ObservedFileRegistry
  getRunControl(): AgentRunControl
  getHookEngine(): HookEngine | null
  hasHookRulesForEvent(event: HookEventName): boolean
  isDestroyed(): boolean
  isPartOfActiveRun(): boolean
  getCurrentRunId(): string | null
  getPendingColdCachePrune(): boolean
  setPendingColdCachePrune(value: boolean): void
  getCachedGitStatus(): string | null
  isGitEnabled(): boolean
  refreshGitStatus(): Promise<void>
  maybeRefreshWorkspaceMemory(signal?: AbortSignal): Promise<void>
  getWorkspaceMemoryText(): string | null
  countTurnChars(turn: AgentTurn): number
  buildWorkExecutionContext(): string
  resolveToolDefinition(name: string): AgentTool | undefined
  validateToolCall(toolCall: ToolCall, tool: AgentTool): ToolResult | undefined
  collectContinuationWorkspaceSnapshot(signal?: AbortSignal): Promise<ContinuationWorkspaceSnapshot>
  generateContinuationSummary(
    oldTurns: AgentTurn[],
    recentTurns: AgentTurn[],
    workspace: ContinuationWorkspaceSnapshot,
    previousHandoff: ContextHandoff | null,
    facts: ContextHandoffFacts,
    customInstructions?: string,
  ): Promise<{ text: string; source: 'model' | 'deterministic' }>
  requestContinuationSummary(
    config: APIConfig,
    prompts: string | { cold: string; warm: string | ((entry: WarmRequestPrefix) => string) },
    maxTokens: number,
  ): Promise<string>
  sendCompactionAttempt(
    requestId: string,
    protocol: ModelProtocol,
    config: APIConfig,
    url: string,
    headers: Record<string, string>,
    body: Record<string, unknown>,
    options: RequestOptions,
    purpose?: 'compaction' | 'memory',
  ): Promise<Result<string>>
  commitContextCheckpoint(commit: ContextCompactionCommit): void
  setRunState(phase: AgentRunPhase, options?: Pick<AgentRunState, 'detail' | 'activeTool' | 'recoverable'>): void
  emitNotification(message: string, level: 'info' | 'success' | 'warning' | 'error'): void
  emitSegmentCreated(segment: ContextSegment): void
}

export class CompactionEngine {
  readonly warmRequestPrefixes = new Map<ModelProtocol, WarmRequestPrefix>()
  private readonly fastTurnTokenMemo = new WeakMap<
    AgentTurn,
    { contentRef: string; toolCallCount: number; firstToolOut: string | undefined; toolOutTotalLen: number; tokens: number }
  >()

  constructor(private readonly host: CompactionEngineHost) {}

  isContextLimitError(message: string): boolean {
    return /context (?:window|length|limit)|maximum context|prompt is too long|input length .*max_tokens.*context limit|tokens?\s*>\s*\d+/i.test(message)
  }

  currentContextWindowSettings(): { contextWindow: number; maxOutputTokens: number } {
    const stateProvider = this.host.getStateProvider()
    const config = this.host.getConfig()
    const activeConfig = stateProvider.getActiveConfig()
    const activeModel = stateProvider.getActiveModel()
    return {
      contextWindow: activeModel?.contextWindow || activeConfig?.contextWindow || config.contextWindow || 200_000,
      maxOutputTokens: config.maxTokens || activeModel?.maxTokens || activeConfig?.maxTokens || 4096,
    }
  }

  providerContextTokens(): number {
    const usage = this.host.getContextManager().getCurrentContextUsage()
    if (usage.source !== 'provider' || typeof usage.input !== 'number' || usage.input <= 0) {
      return 0
    }
    return typeof usage.total === 'number' && usage.total > 0
      ? usage.total
      : usage.input + Math.max(0, usage.output ?? 0)
  }

  estimateTurnFastTokens(turn: AgentTurn): number {
    const toolCallCount = turn.toolCalls?.length ?? 0
    const firstToolOut = turn.toolResults?.[0]?.output
    let toolOutTotalLen = 0
    if (turn.toolResults?.length) {
      for (const tr of turn.toolResults) toolOutTotalLen += tr.output?.length ?? 0
    }
    const hit = this.fastTurnTokenMemo.get(turn)
    if (
      hit
      && hit.contentRef === turn.content
      && hit.toolCallCount === toolCallCount
      && hit.firstToolOut === firstToolOut
      && hit.toolOutTotalLen === toolOutTotalLen
    ) {
      return hit.tokens
    }
    let sum = estimateFastTextTokens(turn.content) + 4
    for (const tc of turn.toolCalls ?? []) {
      sum += estimateFastTextTokens(tc.name) + estimateFastTextTokens(JSON.stringify(tc.arguments ?? {}))
    }
    for (const tr of turn.toolResults ?? []) {
      sum += estimateFastTextTokens(tr.output)
    }
    this.fastTurnTokenMemo.set(turn, {
      contentRef: turn.content,
      toolCallCount,
      firstToolOut,
      toolOutTotalLen,
      tokens: sum,
    })
    return sum
  }

  private estimateLiveModelSurfaceTokens(): number {
    const session = this.host.getSession()
    const modelSurface = this.host.getModelSurface()
    const surfaceState = modelSurface.getState()
    const hasPrunedSurface = surfaceState.replacementHistory.some(entry => entry.reason === 'tool_result_pruning')
    let turnsToMeasure: readonly AgentTurn[] = session.turns
    if (
      hasPrunedSurface
      && surfaceState.sourceTurnIds.length > 0
      && surfaceState.sourceTurnIds.length <= session.turns.length
      && surfaceState.sourceTurnIds.every((id, index) => session.turns[index]?.id === id)
    ) {
      const projected = modelSurface.projectTurns()
      const unsyncedTail = session.turns.slice(surfaceState.sourceTurnIds.length)
      turnsToMeasure = unsyncedTail.length > 0 ? [...projected, ...unsyncedTail] : projected
    }
    return turnsToMeasure.reduce((total, turn) => {
      if (total >= Number.MAX_SAFE_INTEGER) return total
      return total + this.estimateTurnFastTokens(turn)
    }, 0)
  }

  shouldCompactFromLocalSize(): boolean {
    const settings = this.currentContextWindowSettings()
    const estimatedTokens = this.estimateLiveModelSurfaceTokens()
    return estimatedTokens >= autoCompactThreshold(settings.contextWindow, settings.maxOutputTokens, this.host.getConfig().contextPolicy)
  }

  async shouldCompactFromProviderUsage(): Promise<boolean> {
    const providerTokens = await this.currentContextTokensWithTokenizerTail()
    if (providerTokens <= 0 || !Number.isFinite(providerTokens)) return false
    const settings = this.currentContextWindowSettings()
    return providerTokens >= autoCompactThreshold(settings.contextWindow, settings.maxOutputTokens, this.host.getConfig().contextPolicy)
  }

  private findLastProviderUsageTurnIndex(): number {
    const turns = this.host.getSession().turns
    for (let index = turns.length - 1; index >= 0; index -= 1) {
      const tokens = turns[index]?.metadata?.tokens
      if (tokens?.source === 'provider' || typeof tokens?.input === 'number') {
        return index
      }
    }
    return -1
  }

  async currentContextTokensWithTokenizerTail(): Promise<number> {
    const providerTokens = this.providerContextTokens()
    if (providerTokens <= 0) return 0
    const turns = this.host.getSession().turns
    const lastUsageIndex = this.findLastProviderUsageTurnIndex()
    if (lastUsageIndex < 0 || lastUsageIndex >= turns.length - 1) {
      return providerTokens
    }
    const tailTurns = turns.slice(lastUsageIndex + 1)
    const modelFacingTexts: string[] = []
    for (const turn of tailTurns) {
      if (turn.content) modelFacingTexts.push(turn.content)
      for (const tc of turn.toolCalls ?? []) {
        if (tc.name) modelFacingTexts.push(tc.name)
        if (tc.arguments && Object.keys(tc.arguments).length > 0) {
          modelFacingTexts.push(JSON.stringify(tc.arguments))
        }
      }
      for (const tr of turn.toolResults ?? []) {
        if (tr.output) modelFacingTexts.push(tr.output)
      }
    }
    if (modelFacingTexts.length === 0) {
      return providerTokens
    }
    const signal = this.host.getRunControl().getOperationSignal()
    const counts = await countContextTextTokens(modelFacingTexts, signal)
    signal?.throwIfAborted()
    const tailTokens = counts.reduce((sum, count) => sum + count, 0) + tailTurns.length * 4
    return providerTokens + tailTokens
  }

  async prepareContextWindow(): Promise<void> {
    const coord = this.host.getContextCoordinator()
    const session = this.host.getSession()
    if (coord.forceContextCompactionBeforeNextCall) {
      coord.forceContextCompactionBeforeNextCall = false
      await this.ensureContextWindow(true)
      coord.compressionPreparedTurnCount = session.turns.length
      return
    }

    const currentTurnCount = session.turns.length
    if (currentTurnCount === coord.compressionPreparedTurnCount) return
    const providerTokens = await this.currentContextTokensWithTokenizerTail()
    const settings = this.currentContextWindowSettings()
    const config = this.host.getConfig()
    const hardThreshold = autoCompactThreshold(settings.contextWindow, settings.maxOutputTokens, config.contextPolicy)
    const activeConfig = this.host.getStateProvider().getActiveConfig()
    const cacheTtlOptions = {
      provider: activeConfig?.provider,
      cacheTtl: (activeConfig as { cacheTtl?: '5m' | '1h' } | undefined)?.cacheTtl,
    }
    if ((providerTokens > 0 && providerTokens >= hardThreshold) || this.shouldCompactFromLocalSize()) {
      await this.ensureContextWindow(true)
    } else if (
      providerTokens > 0
      && providerTokens >= speculativeCompactThreshold(settings.contextWindow, settings.maxOutputTokens, config.contextPolicy)
      && coord.isPromptCacheWarm(undefined, cacheTtlOptions)
    ) {
      this.maybeStartSpeculativeCompaction()
    }
    coord.compressionPreparedTurnCount = session.turns.length
  }

  maybeStartSpeculativeCompaction(): void {
    const coord = this.host.getContextCoordinator()
    if (
      coord.isSpeculativeCompactionRunning()
      || coord.isCompacting()
      || coord.isModelSummaryCircuitOpen()
    ) {
      return
    }
    const stateProvider = this.host.getStateProvider()
    const activeConfig = stateProvider.getActiveConfig()
    if (!activeConfig?.apiKey) return
    const keepRecent = resolveContextPolicyProfile(this.host.getConfig().contextPolicy).keepRecentTurns
    const plan = planContextCompaction({
      turns: this.host.getSession().turns,
      keepRecent,
      segments: stateProvider.getContextSegments(),
      countTurnChars: turn => this.host.countTurnChars(turn),
    })
    if (!plan || plan.existingSegment) return
    const existingSpeculative = coord.getSpeculativeArtifact()
    if (
      existingSpeculative
      && existingSpeculative.startMessageId === plan.startMessageId
      && existingSpeculative.endMessageId === plan.endMessageId
    ) {
      return
    }

    const oldTurnsSnapshot = structuredClone(plan.oldTurns)
    const recentTurnsSnapshot = structuredClone(plan.recentTurns)
    const { startMessageId, endMessageId, originalCharCount } = plan

    coord.runSpeculativeCompaction(async signal => {
      const previousHandoff = this.getLatestContextHandoff()
      const workspace = await this.host.collectContinuationWorkspaceSnapshot(signal)
      if (signal.aborted || this.host.isDestroyed()) return
      const facts = collectContinuationHandoffFacts(oldTurnsSnapshot, recentTurnsSnapshot, workspace, previousHandoff?.facts)
      const summaryResult = await this.host.generateContinuationSummary(
        oldTurnsSnapshot,
        recentTurnsSnapshot,
        workspace,
        previousHandoff,
        facts,
      )
      if (signal.aborted || this.host.isDestroyed() || summaryResult.source !== 'model') return
      const segment: ContextSegment = {
        startMessageId,
        endMessageId,
        summary: summaryResult.text,
        isModelGenerated: true,
        kind: 'compact',
        originalCharCount,
        isValid: true,
        createdAt: Date.now(),
        coveredTurnIds: oldTurnsSnapshot.map(turn => turn.id),
        handoff: buildContextHandoff({
          oldTurns: oldTurnsSnapshot,
          recentTurns: recentTurnsSnapshot,
          workspace,
          previous: previousHandoff,
          modelSummary: summaryResult.text,
          startMessageId,
          endMessageId,
          source: 'compact',
          summarySource: 'model',
          facts,
        }),
      }
      const preservedFiles = coord.collectPreservedFiles(oldTurnsSnapshot)
      coord.setSpeculativeArtifact({
        startMessageId,
        endMessageId,
        coveredTurnIds: oldTurnsSnapshot.map(turn => turn.id),
        segment,
        preservedFiles,
        createdAt: Date.now(),
      })
    })
  }

  async ensureContextWindow(force = false): Promise<void> {
    if (!force) return
    const coord = this.host.getContextCoordinator()
    const activeConfig = this.host.getStateProvider().getActiveConfig()
    if (
      !coord.isRapidRefillCircuitOpen()
      && activeConfig?.apiKey
      && this.host.getContextManager().getCurrentContextUsage().source === 'provider'
    ) {
      this.host.emitNotification(
        'Context usage is high; compacting older conversation before the next model call.',
        'info',
      )
    }
    await this.performContextCompaction('compact')
  }

  async performContextCompaction(source: ContextReservoirEntry['source']): Promise<boolean> {
    return this.host.getContextCoordinator().runCompaction(() =>
      this.performContextCompactionInternal(source, this.host.isPartOfActiveRun()),
    )
  }

  async performContextCompactionInternal(
    source: ContextReservoirEntry['source'],
    partOfRun: boolean,
  ): Promise<boolean> {
    const config = this.host.getConfig()
    const session = this.host.getSession()
    const stateProvider = this.host.getStateProvider()
    const coord = this.host.getContextCoordinator()
    const modelSurface = this.host.getModelSurface()
    const runControl = this.host.getRunControl()

    if (source === 'compact' && coord.isRapidRefillCircuitOpen()) {
      this.host.emitNotification(
        'Context compaction paused after repeated rapid refills to prevent an infinite compaction loop.',
        'warning',
      )
      return false
    }

    // Phase 1 (auto-compaction / overflow recovery): prune stale tool results once
    // before paying for an LLM summary. If re-measured tokens drop safely below
    // hardThreshold, return early without full summarization.
    if (source === 'compact') {
      const settings = this.currentContextWindowSettings()
      const hardThreshold = autoCompactThreshold(settings.contextWindow, settings.maxOutputTokens, config.contextPolicy)
      const providerTokens = await this.currentContextTokensWithTokenizerTail()
      modelSurface.syncTurns(session.turns)
      const beforeProjected = modelSurface.projectTurns()
      const beforeFastTokens = beforeProjected.reduce((sum, turn) => sum + this.estimateTurnFastTokens(turn), 0)
      const hasLiveReadDedupStub = session.turns.some(turn =>
        turn.role === 'tool_result'
        && turn.toolResults?.some(r => r.name === 'read_file' && r.output.startsWith('[File ') && r.output.includes('unchanged since earlier read_file')),
      )
      const pruned = modelSurface.pruneStaleToolResults({
        keepRecentToolTurns: 6,
        minCharsToPrune: 600,
        deduplicateReads: !hasLiveReadDedupStub,
      })
      if (pruned) {
        const afterProjected = modelSurface.projectTurns()
        const afterFastTokens = afterProjected.reduce((sum, turn) => sum + this.estimateTurnFastTokens(turn), 0)
        const savedTokens = Math.max(0, beforeFastTokens - afterFastTokens)
        const postPruneTokens = providerTokens > 0
          ? Math.max(afterFastTokens, providerTokens - savedTokens)
          : afterFastTokens
        const safeTarget = Math.floor(hardThreshold * 0.90)
        const meetsOverflowFloor = !coord.contextLimitRetryInProgress
          || savedTokens >= Math.max(2_000, Math.floor(hardThreshold * 0.10))
        if (savedTokens > 0 && postPruneTokens < safeTarget && meetsOverflowFloor) {
          session.modelSurface = modelSurface.getState()
          this.host.getContextManager().reset()
          this.host.getCacheMonitor().resetBaseline()
          this.warmRequestPrefixes.clear()
          coord.cancelSpeculativeCompaction()
          coord.recordCompactionCompleted()
          return true
        }
      }
    }

    const keepRecent = resolveContextPolicyProfile(config.contextPolicy).keepRecentTurns
    const plan = planContextCompaction({
      turns: session.turns,
      keepRecent,
      segments: stateProvider.getContextSegments(),
      countTurnChars: turn => this.host.countTurnChars(turn),
      allowAdaptiveTailShrink: source === 'compact',
    })
    if (!plan) return false
    coord.cancelSpeculativeCompaction()
    modelSurface.flushSnapshots()
    let {
      oldTurns,
      recentTurns,
      startMessageId,
      endMessageId,
      originalCharCount,
      existingSegment,
    } = plan

    const compactionId = `context-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
    let preCompactInstructions: string | undefined
    if (this.host.hasHookRulesForEvent('PreCompact')) {
      try {
        const preCompact = await this.host.getHookEngine()!.evaluate({
          event: 'PreCompact',
          timestamp: Date.now(),
          sessionId: session.id,
          conversationId: config.conversationId,
          workspacePath: config.workspacePath,
          mode: config.mode,
          metadata: { compactionId, source, oldTurnCount: oldTurns.length },
        }, { signal: partOfRun ? runControl.getOperationSignal() : undefined })
        if (preCompact.decision === 'block' || preCompact.decision === 'deny' || preCompact.stopped) {
          return false
        }
        if (preCompact.additionalContext?.trim()) {
          preCompactInstructions = preCompact.additionalContext.trim()
        }
      } catch {
        // Non-fatal lifecycle hook evaluation
      }
    }

    const speculativeHit = !existingSegment && !preCompactInstructions
      ? coord.consumeMatchingSpeculativeArtifact(startMessageId, oldTurns)
      : null
    let speculativePreservedFiles: PreservedContextFile[] | undefined
    if (speculativeHit) {
      const coveredLen = speculativeHit.coveredTurnIds.length
      if (coveredLen < oldTurns.length) {
        const extraTail = oldTurns.slice(coveredLen)
        oldTurns = oldTurns.slice(0, coveredLen)
        recentTurns = [...extraTail, ...recentTurns]
        endMessageId = speculativeHit.endMessageId
        originalCharCount = oldTurns.reduce((sum, turn) => sum + this.host.countTurnChars(turn), 0)
      }
      existingSegment = speculativeHit.segment
      speculativePreservedFiles = speculativeHit.preservedFiles
    }

    const startedAt = Date.now()
    const scope = coord.beginCompaction({
      id: compactionId,
      phase: 'started',
      source,
      startedAt,
      updatedAt: startedAt,
      elapsedMs: 0,
      startMessageId,
      endMessageId,
      oldTurnCount: oldTurns.length,
      originalCharCount,
      progress: 0,
      recoverable: true,
    }, partOfRun ? controller => runControl.linkOperation(controller) : undefined)
    const signal = scope.signal
    let committed = false
    try {
      if (partOfRun) this.host.setRunState('compacting', { detail: 'Preparing a durable context handoff' })
      coord.updateCompactionState('summarizing', {
        progress: 0.12,
        detail: existingSegment && !preCompactInstructions ? 'Restoring the previous handoff' : 'Summarizing older turns',
      }, 'context:compaction_summarizing')
      const previousHandoff = this.getLatestContextHandoff()
      const workspace = await this.host.collectContinuationWorkspaceSnapshot(signal)
      if (signal.aborted) throw coord.createCompactionAbortError()
      const facts = collectContinuationHandoffFacts(oldTurns, recentTurns, workspace, previousHandoff?.facts)
      const summaryResult = existingSegment && !preCompactInstructions
        ? { text: existingSegment.summary, source: 'reused' as const }
        : await this.host.generateContinuationSummary(oldTurns, recentTurns, workspace, previousHandoff, facts, preCompactInstructions)
      if (signal.aborted) throw coord.createCompactionAbortError()
      if (summaryResult.source === 'deterministic') {
        coord.updateCompactionState('fallback', {
          progress: 0.58,
          summarySource: summaryResult.source,
          detail: 'Model summary unavailable; using deterministic handoff',
        }, 'context:compaction_fallback')
      }

      const nextSegment: ContextSegment = existingSegment?.handoff && !preCompactInstructions ? existingSegment : {
        startMessageId,
        endMessageId,
        summary: summaryResult.text,
        isModelGenerated: summaryResult.source === 'model',
        kind: 'compact',
        originalCharCount,
        isValid: true,
        createdAt: Date.now(),
        ...existingSegment,
        coveredTurnIds: oldTurns.map(turn => turn.id),
        handoff: buildContextHandoff({
          oldTurns,
          recentTurns,
          workspace,
          previous: previousHandoff,
          modelSummary: summaryResult.text,
          startMessageId,
          endMessageId,
          source,
          summarySource: summaryResult.source,
          facts,
        }),
      }

      coord.updateCompactionState('committing', {
        progress: 0.72,
        summarySource: summaryResult.source,
        detail: 'Writing the compacted context checkpoint',
      }, 'context:compaction_committing')
      if (signal.aborted) throw coord.createCompactionAbortError()

      const activeTurns = [...session.turns.filter(turn => turn.role === 'system'), ...recentTurns]
      const preservedFiles = speculativePreservedFiles ?? coord.collectPreservedFiles(oldTurns)
      const recordedSegment = nextSegment
      coord.updateCompactionState('completed', {
        progress: 1,
        summarySource: summaryResult.source,
        detail: 'Context handoff committed; original turns remain in history',
        recoverable: false,
      }, 'context:compaction_completed', state => {
        this.host.commitContextCheckpoint({
          state,
          segment: recordedSegment,
          snapshotAnchor: modelSurfaceSnapshotAnchor(activeTurns),
          runId: partOfRun ? this.host.getCurrentRunId() ?? undefined : undefined,
        })
        committed = true
        if (existingSegment !== nextSegment) {
          stateProvider.setContextSegments(stateProvider.getContextSegments().map(segment =>
            segment.startMessageId === startMessageId && segment.endMessageId === endMessageId ? nextSegment : segment,
          ).concat(existingSegment ? [] : [nextSegment]))
        }
        coord.addReservoirEntry(
          startMessageId,
          endMessageId,
          oldTurns,
          source,
          turn => this.host.countTurnChars(turn),
          originalCharCount,
        )
        coord.pendingCompactionFiles = preservedFiles.length
          ? { compactionId: state.id, files: preservedFiles }
          : undefined
        session.turns = activeTurns
        modelSurface.replaceConversationTurns(activeTurns, 'context_compaction')
        this.host.getToolCallLifecycle().invalidateReadResults()
        this.host.getObservedFiles().retainPreservedFiles(preservedFiles, config.workspacePath)
        session.modelSurface = modelSurface.getState()
        this.host.getContextManager().reset()
        this.host.getCacheMonitor().resetBaseline()
        this.warmRequestPrefixes.clear()
        if (source === 'compact') {
          coord.recordCompactionCompleted()
        }
      })
      if (existingSegment !== nextSegment) this.host.emitSegmentCreated(recordedSegment)
      if (this.host.hasHookRulesForEvent('PostCompact')) {
        try {
          await this.host.getHookEngine()!.evaluate({
            event: 'PostCompact',
            timestamp: Date.now(),
            sessionId: session.id,
            conversationId: config.conversationId,
            workspacePath: config.workspacePath,
            mode: config.mode,
            metadata: {
              compactionId,
              source,
              summarySource: summaryResult.source,
              compact_summary: nextSegment.summary,
            },
          }, { signal })
        } catch {
          // Non-fatal lifecycle hook evaluation
        }
      }
      if (partOfRun) this.host.setRunState('thinking', { detail: 'Continuing after context compaction' })
      return true
    } catch (error) {
      if (committed) throw error
      const interrupted = signal.aborted || (error as { aborted?: boolean })?.aborted === true
      const paused = runControl.isPauseSignal(signal) || runControl.isPauseInterruption(error)
      const message = error instanceof Error ? error.message : String(error)
      coord.updateCompactionState(interrupted ? 'interrupted' : 'failed', {
        detail: interrupted ? 'Compaction interrupted; original turns were preserved' : 'Compaction failed; retry is available',
        error: interrupted ? undefined : message.slice(0, 500),
        recoverable: true,
      }, interrupted ? 'context:compaction_interrupted' : 'context:compaction_failed')
      if (interrupted && partOfRun && !paused) {
        this.host.setRunState('aborting', { detail: 'Context compaction interrupted; original turns preserved' })
      }
      if (paused) throw signal.reason instanceof Error ? signal.reason : createAgentRunInterruption('pause')
      if (interrupted) throw coord.createCompactionAbortError()
      throw error
    } finally {
      scope.close()
    }
  }

  getLatestContextHandoff(): ContextHandoff | null {
    return this.host.getStateProvider().getContextSegments()
      .filter(segment => segment.isValid && segment.handoff)
      .sort((a, b) => (b.handoff?.createdAt ?? b.createdAt ?? 0) - (a.handoff?.createdAt ?? a.createdAt ?? 0))[0]?.handoff ?? null
  }

  async collectContinuationWorkspaceSnapshot(signal?: AbortSignal): Promise<ContinuationWorkspaceSnapshot> {
    const workspacePath = this.host.getConfig().workspacePath || ''
    await Promise.all([
      this.host.maybeRefreshWorkspaceMemory(signal),
      this.host.isGitEnabled() ? this.host.refreshGitStatus() : Promise.resolve(),
    ])
    const taskManager = this.host.getTaskManager()
    return {
      workspacePath,
      gitStatus: this.host.getCachedGitStatus(),
      workspaceMemory: this.host.getWorkspaceMemoryText(),
      taskTree: taskManager.getFullTree(),
      activeTask: taskManager.getActiveTaskContext(),
    }
  }

  async generateContinuationSummary(
    oldTurns: AgentTurn[],
    recentTurns: AgentTurn[],
    workspace: ContinuationWorkspaceSnapshot,
    previousHandoff: ContextHandoff | null,
    facts: ContextHandoffFacts,
    customInstructions?: string,
  ): Promise<{ text: string; source: 'model' | 'deterministic' }> {
    const coord = this.host.getContextCoordinator()
    const config = this.host.getConfig()
    const activeConfig = this.host.getStateProvider().getActiveConfig()
    const effectiveFacts: ContextHandoffFacts = customInstructions
      ? {
          ...facts,
          decisions: [
            ...facts.decisions,
            {
              toolCallId: 'pre-compact-hook',
              question: 'PreCompact custom preservation instructions',
              answer: customInstructions,
            },
          ],
        }
      : facts
    const deterministic = (): { text: string; source: 'deterministic' } => ({
      text: buildDeterministicContinuationSummary(effectiveFacts, previousHandoff?.modelSummary),
      source: 'deterministic',
    })

    if (!activeConfig || !activeConfig.apiKey || coord.isModelSummaryCircuitOpen()) {
      return deterministic()
    }

    const evidence = buildContinuationEvidence(oldTurns, recentTurns, workspace, previousHandoff)
    const customBlock = customInstructions
      ? `\n\n<custom_compaction_instructions>\n${customInstructions}\n</custom_compaction_instructions>`
      : ''
    const summaryMaxTokens = continuationSummaryTokenBudget(
      evidence.length + customBlock.length,
      config.contextPolicy,
      config.contextPolicy === 'qualityFirst' ? 8_000 : 6_000,
    )

    const allCompactionTurns = [...oldTurns, ...recentTurns]
    const buildTailTurnsForWarmPrefix = (capturedTurnIds: ReadonlySet<string>): string | undefined => {
      const missingTurns = allCompactionTurns.filter(turn => !capturedTurnIds.has(turn.id))
      if (missingTurns.length === 0) return undefined
      return missingTurns.slice(-12).map(turn => {
        const toolSummary = turn.toolCalls?.length
          ? ` [tools: ${turn.toolCalls.map(tc => tc.name).join(', ')}]`
          : turn.toolResults?.length
            ? ` [results: ${turn.toolResults.map(tr => `${tr.name}:${tr.isError ? 'err' : 'ok'}`).join(', ')}]`
            : ''
        const text = (turn.content || '').slice(0, 1_500)
        return `[${turn.role}:${turn.id}]${toolSummary} ${text}`.trim()
      }).join('\n')
    }

    try {
      const candidate = await this.host.requestContinuationSummary(
        activeConfig,
        {
          cold: `${buildContinuationSummaryPrompt(evidence)}${customBlock}`,
          warm: warmEntry => `${buildWarmPrefixContinuationSummaryPrompt(workspace, undefined, {
            previousHandoff,
            tailTurnsText: buildTailTurnsForWarmPrefix(warmEntry.capturedTurnIds),
          })}${customBlock}`,
        },
        summaryMaxTokens,
      )
      const validation = validateContinuationSummary(candidate)
      const cleanedText = validation.text
        .replace(/<(?:think|thinking|reasoning|analysis|thought)(?:\s[^>]*)?>[\s\S]*?<\/(?:think|thinking|reasoning|analysis|thought)>/gi, '')
        .trim()
      const plainMeaningful = cleanedText.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
      if (validation.valid || plainMeaningful.length >= 48) {
        coord.recordModelSummaryOutcome(true)
        return { text: cleanedText, source: 'model' }
      }
      coord.recordModelSummaryOutcome(false)
    } catch (error) {
      if (coord.getCompactionSignal()?.aborted || (error as { aborted?: boolean })?.aborted === true) {
        throw coord.createCompactionAbortError()
      }
      coord.recordModelSummaryOutcome(false)
      return deterministic()
    }
    return deterministic()
  }

  getUsableWarmRequestPrefix(protocol: ModelProtocol, config: APIConfig): WarmRequestPrefix | undefined {
    const entry = this.warmRequestPrefixes.get(protocol)
    if (!entry) return undefined
    if (entry.model && config.defaultModel && entry.model !== config.defaultModel) return undefined
    if (entry.baseUrl && config.baseUrl && entry.baseUrl !== config.baseUrl) return undefined
    const cacheTtl = (config as { cacheTtl?: '5m' | '1h' }).cacheTtl
    const ttlMs = config.provider === 'anthropic'
      ? (cacheTtl === '1h' ? 60 * 60_000 : 5 * 60_000)
      : 30 * 60_000
    if (Date.now() - entry.capturedAt >= ttlMs) {
      this.warmRequestPrefixes.delete(protocol)
      return undefined
    }
    return entry
  }

  rememberWarmRequestPrefix(protocol: ModelProtocol, body: Record<string, unknown>, config?: APIConfig): void {
    const activeConfig = config ?? this.host.getStateProvider().getActiveConfig()
    this.warmRequestPrefixes.set(protocol, {
      protocol,
      body: structuredClone(body),
      model: activeConfig?.defaultModel,
      baseUrl: activeConfig?.baseUrl,
      capturedAt: Date.now(),
      capturedTurnIds: new Set(this.host.getSession().turns.filter(turn => turn.role !== 'system').map(turn => turn.id)),
    })
  }

  async requestContinuationSummary(
    config: APIConfig,
    prompts: string | { cold: string; warm: string | ((entry: WarmRequestPrefix) => string) },
    maxTokens: number,
  ): Promise<string> {
    const requestId = randomUUID()
    const protocols = orderProtocolsWithCache(
      config,
      planModelProtocols(
        config.provider,
        config.defaultModel,
        config.modelCapabilities?.supportedEndpoints,
        config.baseUrl,
      ),
    )
    const coord = this.host.getContextCoordinator()
    const runControl = this.host.getRunControl()
    const attempts: ModelProtocolAttempt[] = []
    for (const protocol of protocols) {
      const adapter = getModelProviderAdapter(protocol)
      const warmEntry = this.getUsableWarmRequestPrefix(protocol, config)
      const warmPrefix = warmEntry?.body
      const prompt = typeof prompts === 'string'
        ? prompts
        : (warmEntry
            ? (typeof prompts.warm === 'function' ? prompts.warm(warmEntry) : prompts.warm)
            : prompts.cold)
      const { url, headers, body } = adapter.prepareSummary({
        config,
        prompt,
        maxTokens,
        systemPrompt: CONTINUATION_SUMMARY_SYSTEM_PROMPT,
        warmPrefix,
      })

      const result = await this.host.sendCompactionAttempt(requestId, protocol, config, url, headers, body, {
        signal: coord.getCompactionSignal() || runControl.getRunSignal(),
        timeoutMs: CONTEXT_COMPACTION_REQUEST_TIMEOUT_MS,
      })
      if (result.success && result.data) {
        const text = adapter.readSummary(result.data).text
        if (text.trim()) {
          recordWorkingProtocol(config, protocol)
          return text
        }
        const shapeError = new ModelProtocolRequestError('Continuation summary response omitted text content', {
          protocol,
          url,
          kind: 'response_shape',
        })
        attempts.push(toProtocolAttempt(shapeError))
        continue
      }

      const error = new ModelProtocolRequestError(result.error || 'Continuation summary request failed', {
        protocol,
        url,
        status: result.status,
        retryAfterMs: result.retryAfterMs,
      })
      attempts.push(toProtocolAttempt(error))
      if (!shouldFallbackProtocol(error)) break
    }
    throw new Error(formatProtocolFailure(attempts))
  }

  async buildPreservedFilesContext(sourceFiles: PreservedContextFile[]): Promise<string> {
    const workspace = this.host.getConfig().workspacePath
    const readTool = this.host.resolveToolDefinition('read_file')
    if (!workspace || !readTool) return ''
    const files = sourceFiles.filter(({ path }) => isWorkspaceRelativeFile(workspace, path)
      && !this.host.validateToolCall({ id: 'compaction-file-evidence', name: 'read_file', arguments: { path } }, readTool))
    if (!files.length) return ''
    const signal = this.host.getRunControl().getOperationSignal()
    const versions = await observeWorkspaceFileVersions(
      this.host.getToolExecutor(),
      workspace,
      files.filter(file => file.sourceVersion).map(file => file.path),
      signal,
    )
    signal?.throwIfAborted()

    const currentReads = new Set<string>()
    for (const turn of this.host.getSession().turns) {
      for (const result of turn.toolResults ?? []) {
        if (result.retrieval?.operation !== 'read_file' || toolResultExecutionStatus(result) !== 'completed') continue
        for (const resource of result.retrieval.resources) {
          if (resource.sourceVersion && versions.get(resource.path) === resource.sourceVersion) currentReads.add(resource.path)
        }
      }
    }
    const parts: string[] = []
    for (const file of files) {
      if (currentReads.has(file.path)) continue
      const path = escapeXml(file.path).replaceAll('"', '&quot;')
      const version = versions.get(file.path)
      if (version && version === file.sourceVersion) {
        parts.push(`<file path="${path}" state="verified" source_version="${file.sourceVersion}">\n${escapeXml(file.content)}\n</file>`)
      } else {
        const state = version && file.sourceVersion ? 'changed' : 'unconfirmed'
        parts.push(`<file path="${path}" state="${state}">Earlier excerpt omitted. Use read_file to refresh the evidence.</file>`)
      }
    }
    return parts.length
      ? ['<recent_files>', 'File observations carried from before context compression. Verified excerpts matched at request preparation.', ...parts, '</recent_files>'].join('\n\n')
      : ''
  }

  prepareModelSurfaceForRequest(
    activeConfig: APIConfig,
    activeModel: APIModel | null,
    preservedFilesContext: string | undefined,
    activatedSkills?: Array<{ id: string; content: string }>,
  ): AgentTurn[] {
    const session = this.host.getSession()
    const coord = this.host.getContextCoordinator()
    const modelSurface = this.host.getModelSurface()
    const coldCacheTtlExpired = coord.shouldColdCachePrune(undefined, {
      provider: activeConfig.provider,
      cacheTtl: (activeConfig as { cacheTtl?: '5m' | '1h' }).cacheTtl,
    })
    const coldCachePrune = this.host.getPendingColdCachePrune() || coldCacheTtlExpired
    this.host.setPendingColdCachePrune(false)
    // Never run rolling mid-history micro-compaction on normal turns while the
    // prompt cache is hot. Stale tool result pruning runs ONLY when the cache
    // is already cold (coldCachePrune) or inside Phase 1 of performContextCompaction().
    const prepared = coord.prepareModelSurface({
      modelSurface,
      candidateTurns: session.turns,
      workExecutionContext: this.host.buildWorkExecutionContext(),
      activatedSkills,
      preservedFilesContext,
      currentRunId: this.host.getCurrentRunId() || undefined,
      supportsVision: activeConfig.modelCapabilities?.vision ?? activeModel?.supportsVision ?? false,
      coldCachePrune,
    })
    session.modelSurface = prepared.state
    return prepared.turns
  }

  buildApiMessages(
    systemPrompt: string,
    provider: 'openai' | 'anthropic',
    surfaceTurns: readonly AgentTurn[] = this.host.getModelSurface().projectTurns(),
    signal?: AbortSignal,
  ): Promise<Array<Record<string, unknown>>> {
    const config = this.host.getConfig()
    const stateProvider = this.host.getStateProvider()
    const activeConfig = stateProvider.getActiveConfig()
    const activeModel = stateProvider.getActiveModel()
    const maxOutputTokens = config.maxTokens || activeModel?.maxTokens || 4096
    const contextWindow = activeModel?.contextWindow || activeConfig?.contextWindow || config.contextWindow || 200_000
    const policyProfile = resolveContextPolicyProfile(config.contextPolicy)
    const candidateTurns = projectTurnsForModelContext(surfaceTurns)

    const contextSegments = stateProvider.getContextSegments()

    return this.host.getContextManager().buildMessages(
      candidateTurns,
      systemPrompt,
      contextWindow,
      provider,
      maxOutputTokens,
      contextSegments,
      policyProfile,
      activeModel?.id || activeConfig?.defaultModel,
      activeConfig?.modelCapabilities?.vision ?? activeModel?.supportsVision ?? false,
      signal,
    )
  }
}
