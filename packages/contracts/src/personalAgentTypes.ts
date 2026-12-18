// ============================================================================
// Browser-safe Personal Agent contracts (Sentinel 5-tier permissions, 3-layer
// execution transparency, generative UI cards, lightweight reactions,
// behavioral rules, and taught skill routines).
// Zero Node built-in imports allowed in @kailoongos/contracts.
// ============================================================================

export type SentinelGrantScope =
  | 'allow-once'
  | 'allow-for-task'
  | 'allow-for-site'
  | 'always-allow'
  | 'deny'

export const SENTINEL_GRANT_SCOPES: readonly SentinelGrantScope[] = [
  'allow-once',
  'allow-for-task',
  'allow-for-site',
  'always-allow',
  'deny',
] as const

/**
 * Normalizes kebab-case (`allow-for-site`) or screaming-snake (`ALLOW_FOR_SITE`)
 * scope / decision values into a canonical `SentinelGrantScope`.
 * Explicit deny decisions always take precedence over permissive scopes.
 */
export function normalizeSentinelGrantScope(
  scope?: unknown,
  fallbackDecision?: unknown,
): SentinelGrantScope {
  if (fallbackDecision === false || scope === false) {
    return 'deny'
  }
  if (typeof fallbackDecision === 'string') {
    const dec = fallbackDecision.trim().toLowerCase().replace(/_/g, '-')
    if (dec === 'deny' || dec === 'denied' || dec === 'reject' || dec === 'rejected' || dec === 'no' || dec === 'false') {
      return 'deny'
    }
  }

  const candidate = typeof scope === 'string' && scope.trim()
    ? scope.trim()
    : typeof fallbackDecision === 'string' && fallbackDecision.trim()
      ? fallbackDecision.trim()
      : (scope === true || fallbackDecision === true ? 'allow-once' : '')

  const normalized = candidate.toLowerCase().replace(/_/g, '-')
  switch (normalized) {
    case 'allow-once':
    case 'allow':
    case 'once':
      return 'allow-once'
    case 'allow-for-task':
    case 'allow-task':
    case 'allow-run':
    case 'for-task':
      return 'allow-for-task'
    case 'allow-for-site':
    case 'allow-site':
    case 'for-site':
      return 'allow-for-site'
    case 'always-allow':
    case 'allow-always':
    case 'always':
      return 'always-allow'
    case 'deny':
    default:
      return 'deny'
  }
}

export type ThreeLayerPhase =
  | 'IDLE'
  | 'PLANNING'
  | 'WORKING'
  | 'BROWSING'
  | 'WAITING_APPROVAL'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED'

export type ThreeLayerStepStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'DONE'
  | 'FAILED'
  | 'WAITING_APPROVAL'

export interface ThreeLayerStep {
  id: string
  title: string
  detail?: string
  emoji?: string
  status: ThreeLayerStepStatus
  toolName?: string
  startedAt: number
  updatedAt: number
}

export interface LiveViewportState {
  url: string
  title: string
  domain?: string
  actionSummary?: string
  screenshotDataUrl?: string
  active: boolean
  updatedAt?: number
}

export interface ThreeLayerToolTraceEntry {
  toolCallId: string
  toolName: string
  input?: Record<string, unknown>
  output?: string
  isError?: boolean
  startedAt: number
  completedAt?: number
}

export interface ThreeLayerRunProjection {
  runId: string
  threadId: string
  /** Layer 1: Glanceable consumer phase, warm summary, and status emoji */
  phase: ThreeLayerPhase
  summary: string
  emoji: string
  /** Layer 2: Structured human-readable steps + live browser viewport */
  steps: ThreeLayerStep[]
  viewport?: LiveViewportState
  pendingApprovalId?: string
  steeredInstructions: string[]
  /** Layer 3: Raw tool call & result trace for deep inspection */
  rawTrace: ThreeLayerToolTraceEntry[]
  updatedAt: number
}

export interface DashedOptionsCardOption {
  id: string
  label: string
  value: string
}

export interface DashedOptionsCard {
  id: string
  kind: 'dashed_options'
  prompt?: string
  multiSelect?: boolean
  options: DashedOptionsCardOption[]
}

export interface DraftDiffCard {
  id: string
  kind: 'draft_diff'
  title: string
  channel?: string
  beforeText: string
  afterText: string
  confirmPrompt?: string
}

export interface ArtifactPreviewCard {
  id: string
  kind: 'artifact_preview'
  artifactId: string
  title: string
  artifactKind: string
  summary: string
}

export interface RoutineProposalCard {
  id: string
  kind: 'routine_proposal'
  title: string
  schedule: string
  steps: string[]
}

export interface ConnectorPromptCardItem {
  id: string
  name: string
  description: string
}

export interface ConnectorPromptCard {
  id: string
  kind: 'connector_prompt'
  title: string
  connectors: ConnectorPromptCardItem[]
}

export type GenerativeCard =
  | DashedOptionsCard
  | DraftDiffCard
  | ArtifactPreviewCard
  | RoutineProposalCard
  | ConnectorPromptCard

export type GenerativeCardKind = GenerativeCard['kind']

export interface MessageReaction {
  emoji: string
  actor: 'user' | 'assistant'
}

export type BehavioralRuleEnforcement = 'autonomous' | 'ask-sentinel' | 'forbidden'

export interface BehavioralRule {
  id: string
  directive: string
  enforcement: BehavioralRuleEnforcement
  enabled: boolean
}

export interface TaughtSkillRoutine {
  id: string
  title: string
  trigger: string
  demonstrationSummary: string
  steps: string[]
  createdAt: number
}
