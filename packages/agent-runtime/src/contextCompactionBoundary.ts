import type { AgentTurn } from '@kailoongos/contracts/agentTypes'
import type { ContextSegment } from '@kailoongos/contracts/stateTypes'

export interface ContextCompactionPlan {
  oldTurns: AgentTurn[]
  recentTurns: AgentTurn[]
  startMessageId: string
  endMessageId: string
  originalCharCount: number
  existingSegment?: ContextSegment
}

export interface ContextCompactionPlanOptions {
  turns: readonly AgentTurn[]
  keepRecent: number
  segments: readonly ContextSegment[]
  countTurnChars(turn: AgentTurn): number
  allowAdaptiveTailShrink?: boolean
}

function cloneTurnForModelContext(turn: AgentTurn): AgentTurn {
  return {
    ...turn,
    toolCalls: turn.toolCalls?.map(toolCall => ({
      ...toolCall,
      arguments: { ...toolCall.arguments },
    })),
    toolResults: turn.toolResults?.map(toolResult => ({
      ...toolResult,
      attachments: toolResult.attachments?.map(attachment => ({ ...attachment })),
      changeSummary: toolResult.changeSummary ? { ...toolResult.changeSummary } : undefined,
    })),
    metadata: turn.metadata ? {
      ...turn.metadata,
      attachments: turn.metadata.attachments?.map(attachment => ({ ...attachment })),
      capabilities: turn.metadata.capabilities ? {
        items: turn.metadata.capabilities.items.map(item => ({ ...item })),
      } : undefined,
      thinking: turn.metadata.thinking ? { ...turn.metadata.thinking } : undefined,
      tokens: turn.metadata.tokens ? { ...turn.metadata.tokens } : undefined,
    } : undefined,
  }
}

export function projectTurnsForModelContext(turns: readonly AgentTurn[]): AgentTurn[] {
  return turns.map(cloneTurnForModelContext)
}

export function splitTurnsForCompaction(
  turns: readonly AgentTurn[],
  keepRecent: number,
): { oldTurns: AgentTurn[]; recentTurns: AgentTurn[] } {
  const initialIndex = Math.max(0, turns.length - Math.max(1, keepRecent))
  let splitIndex = initialIndex
  while (splitIndex > 0 && !isSafeCompactionSplitIndex(turns, splitIndex)) {
    splitIndex -= 1
  }
  if (splitIndex === 0) {
    for (let forward = initialIndex + 1; forward < turns.length; forward += 1) {
      if (isSafeCompactionSplitIndex(turns, forward)) {
        splitIndex = forward
        break
      }
    }
  }
  return {
    oldTurns: turns.slice(0, splitIndex),
    recentTurns: turns.slice(splitIndex),
  }
}

const isAnchorableTurn = (turn: AgentTurn) =>
  (turn.role === 'user' || turn.role === 'assistant')
  && turn.metadata?.internalKind !== 'world_state_delta'
  && turn.metadata?.internalKind !== 'subagent_completion'

function isSafeCompactionSplitIndex(turns: readonly AgentTurn[], splitIndex: number): boolean {
  if (splitIndex <= 0 || splitIndex >= turns.length) return false
  const firstRecent = turns[splitIndex]!
  if (firstRecent.role === 'tool_result' || firstRecent.metadata?.internalKind === 'world_state_delta') {
    return false
  }
  const pendingToolCallIds = new Set<string>()
  for (let i = 0; i < splitIndex; i += 1) {
    const turn = turns[i]!
    if (turn.role === 'assistant' && turn.toolCalls?.length) {
      for (const tc of turn.toolCalls) pendingToolCallIds.add(tc.id)
    }
    if (turn.role === 'tool_result' && turn.toolResults?.length) {
      for (const tr of turn.toolResults) pendingToolCallIds.delete(tr.toolCallId)
    }
  }
  if (pendingToolCallIds.size > 0) {
    for (let i = splitIndex; i < turns.length; i += 1) {
      const turn = turns[i]!
      if (turn.role === 'tool_result' && turn.toolResults?.length) {
        if (turn.toolResults.some(tr => pendingToolCallIds.has(tr.toolCallId))) {
          return false
        }
      }
    }
  }
  return true
}

function findAdaptiveTailSplit(turns: readonly AgentTurn[]): { oldTurns: AgentTurn[]; recentTurns: AgentTurn[] } | null {
  if (turns.length < 2) return null
  for (let splitIndex = turns.length - 1; splitIndex >= 1; splitIndex -= 1) {
    if (!isSafeCompactionSplitIndex(turns, splitIndex)) continue
    const oldTurns = turns.slice(0, splitIndex)
    if (!oldTurns.some(isAnchorableTurn)) continue
    return {
      oldTurns,
      recentTurns: turns.slice(splitIndex),
    }
  }
  return null
}

export function planContextCompaction(
  options: ContextCompactionPlanOptions,
): ContextCompactionPlan | null {
  const nonSystemTurns = options.turns.filter(turn => turn.role !== 'system')

  let split: { oldTurns: AgentTurn[]; recentTurns: AgentTurn[] } | null = null
  if (nonSystemTurns.length > options.keepRecent) {
    const standard = splitTurnsForCompaction(nonSystemTurns, options.keepRecent)
    if (standard.oldTurns.length > 0 && standard.oldTurns.some(isAnchorableTurn)) {
      split = standard
    }
  }
  if (!split && options.allowAdaptiveTailShrink) {
    split = findAdaptiveTailSplit(nonSystemTurns)
  }
  if (!split) return null

  const { oldTurns, recentTurns } = split
  const firstVisible = oldTurns.find(isAnchorableTurn)
  const lastVisible = [...oldTurns].reverse().find(isAnchorableTurn)
  if (!firstVisible || !lastVisible) return null

  const existingSegment = options.segments.find(segment =>
    segment.isValid
    && segment.summary.trim().length > 0
    && segment.startMessageId === firstVisible.id
    && segment.endMessageId === lastVisible.id
  )

  return {
    oldTurns,
    recentTurns,
    startMessageId: firstVisible.id,
    endMessageId: lastVisible.id,
    originalCharCount: oldTurns.reduce((sum, turn) => sum + options.countTurnChars(turn), 0),
    existingSegment,
  }
}
