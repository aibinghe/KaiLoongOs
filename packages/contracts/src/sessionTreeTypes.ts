import type { AgentTurn } from './agentTypes'

export const SESSION_TREE_V3_SCHEMA_VERSION = 3 as const

export interface SessionTreeHeaderV3 {
  type: 'session_header'
  schemaVersion: typeof SESSION_TREE_V3_SCHEMA_VERSION
  sessionId: string
  workspacePath: string
  title?: string
  parentSessionId?: string | null
  forkedFromTurnId?: string | null
  createdAt: number
}

export interface SessionLineageV3 {
  sessionId: string
  workspacePath: string
  title?: string
  parentSessionId: string | null
  forkedFromTurnId: string | null
  createdAt: number
}

export interface ForkSessionOptionsV3 {
  newSessionId: string
  title?: string
  fromTurnId?: string | null
}

export interface ForkSessionResultV3 {
  sessionId: string
  parentSessionId: string
  forkedFromTurnId: string | null
  title?: string
  turns: AgentTurn[]
  filePath: string
}

export interface SessionTreeEntryBase {
  id: string
  parentId: string | null
  timestamp: number
}

export interface SessionTreeTurnEntry extends SessionTreeEntryBase {
  type: 'turn'
  turn: AgentTurn
}

export interface SessionTreeCompactionEntry extends SessionTreeEntryBase {
  type: 'compaction'
  summary: string
  firstKeptEntryId: string
  tokensBefore: number
}

export type SessionTreeEntryV3 =
  | SessionTreeTurnEntry
  | SessionTreeCompactionEntry

export type SessionTreeFileLineV3 = SessionTreeHeaderV3 | SessionTreeEntryV3

export interface SessionTreeProjectionV3 {
  leafId: string | null
  pathEntryIds: string[]
  turns: AgentTurn[]
  compactionEntryId: string | null
}

export interface SessionTreeSnapshotV3 {
  sessionId: string
  schemaVersion: typeof SESSION_TREE_V3_SCHEMA_VERSION
  lineage: SessionLineageV3
  activeLeafId: string | null
  totalEntries: number
  totalTurns: number
}

/**
 * Decoupled bridge contract implemented by SessionTreeStoreV3 in @kailoongos/conversations
 * and consumed by AgentEngine in @kailoongos/agent-runtime without circular package edges.
 */
export interface SessionTreeBridge {
  readonly sessionId: string
  getLineage(): SessionLineageV3
  seedFromLinearTurns(turns: readonly AgentTurn[]): void
  syncLinearTurns(turns: readonly AgentTurn[]): void
  forkToNewSession(options: ForkSessionOptionsV3): ForkSessionResultV3
  appendCompaction(summary: string, firstKeptEntryId: string, tokensBefore: number): SessionTreeCompactionEntry
  getActiveProjection(): SessionTreeProjectionV3
  getSnapshot(): SessionTreeSnapshotV3
}
