import { randomUUID } from 'node:crypto'
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  writeSync,
} from 'node:fs'
import { join } from 'node:path'
import type { AgentTurn } from '@kailoongos/contracts/agentTypes'
import {
  SESSION_TREE_V3_SCHEMA_VERSION,
  type ForkSessionOptionsV3,
  type ForkSessionResultV3,
  type SessionLineageV3,
  type SessionTreeBridge,
  type SessionTreeCompactionEntry,
  type SessionTreeEntryV3,
  type SessionTreeFileLineV3,
  type SessionTreeHeaderV3,
  type SessionTreeProjectionV3,
  type SessionTreeSnapshotV3,
  type SessionTreeTurnEntry,
} from '@kailoongos/contracts/sessionTreeTypes'

const V3_FILE_SUFFIX = '.v3.jsonl'
const HEADER_READ_CHUNK_BYTES = 4096
const HEADER_READ_MAX_BYTES = 64 * 1024

export interface SessionTreeOpenOptionsV3 {
  title?: string
  parentSessionId?: string | null
  forkedFromTurnId?: string | null
}

function isSkippableLinearTurn(turn: AgentTurn): boolean {
  if (turn.role === 'system') return true
  const internalKind = turn.metadata?.internalKind
  return (
    internalKind === 'world_state_delta'
    || internalKind === 'branch_summary'
    || internalKind === 'compaction_summary'
  )
}

function indexEntries(entries: readonly SessionTreeEntryV3[]): Map<string, SessionTreeEntryV3> {
  const byId = new Map<string, SessionTreeEntryV3>()
  for (const entry of entries) {
    byId.set(entry.id, entry)
  }
  return byId
}

function sanitizeFileSegment(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '')
  return cleaned || 'session'
}

function generateEntryId(prefix: string): string {
  return `${prefix}_${randomUUID().slice(0, 12)}`
}

function normalizeOpenOptions(
  options?: string | SessionTreeOpenOptionsV3,
): SessionTreeOpenOptionsV3 {
  if (typeof options === 'string') {
    return { title: options }
  }
  return options ?? {}
}

function headerToLineage(header: SessionTreeHeaderV3): SessionLineageV3 {
  return {
    sessionId: header.sessionId,
    workspacePath: header.workspacePath,
    ...(header.title !== undefined ? { title: header.title } : {}),
    parentSessionId: header.parentSessionId ?? null,
    forkedFromTurnId: header.forkedFromTurnId ?? null,
    createdAt: header.createdAt,
  }
}

function isValidHeaderLine(value: unknown): value is SessionTreeHeaderV3 {
  if (!value || typeof value !== 'object') return false
  const record = value as Record<string, unknown>
  return (
    record.type === 'session_header'
    && record.schemaVersion === SESSION_TREE_V3_SCHEMA_VERSION
    && typeof record.sessionId === 'string'
    && typeof record.workspacePath === 'string'
    && typeof record.createdAt === 'number'
    && (record.title === undefined || typeof record.title === 'string')
    && (record.parentSessionId === undefined || record.parentSessionId === null || typeof record.parentSessionId === 'string')
    && (record.forkedFromTurnId === undefined || record.forkedFromTurnId === null || typeof record.forkedFromTurnId === 'string')
  )
}

function isValidEntryLine(value: unknown): value is SessionTreeFileLineV3 {
  if (!value || typeof value !== 'object') return false
  const record = value as Record<string, unknown>
  if (record.type === 'session_header') {
    return isValidHeaderLine(record)
  }
  return (
    typeof record.id === 'string'
    && (record.parentId === null || typeof record.parentId === 'string')
    && typeof record.timestamp === 'number'
    && (record.type === 'turn' || record.type === 'compaction')
  )
}

function readFirstLineSync(filePath: string): string | null {
  if (!existsSync(filePath)) return null
  const fd = openSync(filePath, 'r')
  try {
    const chunks: Buffer[] = []
    let totalBytes = 0
    while (totalBytes < HEADER_READ_MAX_BYTES) {
      const buf = Buffer.allocUnsafe(HEADER_READ_CHUNK_BYTES)
      const bytesRead = readSync(fd, buf, 0, HEADER_READ_CHUNK_BYTES, totalBytes)
      if (bytesRead <= 0) break
      const slice = buf.subarray(0, bytesRead)
      const newlineIdx = slice.indexOf(0x0a) // '\n'
      if (newlineIdx >= 0) {
        chunks.push(slice.subarray(0, newlineIdx))
        break
      }
      chunks.push(slice)
      totalBytes += bytesRead
    }
    const line = Buffer.concat(chunks).toString('utf8').replace(/\r$/, '').trim()
    return line || null
  } finally {
    closeSync(fd)
  }
}

function readLineageFromFile(filePath: string): SessionLineageV3 | null {
  try {
    const firstLine = readFirstLineSync(filePath)
    if (!firstLine) return null
    const parsed: unknown = JSON.parse(firstLine)
    if (!isValidHeaderLine(parsed)) return null
    return headerToLineage(parsed)
  } catch {
    return null
  }
}

/**
 * Reads only the first JSONL header line of a V3 session file to extract lineage metadata.
 */
export function readSessionLineageV3(
  treeRoot: string,
  sessionId: string,
): SessionLineageV3 | null {
  const filePath = join(treeRoot, `${sanitizeFileSegment(sessionId)}${V3_FILE_SUFFIX}`)
  return readLineageFromFile(filePath)
}

/**
 * Lists lineage metadata for all `*.v3.jsonl` sessions in `treeRoot` by reading
 * only the first header line of each file.
 */
export function listSessionLineagesV3(treeRoot: string): SessionLineageV3[] {
  if (!existsSync(treeRoot)) return []
  const lineages: SessionLineageV3[] = []
  for (const name of readdirSync(treeRoot)) {
    if (!name.endsWith(V3_FILE_SUFFIX)) continue
    const lineage = readLineageFromFile(join(treeRoot, name))
    if (lineage) {
      lineages.push(lineage)
    }
  }
  lineages.sort((a, b) => a.createdAt - b.createdAt || a.sessionId.localeCompare(b.sessionId))
  return lineages
}

/**
 * Walks `parentId` from `leafId` to root with cycle detection,
 * returning entries in root-to-leaf order.
 */
export function getSessionTreePath(
  entries: readonly SessionTreeEntryV3[],
  leafId: string | null,
): SessionTreeEntryV3[] {
  if (!leafId) return []
  const byId = indexEntries(entries)
  const visited = new Set<string>()
  const reversed: SessionTreeEntryV3[] = []
  let currentId: string | null = leafId

  while (currentId) {
    if (visited.has(currentId)) break
    const entry = byId.get(currentId)
    if (!entry) break
    visited.add(currentId)
    reversed.push(entry)
    currentId = entry.parentId
  }

  reversed.reverse()
  return reversed
}

/**
 * Projects the active path from `leafId` to root into `AgentTurn[]`.
 * Respects lossless `compaction` entries by emitting a synthetic compaction
 * summary turn followed by kept turns from `firstKeptEntryId` onward.
 */
export function projectSessionTreePath(
  entries: readonly SessionTreeEntryV3[],
  leafId: string | null,
): SessionTreeProjectionV3 {
  const path = getSessionTreePath(entries, leafId)
  const pathEntryIds = path.map(entry => entry.id)

  let latestCompactionIndex = -1
  let latestCompaction: SessionTreeCompactionEntry | null = null
  for (let i = path.length - 1; i >= 0; i--) {
    const entry = path[i]!
    if (entry.type === 'compaction') {
      latestCompactionIndex = i
      latestCompaction = entry
      break
    }
  }

  const turns: AgentTurn[] = []
  if (latestCompaction) {
    turns.push({
      id: latestCompaction.id,
      role: 'user',
      content: `<compaction_summary tokens_before="${latestCompaction.tokensBefore}">\n${latestCompaction.summary}\n</compaction_summary>`,
      timestamp: latestCompaction.timestamp,
      metadata: {
        internal: true,
        internalKind: 'compaction_summary',
        isSyntheticContext: true,
      },
    })
    const keptIndex = path.findIndex(entry => entry.id === latestCompaction.firstKeptEntryId)
    const startIndex = keptIndex >= 0 ? keptIndex : latestCompactionIndex + 1
    for (let i = startIndex; i < path.length; i++) {
      const entry = path[i]!
      if (entry.type === 'turn') {
        turns.push(entry.turn)
      }
    }
  } else {
    for (const entry of path) {
      if (entry.type === 'turn') {
        turns.push(entry.turn)
      }
    }
  }

  return {
    leafId,
    pathEntryIds,
    turns,
    compactionEntryId: latestCompaction?.id ?? null,
  }
}

/**
 * Append-only V3 Session Store backed by `<treeRoot>/<sessionId>.v3.jsonl`.
 * Supports independent session forking where each forked session gets its own
 * JSONL file linked via `parentSessionId` and `forkedFromTurnId`.
 */
export class SessionTreeStoreV3 implements SessionTreeBridge {
  readonly treeRoot: string
  readonly filePath: string
  readonly sessionId: string
  private readonly header: SessionTreeHeaderV3
  private readonly entries: SessionTreeEntryV3[] = []
  private readonly entryById = new Map<string, SessionTreeEntryV3>()
  private activeLeafId: string | null = null

  private constructor(treeRoot: string, filePath: string, header: SessionTreeHeaderV3) {
    this.treeRoot = treeRoot
    this.filePath = filePath
    this.sessionId = header.sessionId
    this.header = header
  }

  static open(
    treeRoot: string,
    sessionId: string,
    workspacePath: string,
    options?: string | SessionTreeOpenOptionsV3,
  ): SessionTreeStoreV3 {
    mkdirSync(treeRoot, { recursive: true })
    const opts = normalizeOpenOptions(options)
    const filePath = join(treeRoot, `${sanitizeFileSegment(sessionId)}${V3_FILE_SUFFIX}`)

    if (existsSync(filePath)) {
      const raw = readFileSync(filePath, 'utf8')
      const lines = raw.split(/\r?\n/)
      let parsedHeader: SessionTreeHeaderV3 | null = null
      const parsedEntries: SessionTreeEntryV3[] = []

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]?.trim()
        if (!line) continue
        try {
          const parsed: unknown = JSON.parse(line)
          if (!isValidEntryLine(parsed)) continue
          if (parsed.type === 'session_header') {
            parsedHeader = parsed
          } else {
            parsedEntries.push(parsed)
          }
        } catch {
          // Crash recovery: tolerate malformed or partial trailing JSONL line.
          const remainingNonEmpty = lines.slice(i + 1).some(rest => rest.trim().length > 0)
          if (!remainingNonEmpty) break
        }
      }

      const header: SessionTreeHeaderV3 = parsedHeader ?? {
        type: 'session_header',
        schemaVersion: SESSION_TREE_V3_SCHEMA_VERSION,
        sessionId,
        workspacePath,
        ...(opts.title !== undefined ? { title: opts.title } : {}),
        parentSessionId: opts.parentSessionId ?? null,
        forkedFromTurnId: opts.forkedFromTurnId ?? null,
        createdAt: Date.now(),
      }
      const store = new SessionTreeStoreV3(treeRoot, filePath, header)
      for (const entry of parsedEntries) {
        store.applyEntryInMemory(entry)
      }
      return store
    }

    const header: SessionTreeHeaderV3 = {
      type: 'session_header',
      schemaVersion: SESSION_TREE_V3_SCHEMA_VERSION,
      sessionId,
      workspacePath,
      ...(opts.title !== undefined ? { title: opts.title } : {}),
      parentSessionId: opts.parentSessionId ?? null,
      forkedFromTurnId: opts.forkedFromTurnId ?? null,
      createdAt: Date.now(),
    }
    const store = new SessionTreeStoreV3(treeRoot, filePath, header)
    store.appendLineToDisk(header)
    return store
  }

  getHeader(): SessionTreeHeaderV3 {
    return { ...this.header }
  }

  getLineage(): SessionLineageV3 {
    return headerToLineage(this.header)
  }

  getActiveLeafId(): string | null {
    return this.activeLeafId
  }

  getEntries(): readonly SessionTreeEntryV3[] {
    return this.entries
  }

  seedFromLinearTurns(turns: readonly AgentTurn[]): void {
    if (this.entries.length > 0) return
    for (const turn of turns) {
      if (isSkippableLinearTurn(turn)) continue
      this.appendTurn(turn)
    }
  }

  appendTurn(turn: AgentTurn): SessionTreeTurnEntry {
    const activePath = getSessionTreePath(this.entries, this.activeLeafId)
    for (const existing of activePath) {
      if (existing.type === 'turn' && (existing.id === turn.id || existing.turn.id === turn.id)) {
        return existing
      }
    }

    const entryId = this.entryById.has(turn.id) ? generateEntryId(turn.id) : turn.id
    const entry: SessionTreeTurnEntry = {
      type: 'turn',
      id: entryId,
      parentId: this.activeLeafId,
      timestamp: turn.timestamp,
      turn: structuredClone(turn),
    }
    this.commitEntry(entry)
    return entry
  }

  syncLinearTurns(turns: readonly AgentTurn[]): void {
    const activePath = getSessionTreePath(this.entries, this.activeLeafId)
    const activeTurnIds = new Set<string>()
    for (const entry of activePath) {
      activeTurnIds.add(entry.id)
      if (entry.type === 'turn') {
        activeTurnIds.add(entry.turn.id)
      }
    }

    for (const turn of turns) {
      if (isSkippableLinearTurn(turn)) continue
      if (activeTurnIds.has(turn.id)) continue
      this.appendTurn(turn)
      activeTurnIds.add(turn.id)
    }
  }

  forkToNewSession(options: ForkSessionOptionsV3): ForkSessionResultV3 {
    const newSessionId = options.newSessionId.trim()
    if (!newSessionId) {
      throw new Error('Cannot fork session: newSessionId must be non-empty')
    }
    if (newSessionId === this.sessionId) {
      throw new Error(`Cannot fork session "${this.sessionId}" onto the same sessionId`)
    }

    const targetPath = join(this.treeRoot, `${sanitizeFileSegment(newSessionId)}${V3_FILE_SUFFIX}`)
    if (existsSync(targetPath)) {
      throw new Error(`Cannot fork session: target session "${newSessionId}" already exists`)
    }

    const activePath = getSessionTreePath(this.entries, this.activeLeafId)
    let sliceEnd = activePath.length
    let forkedFromTurnId: string | null = null

    if (typeof options.fromTurnId === 'string') {
      const targetIndex = activePath.findIndex(
        entry => entry.type === 'turn' && (entry.turn.id === options.fromTurnId || entry.id === options.fromTurnId),
      )
      if (targetIndex < 0) {
        throw new Error(`Turn "${options.fromTurnId}" not found in session "${this.sessionId}"`)
      }
      sliceEnd = targetIndex + 1
      forkedFromTurnId = (activePath[targetIndex] as SessionTreeTurnEntry).turn.id
    }

    const copiedTurns: AgentTurn[] = []
    for (let i = 0; i < sliceEnd; i++) {
      const entry = activePath[i]!
      if (entry.type === 'turn') {
        copiedTurns.push(structuredClone(entry.turn))
      }
    }

    if (typeof options.fromTurnId !== 'string') {
      forkedFromTurnId = copiedTurns.length > 0 ? copiedTurns[copiedTurns.length - 1]!.id : null
    }

    const childStore = SessionTreeStoreV3.open(
      this.treeRoot,
      newSessionId,
      this.header.workspacePath,
      {
        ...(options.title !== undefined ? { title: options.title } : {}),
        parentSessionId: this.sessionId,
        forkedFromTurnId,
      },
    )

    for (const turn of copiedTurns) {
      childStore.appendTurn(turn)
    }

    return {
      sessionId: newSessionId,
      parentSessionId: this.sessionId,
      forkedFromTurnId,
      ...(options.title !== undefined ? { title: options.title } : {}),
      turns: copiedTurns,
      filePath: childStore.filePath,
    }
  }

  appendCompaction(
    summary: string,
    firstKeptEntryId: string,
    tokensBefore: number,
  ): SessionTreeCompactionEntry {
    if (!this.entryById.has(firstKeptEntryId)) {
      throw new Error(`Session tree entry "${firstKeptEntryId}" does not exist`)
    }
    const entry: SessionTreeCompactionEntry = {
      type: 'compaction',
      id: generateEntryId('compact'),
      parentId: this.activeLeafId,
      timestamp: Date.now(),
      summary,
      firstKeptEntryId,
      tokensBefore,
    }
    this.commitEntry(entry)
    return entry
  }

  getActiveProjection(): SessionTreeProjectionV3 {
    return projectSessionTreePath(this.entries, this.activeLeafId)
  }

  getSnapshot(): SessionTreeSnapshotV3 {
    let totalTurns = 0
    for (const entry of this.entries) {
      if (entry.type === 'turn') totalTurns += 1
    }
    return {
      sessionId: this.sessionId,
      schemaVersion: SESSION_TREE_V3_SCHEMA_VERSION,
      lineage: this.getLineage(),
      activeLeafId: this.activeLeafId,
      totalEntries: this.entries.length,
      totalTurns,
    }
  }

  private commitEntry(entry: SessionTreeEntryV3): void {
    this.appendLineToDisk(entry)
    this.applyEntryInMemory(entry)
  }

  private applyEntryInMemory(entry: SessionTreeEntryV3): void {
    this.entries.push(entry)
    this.entryById.set(entry.id, entry)
    this.activeLeafId = entry.id
  }

  private appendLineToDisk(line: SessionTreeFileLineV3): void {
    const fd = openSync(this.filePath, 'a')
    try {
      writeSync(fd, `${JSON.stringify(line)}\n`, undefined, 'utf8')
      try {
        fsyncSync(fd)
      } catch (error) {
        const code = (error as NodeJS.ErrnoException | undefined)?.code
        if (code !== 'EPERM' && code !== 'EINVAL') {
          throw error
        }
      }
    } finally {
      closeSync(fd)
    }
  }
}
