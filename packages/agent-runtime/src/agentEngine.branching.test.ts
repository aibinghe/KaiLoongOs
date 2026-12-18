import { describe, expect, it, vi } from 'vitest'
import type { AgentTurn } from '@kailoongos/contracts/agentTypes'
import {
  SESSION_TREE_V3_SCHEMA_VERSION,
  type ForkSessionOptionsV3,
  type ForkSessionResultV3,
  type SessionLineageV3,
  type SessionTreeBridge,
  type SessionTreeCompactionEntry,
  type SessionTreeEntryV3,
  type SessionTreeProjectionV3,
  type SessionTreeSnapshotV3,
} from '@kailoongos/contracts/sessionTreeTypes'
import type { ToolExecutor } from '@kailoongos/contracts/toolExecutor'
import { AgentEngine } from './agentEngine'
import { DefaultAgentStateProvider } from './runtime/stateProvider'

class InMemorySessionTreeBridge implements SessionTreeBridge {
  readonly sessionId: string
  readonly workspacePath: string
  private readonly lineage: SessionLineageV3
  private readonly entries: SessionTreeEntryV3[] = []
  private readonly byId = new Map<string, SessionTreeEntryV3>()
  private readonly registry: Map<string, InMemorySessionTreeBridge>
  private activeLeafId: string | null = null
  private seq = 0

  constructor(
    sessionId: string,
    workspacePath: string,
    registry: Map<string, InMemorySessionTreeBridge>,
    options?: { title?: string; parentSessionId?: string | null; forkedFromTurnId?: string | null },
  ) {
    this.sessionId = sessionId
    this.workspacePath = workspacePath
    this.registry = registry
    this.lineage = {
      sessionId,
      workspacePath,
      ...(options?.title !== undefined ? { title: options.title } : {}),
      parentSessionId: options?.parentSessionId ?? null,
      forkedFromTurnId: options?.forkedFromTurnId ?? null,
      createdAt: Date.now(),
    }
    this.registry.set(sessionId, this)
  }

  getLineage(): SessionLineageV3 {
    return { ...this.lineage }
  }

  private path(leafId: string | null): SessionTreeEntryV3[] {
    const out: SessionTreeEntryV3[] = []
    let cur = leafId
    while (cur) {
      const entry = this.byId.get(cur)
      if (!entry) break
      out.push(entry)
      cur = entry.parentId
    }
    return out.reverse()
  }

  private add(entry: SessionTreeEntryV3): void {
    this.entries.push(entry)
    this.byId.set(entry.id, entry)
    this.activeLeafId = entry.id
  }

  seedFromLinearTurns(turns: readonly AgentTurn[]): void {
    if (this.entries.length > 0) return
    this.syncLinearTurns(turns)
  }

  syncLinearTurns(turns: readonly AgentTurn[]): void {
    const activeIds = new Set(this.path(this.activeLeafId).map(e => e.id))
    for (const turn of turns) {
      if (turn.role === 'system') continue
      if (turn.metadata?.internalKind === 'compaction_summary') continue
      if (activeIds.has(turn.id)) continue
      this.add({
        type: 'turn',
        id: turn.id,
        parentId: this.activeLeafId,
        timestamp: turn.timestamp,
        turn: structuredClone(turn),
      })
      activeIds.add(turn.id)
    }
  }

  forkToNewSession(options: ForkSessionOptionsV3): ForkSessionResultV3 {
    const activePath = this.path(this.activeLeafId)
    let sliceEnd = activePath.length
    let forkedFromTurnId: string | null = null

    if (typeof options.fromTurnId === 'string') {
      const idx = activePath.findIndex(
        entry => entry.type === 'turn' && (entry.turn.id === options.fromTurnId || entry.id === options.fromTurnId),
      )
      if (idx < 0) {
        throw new Error(`Turn "${options.fromTurnId}" not found in session "${this.sessionId}"`)
      }
      sliceEnd = idx + 1
      forkedFromTurnId = activePath[idx]!.type === 'turn' ? activePath[idx]!.turn.id : null
    }

    const turns: AgentTurn[] = []
    for (let i = 0; i < sliceEnd; i++) {
      const entry = activePath[i]!
      if (entry.type === 'turn') {
        turns.push(structuredClone(entry.turn))
      }
    }
    if (typeof options.fromTurnId !== 'string') {
      forkedFromTurnId = turns.length > 0 ? turns[turns.length - 1]!.id : null
    }

    const child = new InMemorySessionTreeBridge(
      options.newSessionId,
      this.workspacePath,
      this.registry,
      {
        title: options.title,
        parentSessionId: this.sessionId,
        forkedFromTurnId,
      },
    )
    child.syncLinearTurns(turns)

    return {
      sessionId: options.newSessionId,
      parentSessionId: this.sessionId,
      forkedFromTurnId,
      ...(options.title !== undefined ? { title: options.title } : {}),
      turns,
      filePath: `/virtual/${options.newSessionId}.v3.jsonl`,
    }
  }

  appendCompaction(summary: string, firstKeptEntryId: string, tokensBefore: number): SessionTreeCompactionEntry {
    const entry: SessionTreeCompactionEntry = {
      type: 'compaction',
      id: `compact_${++this.seq}`,
      parentId: this.activeLeafId,
      timestamp: Date.now(),
      summary,
      firstKeptEntryId,
      tokensBefore,
    }
    this.add(entry)
    return entry
  }

  getActiveProjection(): SessionTreeProjectionV3 {
    const p = this.path(this.activeLeafId)
    const turns: AgentTurn[] = []
    for (const entry of p) {
      if (entry.type === 'turn') turns.push(entry.turn)
    }
    return {
      leafId: this.activeLeafId,
      pathEntryIds: p.map(e => e.id),
      turns,
      compactionEntryId: null,
    }
  }

  getSnapshot(): SessionTreeSnapshotV3 {
    return {
      sessionId: this.sessionId,
      schemaVersion: SESSION_TREE_V3_SCHEMA_VERSION,
      lineage: this.getLineage(),
      activeLeafId: this.activeLeafId,
      totalEntries: this.entries.length,
      totalTurns: this.entries.filter(e => e.type === 'turn').length,
    }
  }
}

function createEngine(replyPrefix: string) {
  const workspacePath = process.cwd()
  const engine = new AgentEngine({
    mode: 'vibe',
    approvalPolicy: 'full',
    workspacePath,
    gitEnabled: false,
  }, {} as ToolExecutor, new DefaultAgentStateProvider({
    provider: 'custom',
    apiKey: 'test',
    baseUrl: 'http://example.test',
    model: 'test-model',
    contextWindow: 100_000,
    maxTokens: 4096,
  }, workspacePath))

  let replyIndex = 0
  const internals = engine as unknown as {
    callModel(): Promise<AgentTurn>
    prepareContextWindow(): Promise<void>
  }
  vi.spyOn(internals, 'prepareContextWindow').mockResolvedValue()
  vi.spyOn(internals, 'callModel').mockImplementation(async () => {
    replyIndex += 1
    return {
      id: `${replyPrefix}-assistant-${replyIndex}`,
      role: 'assistant',
      content: `${replyPrefix}-reply-${replyIndex}`,
      timestamp: 1000 + replyIndex,
    }
  })
  return engine
}

describe('AgentEngine V3 independent session forking', () => {
  it('returns null lineage/snapshot and throws on forkSessionToNew without an attached session tree', () => {
    const engine = createEngine('unattached')
    try {
      expect(engine.getSessionTreeSnapshot()).toBeNull()
      expect(engine.getSessionLineage()).toBeNull()
      expect(() => engine.forkSessionToNew({ newSessionId: 'child-1' })).toThrow(/session tree/i)
    } finally {
      engine.destroy()
    }
  })

  it('syncs turns on run completion, forks independent child sessions, and allows parent & child to diverge cleanly', async () => {
    const registry = new Map<string, InMemorySessionTreeBridge>()
    const parentTree = new InMemorySessionTreeBridge('session-main', process.cwd(), registry, {
      title: 'Main Session',
    })
    const parentEngine = createEngine('main')
    const childEngine = createEngine('child')

    try {
      parentEngine.attachSessionTree(parentTree)
      await parentEngine.run('Initial prompt on main', { userTurnId: 'u1' })
      await parentEngine.run('Second prompt on main', { userTurnId: 'u2' })

      expect(parentEngine.getSessionLineage()).toMatchObject({
        sessionId: 'session-main',
        parentSessionId: null,
        forkedFromTurnId: null,
      })
      expect(parentEngine.getSessionTreeSnapshot()?.totalTurns).toBe(4)

      // Fork an independent child session from earlier turn main-assistant-1
      const forkResult = parentEngine.forkSessionToNew({
        newSessionId: 'session-child',
        title: 'Child Exploration',
        fromTurnId: 'main-assistant-1',
      })

      expect(forkResult.sessionId).toBe('session-child')
      expect(forkResult.parentSessionId).toBe('session-main')
      expect(forkResult.forkedFromTurnId).toBe('main-assistant-1')
      expect(forkResult.turns.map(t => t.id)).toEqual(['u1', 'main-assistant-1'])

      // Parent engine is completely unaffected by the fork
      expect(
        parentEngine.getSession().turns
          .filter(t => t.role !== 'system')
          .map(t => t.id),
      ).toEqual(['u1', 'main-assistant-1', 'u2', 'main-assistant-2'])

      // Hydrate child engine from the forked session and attach its independent tree
      const childTree = registry.get('session-child')!
      childEngine.restoreConversationState(forkResult.turns, {
        emitRunState: false,
        emitRuntimeEvents: false,
      })
      childEngine.attachSessionTree(childTree)

      expect(childEngine.getSessionLineage()).toMatchObject({
        sessionId: 'session-child',
        parentSessionId: 'session-main',
        forkedFromTurnId: 'main-assistant-1',
        title: 'Child Exploration',
      })

      // Parent and child evolve in completely different directions
      await parentEngine.run('Continue main work', { userTurnId: 'u3-main' })
      await childEngine.run('Try alternative in child', { userTurnId: 'u2-child' })

      expect(parentTree.getActiveProjection().turns.map(t => t.id)).toEqual([
        'u1',
        'main-assistant-1',
        'u2',
        'main-assistant-2',
        'u3-main',
        'main-assistant-3',
      ])
      expect(childTree.getActiveProjection().turns.map(t => t.id)).toEqual([
        'u1',
        'main-assistant-1',
        'u2-child',
        'child-assistant-1',
      ])
    } finally {
      parentEngine.destroy()
      childEngine.destroy()
    }
  })
})
