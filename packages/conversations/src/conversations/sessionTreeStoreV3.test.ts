import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import type { AgentTurn } from '@kailoongos/contracts/agentTypes'
import type { SessionTreeEntryV3 } from '@kailoongos/contracts/sessionTreeTypes'
import {
  SessionTreeStoreV3,
  getSessionTreePath,
  listSessionLineagesV3,
  projectSessionTreePath,
  readSessionLineageV3,
} from './sessionTreeStoreV3'

const tempDirs: string[] = []

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kailoongos-tree-v3-'))
  tempDirs.push(dir)
  return dir
}

function makeTurn(
  id: string,
  role: AgentTurn['role'],
  content: string,
  timestamp: number,
  extra?: Partial<AgentTurn>,
): AgentTurn {
  return {
    id,
    role,
    content,
    timestamp,
    ...extra,
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!
    rmSync(dir, { recursive: true, force: true })
  }
})

describe('SessionTreeStoreV3 pure path & projection functions', () => {
  it('walks root-to-leaf paths and breaks safely on cycles', () => {
    const entries: SessionTreeEntryV3[] = [
      { type: 'turn', id: 'a', parentId: 'b', timestamp: 1, turn: makeTurn('a', 'user', 'A', 1) },
      { type: 'turn', id: 'b', parentId: 'a', timestamp: 2, turn: makeTurn('b', 'assistant', 'B', 2) },
    ]
    const path = getSessionTreePath(entries, 'b')
    expect(path.map(e => e.id)).toEqual(['a', 'b'])
  })

  it('projects compacted paths while preserving full history on disk', () => {
    const root = makeTempDir()
    const store = SessionTreeStoreV3.open(root, 'sess-compact', '/workspace')

    store.appendTurn(makeTurn('t1', 'user', 'Old prompt 1', 10))
    store.appendTurn(makeTurn('t2', 'assistant', 'Old answer 1', 20))
    store.appendTurn(makeTurn('t3', 'user', 'Recent prompt 2', 30))
    store.appendTurn(makeTurn('t4', 'assistant', 'Recent answer 2', 40))

    const compaction = store.appendCompaction(
      'Earlier turns established project scaffolding and TypeScript config.',
      't3',
      18_500,
    )
    store.appendTurn(makeTurn('t5', 'user', 'Follow-up after compaction', 50))

    const projection = store.getActiveProjection()
    expect(projection.compactionEntryId).toBe(compaction.id)
    expect(projection.turns.map(t => t.id)).toEqual([compaction.id, 't3', 't4', 't5'])
    expect(projection.turns[0]!.metadata?.internalKind).toBe('compaction_summary')
    expect(projection.turns[0]!.content).toContain('Earlier turns established project scaffolding')

    const reloaded = SessionTreeStoreV3.open(root, 'sess-compact', '/workspace')
    expect(reloaded.getSnapshot().totalTurns).toBe(5)
    expect(projectSessionTreePath(reloaded.getEntries(), 't2').turns.map(t => t.id)).toEqual(['t1', 't2'])
  })
})

describe('SessionTreeStoreV3 independent session forking & persistence', () => {
  it('forks independent sessions from latest state and from an earlier turn with zero cross-contamination', () => {
    const root = makeTempDir()
    const sessionA = SessionTreeStoreV3.open(root, 'session-A', '/workspace', {
      title: 'Main Session A',
    })

    sessionA.appendTurn(makeTurn('t1', 'user', 'Design auth flow', 10))
    sessionA.appendTurn(makeTurn('t2', 'assistant', 'Proposed JWT + refresh tokens', 20))
    sessionA.appendTurn(makeTurn('t3', 'user', 'Add OAuth2 provider', 30))
    sessionA.appendTurn(makeTurn('t4', 'assistant', 'Drafted OAuth2 callback', 40))

    const rawABeforeFork = readFileSync(sessionA.filePath, 'utf8')

    // Fork Session B from latest state of A
    const forkB = sessionA.forkToNewSession({
      newSessionId: 'session-B',
      title: 'Branch B (latest)',
    })
    expect(forkB.sessionId).toBe('session-B')
    expect(forkB.parentSessionId).toBe('session-A')
    expect(forkB.forkedFromTurnId).toBe('t4')
    expect(forkB.title).toBe('Branch B (latest)')
    expect(forkB.turns.map(t => t.id)).toEqual(['t1', 't2', 't3', 't4'])

    // Fork Session C from earlier turn t2 of A
    const forkC = sessionA.forkToNewSession({
      newSessionId: 'session-C',
      title: 'Branch C (from t2)',
      fromTurnId: 't2',
    })
    expect(forkC.sessionId).toBe('session-C')
    expect(forkC.parentSessionId).toBe('session-A')
    expect(forkC.forkedFromTurnId).toBe('t2')
    expect(forkC.turns.map(t => t.id)).toEqual(['t1', 't2'])

    // Parent Session A was NOT mutated on disk by either fork
    expect(readFileSync(sessionA.filePath, 'utf8')).toBe(rawABeforeFork)

    // Evolve A, B, and C independently
    sessionA.appendTurn(makeTurn('a5', 'user', 'Continue on A with SAML', 50))

    const sessionB = SessionTreeStoreV3.open(root, 'session-B', '/workspace')
    sessionB.appendTurn(makeTurn('b5', 'user', 'Continue on B with passkeys', 55))

    const sessionC = SessionTreeStoreV3.open(root, 'session-C', '/workspace')
    sessionC.appendTurn(makeTurn('c3', 'user', 'Switch C to cookie sessions', 60))

    // Reload all three from disk and verify zero cross-contamination
    const reloadedA = SessionTreeStoreV3.open(root, 'session-A', '/workspace')
    const reloadedB = SessionTreeStoreV3.open(root, 'session-B', '/workspace')
    const reloadedC = SessionTreeStoreV3.open(root, 'session-C', '/workspace')

    expect(reloadedA.getActiveProjection().turns.map(t => t.id)).toEqual(['t1', 't2', 't3', 't4', 'a5'])
    expect(reloadedB.getActiveProjection().turns.map(t => t.id)).toEqual(['t1', 't2', 't3', 't4', 'b5'])
    expect(reloadedC.getActiveProjection().turns.map(t => t.id)).toEqual(['t1', 't2', 'c3'])

    expect(reloadedA.getLineage()).toMatchObject({
      sessionId: 'session-A',
      parentSessionId: null,
      forkedFromTurnId: null,
      title: 'Main Session A',
    })
    expect(reloadedB.getLineage()).toMatchObject({
      sessionId: 'session-B',
      parentSessionId: 'session-A',
      forkedFromTurnId: 't4',
      title: 'Branch B (latest)',
    })
    expect(reloadedC.getLineage()).toMatchObject({
      sessionId: 'session-C',
      parentSessionId: 'session-A',
      forkedFromTurnId: 't2',
      title: 'Branch C (from t2)',
    })
  })

  it('builds a multi-level parent -> child lineage tree via readSessionLineageV3 and listSessionLineagesV3', () => {
    const root = makeTempDir()
    const a = SessionTreeStoreV3.open(root, 'A', '/workspace', 'Root A')
    a.appendTurn(makeTurn('t1', 'user', 'Start', 10))
    a.appendTurn(makeTurn('t2', 'assistant', 'Ack', 20))

    a.forkToNewSession({ newSessionId: 'B', title: 'Child B' })
    a.forkToNewSession({ newSessionId: 'C', title: 'Child C', fromTurnId: 't1' })

    const b = SessionTreeStoreV3.open(root, 'B', '/workspace')
    b.appendTurn(makeTurn('b1', 'user', 'Deep dive on B', 30))
    b.forkToNewSession({ newSessionId: 'D', title: 'Grandchild D' })

    // Noise files should be safely ignored
    writeFileSync(join(root, 'notes.txt'), 'ignore me', 'utf8')
    writeFileSync(join(root, 'corrupt.v3.jsonl'), '{not valid json', 'utf8')

    expect(readSessionLineageV3(root, 'D')).toMatchObject({
      sessionId: 'D',
      parentSessionId: 'B',
      forkedFromTurnId: 'b1',
      title: 'Grandchild D',
    })
    expect(readSessionLineageV3(root, 'missing-session')).toBeNull()

    const lineages = listSessionLineagesV3(root)
    const byId = new Map(lineages.map(l => [l.sessionId, l]))
    expect([...byId.keys()].sort()).toEqual(['A', 'B', 'C', 'D'])
    expect(byId.get('A')?.parentSessionId).toBeNull()
    expect(byId.get('B')?.parentSessionId).toBe('A')
    expect(byId.get('B')?.forkedFromTurnId).toBe('t2')
    expect(byId.get('C')?.parentSessionId).toBe('A')
    expect(byId.get('C')?.forkedFromTurnId).toBe('t1')
    expect(byId.get('D')?.parentSessionId).toBe('B')
    expect(byId.get('D')?.forkedFromTurnId).toBe('b1')
  })

  it('throws clear errors when explicit fromTurnId is missing or target session already exists', () => {
    const root = makeTempDir()
    const store = SessionTreeStoreV3.open(root, 'sess-err', '/workspace')
    store.appendTurn(makeTurn('t1', 'user', 'Hello', 10))

    expect(() => store.forkToNewSession({
      newSessionId: 'sess-child',
      fromTurnId: 'non-existent-turn',
    })).toThrow(/non-existent-turn/)

    expect(() => store.forkToNewSession({
      newSessionId: 'sess-err',
    })).toThrow(/same sessionId/i)

    store.forkToNewSession({ newSessionId: 'sess-child' })
    expect(() => store.forkToNewSession({
      newSessionId: 'sess-child',
    })).toThrow(/already exists/i)
  })

  it('recovers from a partial trailing JSONL crash and remains idempotent on active path', () => {
    const root = makeTempDir()
    // Backward-compatible string title as 4th argument
    const store = SessionTreeStoreV3.open(root, 'sess-linear', '/workspace', 'Linear test')

    const t1 = makeTurn('t1', 'user', 'Hello', 100)
    const t2 = makeTurn('t2', 'assistant', 'Hi there', 200)
    store.appendTurn(t1)
    store.appendTurn(t2)
    // Idempotent duplicate on active path
    store.appendTurn(t2)

    expect(store.getActiveProjection().turns.map(t => t.id)).toEqual(['t1', 't2'])
    expect(store.getSnapshot().totalTurns).toBe(2)

    // Simulate crash leaving a truncated trailing JSONL line
    appendFileSync(store.filePath, '{"type":"turn","id":"corrupt-partial', 'utf8')

    const reloaded = SessionTreeStoreV3.open(root, 'sess-linear', '/workspace')
    expect(reloaded.getActiveLeafId()).toBe('t2')
    expect(reloaded.getLineage().title).toBe('Linear test')
    expect(reloaded.getActiveProjection().turns.map(t => t.id)).toEqual(['t1', 't2'])
  })

  it('seeds V2 linear turns once and ignores system / synthetic turns during syncLinearTurns', () => {
    const root = makeTempDir()
    const store = SessionTreeStoreV3.open(root, 'sess-seed', '/workspace')

    const v2Turns: AgentTurn[] = [
      makeTurn('sys', 'system', 'System prompt', 1),
      makeTurn('u1', 'user', 'First V2 turn', 2),
      makeTurn('a1', 'assistant', 'First V2 reply', 3),
    ]
    store.seedFromLinearTurns(v2Turns)
    expect(store.getActiveProjection().turns.map(t => t.id)).toEqual(['u1', 'a1'])

    // Seeding again is a no-op because store already has entries
    store.seedFromLinearTurns([makeTurn('u2', 'user', 'Ignored seed', 4)])
    expect(store.getActiveProjection().turns.map(t => t.id)).toEqual(['u1', 'a1'])

    // syncLinearTurns skips system, world_state_delta, branch_summary, compaction_summary
    store.syncLinearTurns([
      ...v2Turns,
      makeTurn('wsd', 'user', 'delta', 4, { metadata: { internal: true, internalKind: 'world_state_delta' } }),
      makeTurn('bs', 'user', 'summary', 5, { metadata: { internal: true, internalKind: 'branch_summary' } }),
      makeTurn('u2', 'user', 'New live turn', 6),
    ])
    expect(store.getActiveProjection().turns.map(t => t.id)).toEqual(['u1', 'a1', 'u2'])
  })
})
