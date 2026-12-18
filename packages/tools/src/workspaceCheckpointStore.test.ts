import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { hashText } from '@kailoongos/platform/fileIO'
import { WorkspaceCheckpointStore } from './workspaceCheckpointStore'

const cleanupDirs: string[] = []
afterEach(() => {
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

describe('WorkspaceCheckpointStore (Zero-Intrusion Shadow Git)', () => {
  it('isolates concurrent captures and keeps raw CRLF bytes despite repository attributes', async () => {
    const workspace = mkdtempSync(join(tmpdir(), 'kailoongos-ckpt-ws-'))
    const storage = mkdtempSync(join(tmpdir(), 'kailoongos-ckpt-store-'))
    cleanupDirs.push(workspace, storage)
    const store = new WorkspaceCheckpointStore(workspace, storage)
    writeFileSync(join(workspace, '.gitattributes'), '*.txt text eol=lf\n')
    writeFileSync(join(workspace, 'a.txt'), 'before\r\n')
    const [first, second] = await Promise.all([store.captureCheckpoint(), store.captureCheckpoint()])
    expect(first).not.toBeNull()
    expect(first!.treeHash).toBe(second!.treeHash)
    writeFileSync(join(workspace, 'a.txt'), 'after\r\n')
    const after = store.captureCheckpointSync()!
    expect(store.commandChangesSync(first!.treeHash, after.treeHash)).toMatchObject([
      { path: 'a.txt', before: 'before\r\n', afterVersion: hashText('after\r\n') },
    ])
    writeFileSync(join(workspace, 'image'), Buffer.from([0, 255]))
    expect(store.commandChangesSync(after.treeHash, store.captureCheckpointSync()!.treeHash)).toBeNull()
  })

  it('captures, diffs, and atomically restores modified, deleted, and newly created files without creating .git in workspace', async () => {
    const workspace = realpathSync.native(mkdtempSync(join(tmpdir(), 'kailoongos-ckpt-ws-')))
    const ckptRoot = realpathSync.native(mkdtempSync(join(tmpdir(), 'kailoongos-ckpt-store-')))
    cleanupDirs.push(workspace, ckptRoot)

    mkdirSync(join(workspace, 'src'), { recursive: true })
    writeFileSync(join(workspace, 'src', 'app.ts'), 'export const version = 1\n')
    writeFileSync(join(workspace, 'src', 'keepOrDelete.ts'), 'export const alive = true\n')

    const store = new WorkspaceCheckpointStore(workspace, ckptRoot)
    const snap = await store.captureCheckpoint()
    expect(snap).not.toBeNull()
    expect(existsSync(join(workspace, '.git'))).toBe(false)

    // Mutate workspace (modify app.ts, delete keepOrDelete.ts, add extra.ts via shell-like write)
    writeFileSync(join(workspace, 'src', 'app.ts'), 'export const version = 2\nexport const broken = true\n')
    unlinkSync(join(workspace, 'src', 'keepOrDelete.ts'))
    writeFileSync(join(workspace, 'src', 'generated.ts'), 'export const generated = 99\n')

    const diff = store.diffTreesSync(snap!.treeHash)
    expect(diff).not.toBeNull()
    expect(diff!.modifiedPaths).toEqual(['src/app.ts'])
    expect(diff!.deletedPaths).toEqual(['src/keepOrDelete.ts'])
    expect(diff!.addedPaths).toEqual(['src/generated.ts'])
    expect(diff!.insertions).toBeGreaterThanOrEqual(2)

    const entries = [
      { path: 'src/app.ts', before: store.readCheckpointText(snap!.treeHash, 'src/app.ts', hashText('export const version = 1\n'))!, afterVersion: hashText(readFileSync(join(workspace, 'src/app.ts'), 'utf8')) },
      { path: 'src/keepOrDelete.ts', before: 'export const alive = true\n', afterVersion: null },
      { path: 'src/generated.ts', before: null, afterVersion: hashText('export const generated = 99\n') },
    ]
    writeFileSync(join(workspace, 'unrelated'), 'mine')
    expect(() => store.restoreCheckpointSync(entries, () => { throw Error('commit failed') })).toThrow('commit failed')
    expect(existsSync(join(workspace, 'src/keepOrDelete.ts'))).toBe(false)
    expect(readFileSync(join(workspace, 'src/generated.ts'), 'utf8')).toBe('export const generated = 99\n')
    const restored = store.restoreCheckpointSync(entries)
    expect(readFileSync(join(workspace, 'unrelated'), 'utf8')).toBe('mine')
    expect(restored).not.toBeNull()
    expect(restored!.skippedFiles).toEqual([])
    expect(readFileSync(join(workspace, 'src', 'app.ts'), 'utf8')).toBe('export const version = 1\n')
    expect(readFileSync(join(workspace, 'src', 'keepOrDelete.ts'), 'utf8')).toBe('export const alive = true\n')
    expect(existsSync(join(workspace, 'src', 'generated.ts'))).toBe(false)
    expect(existsSync(join(workspace, '.git'))).toBe(false)
  })
})
