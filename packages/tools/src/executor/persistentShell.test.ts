import { mkdtempSync, mkdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { PersistentShellManager } from './persistentShell'

describe('PersistentShellManager', () => {
  const manager = new PersistentShellManager()
  const dirs: string[] = []

  afterEach(() => {
    manager.disposeAll()
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
  })

  it('persists cwd, exported & unexported variables, and shell functions across separate commands', async () => {
    if (process.platform === 'win32') return
    const root = mkdtempSync(join(tmpdir(), 'flux-psh-'))
    const sub = join(root, 'nested')
    mkdirSync(sub)
    dirs.push(root)

    const r1 = await manager.run('sess-1', 'cd nested && export EXP_VAR=hello && LOCAL_VAR=42 && greet() { echo "hi:$EXP_VAR:$LOCAL_VAR"; }', { cwd: root })
    expect(r1.success).toBe(true)
    expect(r1.data?.exitCode).toBe(0)
    expect(r1.data?.cwd?.endsWith('/nested')).toBe(true)

    const r2 = await manager.run('sess-1', 'pwd && greet', { cwd: root })
    expect(r2.success).toBe(true)
    expect(r2.data?.exitCode).toBe(0)
    expect(r2.data?.stdout).toContain('/nested')
    expect(r2.data?.stdout).toContain('hi:hello:42')
  })

  it('captures non-zero exit codes accurately without killing the persistent shell', async () => {
    if (process.platform === 'win32') return
    const root = mkdtempSync(join(tmpdir(), 'flux-psh-'))
    dirs.push(root)

    const r1 = await manager.run('sess-2', 'MY_FLAG=kept; (exit 7)', { cwd: root })
    expect(r1.success).toBe(true)
    expect(r1.data?.exitCode).toBe(7)
    expect(manager.hasLiveShell('sess-2')).toBe(true)

    const r2 = await manager.run('sess-2', 'echo $MY_FLAG', { cwd: root })
    expect(r2.data?.exitCode).toBe(0)
    expect(r2.data?.stdout.trim()).toBe('kept')
  })

  it('resets the shell on timeout and recovers cleanly on the next call', async () => {
    if (process.platform === 'win32') return
    const root = mkdtempSync(join(tmpdir(), 'flux-psh-'))
    dirs.push(root)

    const r1 = await manager.run('sess-3', 'sleep 5', { cwd: root, timeoutMs: 200 })
    expect(r1.success).toBe(true)
    expect(r1.data?.timedOut).toBe(true)
    expect(r1.data?.shellReset).toBe(true)
    expect(manager.hasLiveShell('sess-3')).toBe(false)

    const r2 = await manager.run('sess-3', 'echo recovered', { cwd: root })
    expect(r2.data?.exitCode).toBe(0)
    expect(r2.data?.stdout.trim()).toBe('recovered')
  })
})
