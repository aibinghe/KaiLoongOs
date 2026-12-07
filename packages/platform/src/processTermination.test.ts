import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({ execute: vi.fn() }))
vi.mock('node:child_process', () => {
  const execFile = Object.assign(() => {}, { [Symbol.for('nodejs.util.promisify.custom')]: mocks.execute })
  return { execFile }
})
import { createProcessTerminator, parseLinuxProcStat, terminateOwnedProcess } from './processTermination'

afterEach(() => { vi.restoreAllMocks(); mocks.execute.mockReset() })

it('awaits Windows taskkill /T /F and verifies disappearance instead of fire-and-forget', async () => {
  let release!: (value: unknown) => void
  mocks.execute.mockImplementation(() => new Promise(resolve => { release = resolve }))
  const kill = vi.spyOn(process, 'kill').mockImplementation(() => { throw Object.assign(new Error('gone'), { code: 'ESRCH' }) })
  let completed = false
  const pending = terminateOwnedProcess(987654, { platform: 'win32' }).then(result => { completed = true; return result })
  await Promise.resolve()
  expect(completed).toBe(false)
  expect(kill).not.toHaveBeenCalled()
  release({ stdout: '', stderr: '' })
  expect(await pending).toMatchObject({ status: 'confirmed', scope: 'windows_taskkill_tree', escalated: true })
  expect(mocks.execute).toHaveBeenCalledWith('taskkill.exe', ['/PID', '987654', '/T', '/F'], expect.objectContaining({ timeout: 3000 }))
})

it('keeps a failed Windows taskkill unknown without falling back to a false tree acknowledgement', async () => {
  mocks.execute.mockRejectedValue(new Error('access denied'))
  const kill = vi.spyOn(process, 'kill')
  expect(await terminateOwnedProcess(987654, { platform: 'win32' })).toMatchObject({ status: 'unknown', error: 'access denied' })
  expect(kill).not.toHaveBeenCalled()
})

it('refuses to signal a root PID whose captured start identity changed', async () => {
  mocks.execute.mockResolvedValue({ stdout: '987654 1 987654 S Wed Oct 7 00:00:02 2026\n', stderr: '' })
  const kill = vi.spyOn(process, 'kill')
  const result = await terminateOwnedProcess(987654, { platform: 'darwin', initial: [
    { pid: 987654, ppid: 1, group: 987654, state: 'S', started: 'Wed Oct 7 00:00:01 2026' },
  ] })
  expect(result).toMatchObject({ status: 'unknown', error: expect.stringContaining('reused PID') })
  expect(kill).not.toHaveBeenCalled()
})

it.skipIf(process.platform === 'win32')('normalizes ps column padding when the PTY root stops being the last row', async () => {
  const row = '987654 1 987654 S Wed Oct 7 00:00:01 2026'
  mocks.execute.mockResolvedValueOnce({ stdout: row + '    \n', stderr: '' })
    .mockResolvedValueOnce({ stdout: row + '    \n123456 1 123456 S Wed Oct 7 00:00:02 2026    \n', stderr: '' })
    .mockResolvedValue({ stdout: '123456 1 123456 S Wed Oct 7 00:00:02 2026\n', stderr: '' })
  const kill = vi.spyOn(process, 'kill').mockReturnValue(true)
  expect(await createProcessTerminator(987654, () => false)()).toMatchObject({ status: 'confirmed' })
  expect(kill).toHaveBeenCalledWith(-987654, 'SIGTERM')
})

it('spawns zero subprocesses at createProcessTerminator construction time (0ms happy-path tax)', () => {
  const t0 = performance.now()
  const terminate = createProcessTerminator(987654, () => false)
  const elapsedMs = performance.now() - t0
  expect(typeof terminate).toBe('function')
  expect(mocks.execute).not.toHaveBeenCalled()
  expect(elapsedMs).toBeLessThan(5)
})

it('falls back to individual member signaling (root PID last) when process.kill(-pid) throws EPERM inside Seatbelt', async () => {
  const psSnapshot = [
    '4000 1 4000 S Wed Oct 7 00:00:01 2026',
    '4001 4000 4000 S Wed Oct 7 00:00:01 2026',
    '4002 4001 4099 S Wed Oct 7 00:00:02 2026',
  ].join('\n') + '\n'
  mocks.execute
    .mockResolvedValueOnce({ stdout: psSnapshot, stderr: '' })
    .mockResolvedValue({ stdout: '', stderr: '' })

  const signaledOrder: Array<{ pid: number; sig: string | number | undefined }> = []
  vi.spyOn(process, 'kill').mockImplementation(((targetPid: number, sig?: string | number) => {
    signaledOrder.push({ pid: targetPid, sig })
    if (targetPid === -4000) {
      throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' })
    }
    return true
  }) as typeof process.kill)

  const terminate = createProcessTerminator(4000, 'darwin')
  expect(mocks.execute).not.toHaveBeenCalled()
  const receipt = await terminate()
  expect(receipt).toMatchObject({
    status: 'confirmed',
    scope: 'owned_group_and_observed_descendants',
    escalated: false,
  })
  // Group kill -4000 attempted first, then descendants 4002 & 4001, and root leader 4000 LAST!
  expect(signaledOrder.map(s => s.pid)).toEqual([-4000, 4002, 4001, 4000])
})

it('always invokes taskkill /PID <pid> /T /F on win32 even when root already exited, and treats not-found cleanly as confirmed', async () => {
  mocks.execute.mockRejectedValueOnce(
    Object.assign(new Error('ERROR: The process "987654" not found.'), { code: 128 }),
  )
  vi.spyOn(process, 'kill').mockImplementation(() => {
    throw Object.assign(new Error('ESRCH'), { code: 'ESRCH' })
  })

  const terminate = createProcessTerminator(987654, () => true, 'win32')
  expect(mocks.execute).not.toHaveBeenCalled()

  const receipt = await terminate()
  expect(mocks.execute).toHaveBeenCalledWith(
    'taskkill.exe',
    ['/PID', '987654', '/T', '/F'],
    expect.objectContaining({ timeout: 3000 }),
  )
  expect(receipt).toMatchObject({
    status: 'confirmed',
    scope: 'windows_taskkill_tree',
    escalated: false,
  })
})

it('falls back to /proc/<pid>/stat on Linux containers without /bin/ps and parses comm names with spaces/parens', async () => {
  expect(
    parseLinuxProcStat(
      '5001 (node (worker 1)) S 5000 5000 5000 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 4 0 987654321 10000 200',
    ),
  ).toEqual({
    pid: 5001,
    ppid: 5000,
    group: 5000,
    state: 'S',
    started: 'proc-starttime:987654321',
  })

  const fakeProc = mkdtempSync(join(tmpdir(), 'flux-fake-proc-'))
  try {
    mkdirSync(join(fakeProc, '5000'))
    mkdirSync(join(fakeProc, '5002'))
    writeFileSync(
      join(fakeProc, '5000', 'stat'),
      '5000 (sh) S 1 5000 5000 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 11111 0 0\n',
    )
    writeFileSync(
      join(fakeProc, '5002', 'stat'),
      '5002 (grandchild (daemon)) S 5000 5099 5000 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 22222 0 0\n',
    )

    mocks.execute.mockRejectedValue(Object.assign(new Error('spawn /bin/ps ENOENT'), { code: 'ENOENT' }))

    const signals: Array<{ pid: number; sig: string | number | undefined }> = []
    vi.spyOn(process, 'kill').mockImplementation(((targetPid: number, sig?: string | number) => {
      signals.push({ pid: targetPid, sig })
      if (sig === 'SIGTERM') {
        rmSync(join(fakeProc, '5000'), { recursive: true, force: true })
        rmSync(join(fakeProc, '5002'), { recursive: true, force: true })
      }
      return true
    }) as typeof process.kill)

    const receipt = await terminateOwnedProcess(5000, {
      platform: 'linux',
      procRoot: fakeProc,
      graceMs: 100,
    })
    expect(receipt).toMatchObject({
      status: 'confirmed',
      scope: 'owned_group_and_observed_descendants',
      escalated: false,
    })
    // Both group -5000 and out-of-group descendant 5002 were signaled via /proc/<pid>/stat fallback!
    expect(signals.map(s => s.pid)).toEqual([-5000, 5002])
  } finally {
    rmSync(fakeProc, { recursive: true, force: true })
  }
})

it('always executes SIGTERM -> grace -> SIGKILL direct PGID/PID reaper even when both /bin/ps and /proc are unavailable', async () => {
  mocks.execute.mockRejectedValue(new Error('ps: unrecognized option: lstart='))
  const emptyProc = mkdtempSync(join(tmpdir(), 'flux-empty-proc-'))
  try {
    let alive = true
    const calls: Array<{ pid: number; sig: string | number | undefined }> = []
    vi.spyOn(process, 'kill').mockImplementation(((targetPid: number, sig?: string | number) => {
      calls.push({ pid: targetPid, sig })
      if (sig === 'SIGKILL') {
        alive = false
        return true
      }
      if (!alive) {
        throw Object.assign(new Error('ESRCH'), { code: 'ESRCH' })
      }
      return true
    }) as typeof process.kill)

    const receipt = await terminateOwnedProcess(6100, {
      platform: 'linux',
      procRoot: emptyProc,
      graceMs: 40,
      killWaitMs: 200,
    })
    expect(receipt).toMatchObject({
      status: 'confirmed',
      scope: 'owned_group_and_observed_descendants',
      escalated: true,
    })
    expect(calls.some(c => c.pid === -6100 && c.sig === 'SIGTERM')).toBe(true)
    expect(calls.some(c => c.pid === 6100 && c.sig === 'SIGTERM')).toBe(true)
    expect(calls.some(c => c.pid === -6100 && c.sig === 'SIGKILL')).toBe(true)
  } finally {
    rmSync(emptyProc, { recursive: true, force: true })
  }
})
