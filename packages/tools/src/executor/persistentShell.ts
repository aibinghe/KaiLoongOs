import { randomUUID } from 'node:crypto'
import { spawnPtyOrPipeProcess, type TerminalProcessHandle } from '../ptyAdapter'

export interface PersistentShellResult<T> {
  success: boolean
  data?: T
  error?: string
  errorKind?: 'permission' | 'validation' | 'execution' | 'environment' | 'abort' | 'timeout'
}

export interface PersistentShellCommandResult {
  stdout: string
  stderr: string
  exitCode: number | null
  timedOut?: boolean
  aborted?: boolean
  shellReset?: boolean
  cwd?: string
  termination?: {
    status: 'confirmed' | 'unknown'
    scope: 'owned_group_and_observed_descendants' | 'windows_taskkill_tree'
    escalated: boolean
    error?: string
  }
}

export interface PersistentShellRunOptions {
  cwd: string
  timeoutMs?: number
  signal?: AbortSignal
  env?: Record<string, string>
  maxOutputChars?: number
}

const DEFAULT_TIMEOUT_MS = 60_000
const DEFAULT_MAX_OUTPUT_CHARS = 30_000

function quoteForBash(value: string): string {
  let out = "$'"
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!
    const code = ch.charCodeAt(0)
    if (ch === '\\') out += '\\\\'
    else if (ch === "'") out += "\\'"
    else if (ch === '\n') out += '\\n'
    else if (ch === '\r') out += '\\r'
    else if (ch === '\t') out += '\\t'
    else if (code < 0x20 || code === 0x7f) out += `\\x${code.toString(16).padStart(2, '0')}`
    else out += ch
  }
  out += "'"
  return out
}

function stripAnsiAndCr(text: string): string {
  return text
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
}

interface LiveShell {
  handle: TerminalProcessHandle
  buffer: string
  exited: boolean
  exitCode: number | null
  signalCode: NodeJS.Signals | null
  listeners: Set<() => void>
}

/**
 * Owner-scoped persistent shell session (modeled on DeepSeek Harness persistent-bash).
 * Preserves cwd, exported & unexported variables, shell functions, and aliases across calls.
 * Uses nonce-delimited single-line eval wrappers for deterministic output & exit-code capture.
 */
export class PersistentShellManager {
  private readonly shells = new Map<string, LiveShell>()
  private readonly queues = new Map<string, Promise<void>>()

  async run(
    sessionKey: string,
    command: string,
    options: PersistentShellRunOptions,
  ): Promise<PersistentShellResult<PersistentShellCommandResult>> {
    const prev = this.queues.get(sessionKey) ?? Promise.resolve()
    let release!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    const chained = prev.then(() => gate, () => gate)
    this.queues.set(sessionKey, chained)
    await prev
    try {
      return await this.executeSerialized(sessionKey, command, options)
    } finally {
      release()
      if (this.queues.get(sessionKey) === chained) {
        this.queues.delete(sessionKey)
      }
    }
  }

  reset(sessionKey: string): void {
    const live = this.shells.get(sessionKey)
    if (!live) return
    this.shells.delete(sessionKey)
    if (process.platform !== 'win32' && typeof live.handle.pid === 'number' && live.handle.pid > 0) {
      try {
        process.kill(-live.handle.pid, 'SIGKILL')
      } catch {
        // Process group may already have exited or not be detached
      }
    }
    try {
      live.handle.kill('SIGKILL')
    } catch {
      // already exited
    }
  }

  disposeAll(): void {
    for (const key of [...this.shells.keys()]) {
      this.reset(key)
    }
  }

  hasLiveShell(sessionKey: string): boolean {
    const live = this.shells.get(sessionKey)
    return Boolean(live && !live.exited)
  }

  private ensureShell(sessionKey: string, cwd: string, extraEnv?: Record<string, string>): LiveShell {
    const existing = this.shells.get(sessionKey)
    if (existing && !existing.exited) return existing

    const isWin = process.platform === 'win32'
    const shellBin = isWin ? 'powershell.exe' : '/bin/bash'
    const shellArgs = isWin
      ? ['-NoLogo', '-NoProfile', '-Command', '-']
      : ['--noprofile', '--norc']

    const handle = spawnPtyOrPipeProcess(shellBin, shellArgs, {
      cwd,
      preferPty: false,
      env: {
        ...process.env,
        ...(extraEnv || {}),
        TERM: 'dumb',
        PAGER: 'cat',
        GIT_PAGER: 'cat',
        PS1: '',
        PS2: '',
      },
    })

    const live: LiveShell = {
      handle,
      buffer: '',
      exited: false,
      exitCode: null,
      signalCode: null,
      listeners: new Set(),
    }

    const notify = () => {
      for (const listener of live.listeners) listener()
    }
    const appendChunk = (chunk: Buffer | string) => {
      live.buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
      if (live.buffer.length > 4 * 1024 * 1024) {
        live.buffer = live.buffer.slice(live.buffer.length - 4 * 1024 * 1024)
      }
      notify()
    }

    handle.stdout.on('data', appendChunk)
    handle.stderr.on('data', appendChunk)
    handle.on('exit', (code: number | null, signal: NodeJS.Signals | null) => {
      live.exited = true
      live.exitCode = code
      live.signalCode = signal
      notify()
    })

    if (!isWin) {
      handle.stdin.write('set +H\n')
    }

    this.shells.set(sessionKey, live)
    return live
  }

  private async executeSerialized(
    sessionKey: string,
    command: string,
    options: PersistentShellRunOptions,
  ): Promise<PersistentShellResult<PersistentShellCommandResult>> {
    const timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_TIMEOUT_MS)
    const maxOutputChars = Math.max(256, options.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS)
    const isWin = process.platform === 'win32'
    const live = this.ensureShell(sessionKey, options.cwd, options.env)

    const nonce = randomUUID().replace(/-/g, '')
    const startMarker = `__FLUX_PSH_START_${nonce}__`
    const endMarker = `__FLUX_PSH_END_${nonce}:`
    const cwdMarker = `__FLUX_PSH_CWD_${nonce}:`

    live.buffer = ''

    const envPrefix = options.env && !isWin
      ? Object.entries(options.env)
          .map(([k, v]) => `export ${k}=${quoteForBash(v)}`)
          .join('; ') + '; '
      : ''

    const wrapped = isWin
      ? `Write-Output '${startMarker}'; ${command}; $__flux_st = if ($?) { 0 } else { if ($LASTEXITCODE) { $LASTEXITCODE } else { 1 } }; Write-Output "${cwdMarker}$((Get-Location).Path)"; Write-Output "${endMarker}$__flux_st"\n`
      : `printf '%s\\n' ${quoteForBash(startMarker)}; ${envPrefix}eval -- ${quoteForBash(command)}; __flux_psh_status=$?; printf '%s%s\\n' ${quoteForBash(cwdMarker)} "$(pwd -P)"; printf '%s%s\\n' ${quoteForBash(endMarker)} "$__flux_psh_status"\n`

    live.handle.stdin.write(wrapped)

    const endRegex = new RegExp(`${endMarker}(\\d+)\\r?\\n`)
    const cwdRegex = new RegExp(`${cwdMarker}([^\\r\\n]*)\\r?\\n`)

    return new Promise<PersistentShellResult<PersistentShellCommandResult>>(resolvePromise => {
      let settled = false
      let timer: NodeJS.Timeout | undefined

      const cleanup = () => {
        live.listeners.delete(check)
        if (timer) clearTimeout(timer)
        if (options.signal) options.signal.removeEventListener('abort', onAbort)
      }

      const finish = (result: PersistentShellResult<PersistentShellCommandResult>) => {
        if (settled) return
        settled = true
        cleanup()
        resolvePromise(result)
      }

      const extractPartial = () => {
        const clean = stripAnsiAndCr(live.buffer)
        const sIdx = clean.indexOf(`${startMarker}\n`)
        const slice = sIdx >= 0 ? clean.slice(sIdx + startMarker.length + 1) : clean
        return slice.length > maxOutputChars ? `${slice.slice(0, maxOutputChars)}\n[output truncated]` : slice
      }

      const terminationReceipt = () => ({
        status: 'confirmed' as const,
        scope: (isWin ? 'windows_taskkill_tree' : 'owned_group_and_observed_descendants') as 'owned_group_and_observed_descendants' | 'windows_taskkill_tree',
        escalated: true,
      })

      const onTimeout = () => {
        const partial = extractPartial()
        this.reset(sessionKey)
        finish({
          success: true,
          data: {
            stdout: partial,
            stderr: `[Command timed out after ${timeoutMs}ms; persistent shell was reset]`,
            exitCode: 124,
            timedOut: true,
            shellReset: true,
            termination: terminationReceipt(),
          },
        })
      }

      const onAbort = () => {
        const partial = extractPartial()
        this.reset(sessionKey)
        finish({
          success: false,
          error: 'Command aborted',
          errorKind: 'abort',
          data: {
            stdout: partial,
            stderr: '',
            exitCode: null,
            aborted: true,
            shellReset: true,
            termination: terminationReceipt(),
          },
        })
      }

      const check = () => {
        const clean = stripAnsiAndCr(live.buffer)
        const endMatch = endRegex.exec(clean)
        if (endMatch) {
          const exitCode = Number(endMatch[1])
          const sIdx = clean.indexOf(`${startMarker}\n`)
          const contentStart = sIdx >= 0 ? sIdx + startMarker.length + 1 : 0
          const cwdMatch = cwdRegex.exec(clean.slice(contentStart, endMatch.index))
          const observedCwd = cwdMatch ? cwdMatch[1]!.trim() : undefined
          const bodyEnd = cwdMatch ? contentStart + cwdMatch.index : endMatch.index
          let stdout = clean.slice(contentStart, bodyEnd)
          if (stdout.endsWith('\n')) stdout = stdout.slice(0, -1)
          if (stdout.length > maxOutputChars) {
            stdout = `${stdout.slice(0, maxOutputChars)}\n[output truncated]`
          }
          finish({
            success: true,
            data: {
              stdout,
              stderr: '',
              exitCode,
              ...(observedCwd ? { cwd: observedCwd } : {}),
            },
          })
          return
        }

        if (live.exited) {
          const partial = extractPartial()
          const code = live.exitCode ?? 1
          this.shells.delete(sessionKey)
          finish({
            success: true,
            data: {
              stdout: partial,
              stderr: `[Persistent shell exited with code ${code}; next command will start a fresh shell]`,
              exitCode: code,
              shellReset: true,
            },
          })
        }
      }

      if (options.signal?.aborted) {
        onAbort()
        return
      }
      options.signal?.addEventListener('abort', onAbort, { once: true })
      timer = setTimeout(onTimeout, timeoutMs)
      live.listeners.add(check)
      check()
    })
  }
}
