import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_BWRAP_MAX_FSIZE_BYTES,
  DEFAULT_BWRAP_MAX_PROCS,
} from './bwrap'
import {
  buildIsolatedToolchainCacheEnv,
  detectToolchainReadOnlyCaches,
  findSymlinkedWritableRootComponent,
  safeRealpath,
} from './pathCarveouts'
import type { PlatformCapabilityProfile, PlatformSandboxConfig } from './types'

export const LANDLOCK_HELPER_BINARY_NAME = 'fluxsbx-linux-landlock'
export const LANDLOCK_LSM_SYSFS_PATH = '/sys/kernel/security/lsm'

/**
 * Explicit read-only system roots granted to Landlock-confined subprocesses.
 * Intentionally excludes `$HOME` so user credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, etc.)
 * remain kernel-denied by Landlock default-deny without needing subpath carveouts.
 */
export const DEFAULT_LANDLOCK_READ_ONLY_SYSTEM_ROOTS: readonly string[] = [
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/lib32',
  '/etc',
  '/dev',
  '/proc',
  '/sys',
  '/opt',
  '/run/systemd/resolve',
] as const

/** Safe character devices that shell commands expect to open for writing (e.g. `2>/dev/null`). */
export const DEFAULT_LANDLOCK_WRITABLE_DEVICE_PATHS: readonly string[] = [
  '/dev/null',
  '/dev/zero',
  '/dev/full',
  '/dev/tty',
] as const

export interface LinuxLandlockSupport {
  available: boolean
  abiVersion: number
  helperPath?: string
  supportsNetworkRestriction: boolean
  lsmEnabled: boolean
  reason?: string
}

export interface LinuxLandlockProbeOutcome {
  status: number | null
  stdout?: string
  stderr?: string
  error?: Error
}

export interface DetectLinuxLandlockOptions {
  platform?: NodeJS.Platform
  helperPathOverride?: string
  lsmTextOverride?: string
  searchPaths?: readonly string[]
  probeRunner?: (helperPath: string) => LinuxLandlockProbeOutcome
}

export interface LinuxLandlockPreparationInput {
  helperPath: string
  abiVersion: number
  profile: PlatformCapabilityProfile
  workspaceRoot: string
  cwd: string
  scratchDir: string
  config: PlatformSandboxConfig
  proxyPorts?: {
    httpPort: number
    socksPort?: number
  }
  resourceLimits?: {
    maxProcesses?: number
    maxFileSizeBytes?: number
  } | false
  /** Optional homeDir override (primarily for unit tests). */
  homeDir?: string
}

export interface CompiledLinuxLandlockInvocation {
  executable: string
  abiVersion: number
  supportsNetworkRestriction: boolean
  readOnlyRoots: string[]
  writableRoots: string[]
  allowedTcpPorts: number[]
  extraEnv: Record<string, string>
  buildCommandArgs(command: string, args: readonly string[]): string[]
}

const landlockProbeCache = new Map<string, { ok: boolean; abiVersion: number; reason?: string }>()

export function clearLinuxLandlockProbeCache(): void {
  landlockProbeCache.clear()
}

export function isLandlockEnabledInLsm(lsmText?: string): boolean {
  try {
    const raw = lsmText !== undefined
      ? lsmText
      : (existsSync(LANDLOCK_LSM_SYSFS_PATH) ? readFileSync(LANDLOCK_LSM_SYSFS_PATH, 'utf8') : '')
    if (!raw.trim()) return false
    return raw
      .trim()
      .split(',')
      .map(item => item.trim().toLowerCase())
      .includes('landlock')
  } catch {
    return false
  }
}

function isExecutableHelperFile(candidatePath: string): boolean {
  try {
    if (!candidatePath.startsWith('/')) return false
    const real = safeRealpath(candidatePath, 'linux')
    const st = statSync(real)
    if (!st.isFile()) return false
    // Reject world-writable helper binaries or world-writable parent directories
    if ((st.mode & 0o002) !== 0) return false
    const parentSt = statSync(dirname(real))
    if ((parentSt.mode & 0o002) !== 0) return false
    accessSync(real, constants.X_OK)
    return true
  } catch {
    return false
  }
}

function getBundledHelperCandidates(): string[] {
  const candidates: string[] = []
  try {
    const thisDir = dirname(fileURLToPath(import.meta.url))
    // Covers both `src/sandbox/linuxLandlock.ts` -> `../../native/...` and `dist/sandbox/linuxLandlock.js` -> `../../native/...`
    candidates.push(resolve(thisDir, '..', '..', 'native', LANDLOCK_HELPER_BINARY_NAME))
  } catch {
    // Ignore import.meta.url resolution failure in unusual loaders
  }
  return candidates
}

export function findLinuxLandlockHelper(options?: {
  helperPathOverride?: string
  searchPaths?: readonly string[]
}): string | null {
  if (options?.helperPathOverride) {
    return options.helperPathOverride
  }

  const envOverride = process.env.FLUXAGENT_LANDLOCK_HELPER?.trim()
  const candidates: string[] = [
    ...(envOverride ? [envOverride] : []),
    ...(options?.searchPaths ?? []),
    ...getBundledHelperCandidates(),
    `/usr/local/libexec/${LANDLOCK_HELPER_BINARY_NAME}`,
    `/usr/libexec/${LANDLOCK_HELPER_BINARY_NAME}`,
    `/usr/local/bin/${LANDLOCK_HELPER_BINARY_NAME}`,
    `/usr/bin/${LANDLOCK_HELPER_BINARY_NAME}`,
  ]

  const seen = new Set<string>()
  for (const candidate of candidates) {
    if (!candidate || seen.has(candidate)) continue
    seen.add(candidate)
    if (isExecutableHelperFile(candidate)) {
      return safeRealpath(candidate, 'linux')
    }
  }
  return null
}

export function probeLinuxLandlockHelperAbi(
  helperPath: string,
  runner?: (helperPath: string) => LinuxLandlockProbeOutcome,
): { ok: boolean; abiVersion: number; reason?: string } {
  if (!runner) {
    const cached = landlockProbeCache.get(helperPath)
    if (cached) return cached
  }

  try {
    const outcome: LinuxLandlockProbeOutcome = runner
      ? runner(helperPath)
      : (() => {
          const proc = spawnSync(helperPath, ['--probe'], {
            timeout: 500,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
          })
          return {
            status: proc.status,
            stdout: typeof proc.stdout === 'string' ? proc.stdout : undefined,
            stderr: typeof proc.stderr === 'string' ? proc.stderr : undefined,
            error: proc.error,
          }
        })()

    if (outcome.status === 0 && !outcome.error) {
      const match = /\babi=(\d+)\b/.exec(outcome.stdout || '')
      const abiVersion = match ? Number.parseInt(match[1]!, 10) : 0
      if (Number.isInteger(abiVersion) && abiVersion >= 1) {
        const result = { ok: true, abiVersion }
        if (!runner) landlockProbeCache.set(helperPath, result)
        return result
      }
      const parseFail = {
        ok: false,
        abiVersion: 0,
        reason: `fluxsbx-linux-landlock (${helperPath}) --probe returned unrecognized output: ${(outcome.stdout || '').trim()}`,
      }
      if (!runner) landlockProbeCache.set(helperPath, parseFail)
      return parseFail
    }

    const detail = (outcome.stderr || outcome.error?.message || `exit code ${outcome.status ?? 'null'}`)
      .trim()
      .split(/\r?\n/)[0] || `exit code ${outcome.status ?? 'null'}`
    const failResult = {
      ok: false,
      abiVersion: 0,
      reason: `Linux Landlock helper (${helperPath}) probe failed: ${detail}`,
    }
    if (!runner) landlockProbeCache.set(helperPath, failResult)
    return failResult
  } catch (error) {
    const failResult = {
      ok: false,
      abiVersion: 0,
      reason: `Linux Landlock helper (${helperPath}) probe error: ${error instanceof Error ? error.message : String(error)}`,
    }
    if (!runner) landlockProbeCache.set(helperPath, failResult)
    return failResult
  }
}

export function detectLinuxLandlockSupport(options?: DetectLinuxLandlockOptions): LinuxLandlockSupport {
  const effectivePlatform = options?.platform ?? process.platform
  if (effectivePlatform !== 'linux') {
    return {
      available: false,
      abiVersion: 0,
      supportsNetworkRestriction: false,
      lsmEnabled: false,
      reason: `Linux Landlock sandbox is not supported on ${effectivePlatform}`,
    }
  }

  const lsmChecked = options?.lsmTextOverride !== undefined || existsSync(LANDLOCK_LSM_SYSFS_PATH)
  const lsmEnabled = lsmChecked ? isLandlockEnabledInLsm(options?.lsmTextOverride) : false
  if (lsmChecked && !lsmEnabled) {
    return {
      available: false,
      abiVersion: 0,
      supportsNetworkRestriction: false,
      lsmEnabled: false,
      reason: 'Linux kernel does not have Landlock enabled in /sys/kernel/security/lsm',
    }
  }

  const helperPath = findLinuxLandlockHelper({
    helperPathOverride: options?.helperPathOverride,
    searchPaths: options?.searchPaths,
  })
  if (!helperPath) {
    return {
      available: false,
      abiVersion: 0,
      supportsNetworkRestriction: false,
      lsmEnabled,
      reason: `${LANDLOCK_HELPER_BINARY_NAME} helper binary not found (compile packages/platform/native/fluxsbx-linux-landlock.c)`,
    }
  }

  const shouldProbe = Boolean(options?.probeRunner) || (process.platform === 'linux' && !options?.helperPathOverride)
  if (!shouldProbe) {
    return {
      available: false,
      abiVersion: 0,
      supportsNetworkRestriction: false,
      helperPath,
      lsmEnabled,
      reason: 'Linux Landlock ABI probe skipped on non-Linux host without probeRunner',
    }
  }

  const probe = probeLinuxLandlockHelperAbi(helperPath, options?.probeRunner)
  if (!probe.ok || probe.abiVersion < 1) {
    return {
      available: false,
      abiVersion: 0,
      helperPath,
      supportsNetworkRestriction: false,
      lsmEnabled,
      reason: probe.reason || 'Linux Landlock kernel ABI unavailable',
    }
  }

  return {
    available: true,
    abiVersion: probe.abiVersion,
    helperPath,
    supportsNetworkRestriction: probe.abiVersion >= 4,
    lsmEnabled: true,
  }
}

export function prepareLinuxLandlockSandbox(
  input: LinuxLandlockPreparationInput,
): CompiledLinuxLandlockInvocation {
  const canonicalScratch = safeRealpath(input.scratchDir, 'linux')
  const canonicalWorkspace = safeRealpath(input.workspaceRoot, 'linux')

  // Validate writable roots against symlink traversal attacks (same invariant as bwrap/seatbelt)
  const rawWritableRoots: string[] = [input.scratchDir]
  if (input.profile === 'workspace-write') {
    rawWritableRoots.unshift(input.workspaceRoot)
    for (const extra of input.config.filesystem.writableRoots) {
      rawWritableRoots.push(extra)
    }
  }

  const writableRoots: string[] = []
  const seenWritable = new Set<string>()
  for (const candidate of rawWritableRoots) {
    const symlinkHit = findSymlinkedWritableRootComponent(candidate, 'linux')
    if (symlinkHit && candidate !== input.scratchDir) {
      throw new Error(`Refusing symlinked writable sandbox root component: ${symlinkHit}`)
    }
    const resolved = safeRealpath(candidate, 'linux')
    if (!seenWritable.has(resolved)) {
      seenWritable.add(resolved)
      writableRoots.push(resolved)
    }
  }

  // Build explicit read-only allowlist: system roots + workspace (when read-only) + allowRead + RO toolchain caches
  const readOnlySet = new Set<string>(DEFAULT_LANDLOCK_READ_ONLY_SYSTEM_ROOTS)
  if (input.profile === 'read-only') {
    readOnlySet.add(canonicalWorkspace)
  }
  for (const allowed of input.config.filesystem.allowRead) {
    readOnlySet.add(safeRealpath(allowed, 'linux'))
  }
  const toolchainCaches = input.profile === 'workspace-write'
    ? detectToolchainReadOnlyCaches(input.workspaceRoot, input.homeDir, { platform: 'linux' })
    : []
  for (const cacheRoot of toolchainCaches) {
    readOnlySet.add(safeRealpath(cacheRoot, 'linux'))
  }

  const readOnlyRoots = [...readOnlySet]
  const extraEnv = buildIsolatedToolchainCacheEnv(canonicalScratch)

  const helperArgs: string[] = []
  for (const roRoot of readOnlyRoots) {
    helperArgs.push('--ro', roRoot)
  }
  for (const rwRoot of writableRoots) {
    helperArgs.push('--rw', rwRoot)
  }
  for (const devPath of DEFAULT_LANDLOCK_WRITABLE_DEVICE_PATHS) {
    helperArgs.push('--rw', devPath)
  }

  const supportsNetworkRestriction = input.abiVersion >= 4
  const netMode = input.config.network.mode
  const allowedTcpPorts: number[] = []
  if (netMode !== 'open') {
    helperArgs.push('--deny-net')
    if (input.config.network.allowLocalBinding) {
      helperArgs.push('--allow-local-bind')
    }
    if (netMode === 'allowlist' && input.proxyPorts) {
      const candidatePorts = [input.proxyPorts.httpPort, input.proxyPorts.socksPort]
      for (const port of candidatePorts) {
        if (typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535) {
          if (!allowedTcpPorts.includes(port)) {
            allowedTcpPorts.push(port)
            helperArgs.push('--allow-tcp-port', String(port))
          }
        }
      }
    }
  }

  if (input.resourceLimits !== false) {
    const maxProcs = Math.max(16, Math.floor(input.resourceLimits?.maxProcesses ?? DEFAULT_BWRAP_MAX_PROCS))
    const maxFsizeBytes = Math.max(
      1024 * 1024,
      Math.floor(input.resourceLimits?.maxFileSizeBytes ?? DEFAULT_BWRAP_MAX_FSIZE_BYTES),
    )
    helperArgs.push('--max-procs', String(maxProcs), '--max-fsize', String(maxFsizeBytes))
  }

  return {
    executable: input.helperPath,
    abiVersion: input.abiVersion,
    supportsNetworkRestriction,
    readOnlyRoots,
    writableRoots,
    allowedTcpPorts,
    extraEnv,
    buildCommandArgs(command: string, args: readonly string[]): string[] {
      return [...helperArgs, '--', command, ...args]
    },
  }
}
