import { spawnSync } from 'node:child_process'
import { accessSync, constants, existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, isAbsolute, join, resolve } from 'node:path'
import {
  buildIsolatedToolchainCacheEnv,
  computeDefaultDenyReadPaths,
  computeProtectedWriteCarveouts,
  detectToolchainReadOnlyCaches,
  findSymlinkedWritableRootComponent,
  prepareProtectedDotfileGuardPlan,
  safeRealpath,
  type ProtectedDotfileGuardPlan,
} from './pathCarveouts'
import { DEFAULT_INNER_HTTP_PROXY_PORT, DEFAULT_INNER_SOCKS_PROXY_PORT } from './sandboxProxy'
import type { PlatformCapabilityProfile, PlatformSandboxConfig } from './types'

export function isWsl1Environment(procVersionText?: string): boolean {
  try {
    const text = procVersionText ?? (existsSync('/proc/version') ? readFileSync('/proc/version', 'utf8') : '')
    if (!text) return false
    const lower = text.toLowerCase()
    return lower.includes('microsoft') && !lower.includes('wsl2') && !lower.includes('microsoft-standard')
  } catch {
    return false
  }
}

export const DEFAULT_BWRAP_MAX_PROCS = 512
export const DEFAULT_BWRAP_MAX_FSIZE_BYTES = 1024 * 1024 * 1024 // 1 GiB

function isPathTrustedForSandboxBinary(
  candidatePath: string,
  disallowedRoots: readonly string[],
): boolean {
  try {
    const real = safeRealpath(candidatePath, 'linux')
    for (const root of disallowedRoots) {
      const canonicalRoot = safeRealpath(root, 'linux')
      if (real === canonicalRoot || real.startsWith(`${canonicalRoot}/`)) {
        return false
      }
    }
    const st = statSync(real)
    if (!st.isFile()) return false
    // Require root-owned binary so user-writable directories (e.g. ~/.local/bin/bwrap) cannot hijack the sandbox
    if (st.uid !== 0) return false
    accessSync(real, constants.X_OK)
    // Reject group/world-writable binaries
    if ((st.mode & 0o002) !== 0) return false
    let ancestor = dirname(real)
    while (true) {
      const ancStat = statSync(ancestor)
      if (ancStat.uid !== 0) return false
      if ((ancStat.mode & 0o002) !== 0 && (ancStat.mode & 0o1000) === 0) {
        return false
      }
      const parent = dirname(ancestor)
      if (parent === ancestor) break
      ancestor = parent
    }
    return true
  } catch {
    return false
  }
}

export function findTrustedLinuxExecutable(
  binaryName: string,
  disallowedRoots: readonly string[] = [],
  envPath = process.env.PATH || '/usr/bin:/bin',
): string | null {
  const standardCandidates = [`/usr/bin/${binaryName}`, `/bin/${binaryName}`, `/usr/local/bin/${binaryName}`]
  const pathDirs = envPath.split(delimiter).filter(Boolean).map(dir => resolve(dir))
  const allCandidates = [...standardCandidates, ...pathDirs.map(dir => join(dir, binaryName))]
  const seen = new Set<string>()
  for (const candidate of allCandidates) {
    if (seen.has(candidate)) continue
    seen.add(candidate)
    if (isPathTrustedForSandboxBinary(candidate, disallowedRoots)) {
      return safeRealpath(candidate, 'linux')
    }
  }
  return null
}

export interface LinuxSandboxAvailability {
  available: boolean
  bwrapPath?: string
  socatPath?: string
  reason?: string
}

export interface DetectLinuxBwrapOptions {
  platform?: NodeJS.Platform
  bwrapPathOverride?: string
  skipNamespaceProbe?: boolean
  probeRunner?: (bwrapPath: string) => { status: number | null; stderr?: string; error?: Error }
}

const bwrapNamespaceProbeCache = new Map<string, { ok: boolean; reason?: string }>()

export function clearLinuxBwrapProbeCache(): void {
  bwrapNamespaceProbeCache.clear()
}

export function probeLinuxBwrapUserNamespace(
  bwrapPath: string,
  runner?: (bwrapPath: string) => { status: number | null; stderr?: string; error?: Error },
): { ok: boolean; reason?: string } {
  if (!runner) {
    const cached = bwrapNamespaceProbeCache.get(bwrapPath)
    if (cached) return cached
  }

  try {
    const outcome = runner
      ? runner(bwrapPath)
      : (() => {
          const proc = spawnSync(
            bwrapPath,
            ['--ro-bind', '/', '/', '--unshare-user', '--', 'true'],
            { timeout: 500, encoding: 'utf8', stdio: ['ignore', 'ignore', 'pipe'] },
          )
          return {
            status: proc.status,
            stderr: typeof proc.stderr === 'string' ? proc.stderr : undefined,
            error: proc.error,
          }
        })()

    if (outcome.status === 0 && !outcome.error) {
      const okResult = { ok: true }
      if (!runner) bwrapNamespaceProbeCache.set(bwrapPath, okResult)
      return okResult
    }

    const rawDetail = (outcome.stderr || outcome.error?.message || `exit code ${outcome.status ?? 'null'}`)
      .trim()
      .split(/\r?\n/)[0] || `exit code ${outcome.status ?? 'null'}`
    const failResult = {
      ok: false,
      reason: `bubblewrap (${bwrapPath}) failed unprivileged user-namespace probe (e.g. Ubuntu 24.04+ AppArmor userns restriction): ${rawDetail}`,
    }
    if (!runner) bwrapNamespaceProbeCache.set(bwrapPath, failResult)
    return failResult
  } catch (error) {
    const failResult = {
      ok: false,
      reason: `bubblewrap (${bwrapPath}) user-namespace probe failed: ${error instanceof Error ? error.message : String(error)}`,
    }
    if (!runner) bwrapNamespaceProbeCache.set(bwrapPath, failResult)
    return failResult
  }
}

export function detectLinuxBwrapAvailability(
  disallowedRoots: readonly string[] = [],
  options?: DetectLinuxBwrapOptions,
): LinuxSandboxAvailability {
  const effectivePlatform = options?.platform ?? process.platform
  if (effectivePlatform !== 'linux') {
    return { available: false, reason: `Linux bwrap sandbox is not supported on ${effectivePlatform}` }
  }
  if (!options?.bwrapPathOverride && isWsl1Environment()) {
    return { available: false, reason: 'WSL1 lacks real Linux kernel namespaces; upgrade to WSL2 for OS sandboxing' }
  }
  const bwrapPath = options?.bwrapPathOverride ?? findTrustedLinuxExecutable('bwrap', disallowedRoots)
  if (!bwrapPath) {
    return { available: false, reason: 'bubblewrap (bwrap) executable not found in trusted system paths' }
  }
  const shouldRunProbe = Boolean(options?.probeRunner)
    || (process.platform === 'linux' && !options?.bwrapPathOverride && !options?.skipNamespaceProbe)
  if (shouldRunProbe) {
    const probe = probeLinuxBwrapUserNamespace(bwrapPath, options?.probeRunner)
    if (!probe.ok) {
      return {
        available: false,
        bwrapPath,
        reason: probe.reason || 'bubblewrap unprivileged user namespaces are blocked on this Linux host',
      }
    }
  }
  const socatPath = options?.bwrapPathOverride
    ? undefined
    : (findTrustedLinuxExecutable('socat', disallowedRoots) ?? undefined)
  return { available: true, bwrapPath, socatPath }
}

const GLOB_META_RE = /[*?[\]{}]/

function compileGlobSegmentRegex(segment: string): RegExp {
  let out = '^'
  let i = 0
  while (i < segment.length) {
    const ch = segment[i]!
    if (ch === '*') {
      out += '[^/]*'
      i += 1
      continue
    }
    if (ch === '?') {
      out += '[^/]'
      i += 1
      continue
    }
    if (ch === '[') {
      const close = segment.indexOf(']', i + 1)
      if (close > i + 1) {
        let cls = segment.slice(i + 1, close)
        if (cls.startsWith('!')) cls = `^${cls.slice(1)}`
        out += `[${cls.replace(/\\/g, '\\\\')}]`
        i = close + 1
        continue
      }
    }
    if (ch === '{') {
      const close = segment.indexOf('}', i + 1)
      if (close > i + 1) {
        const alts = segment
          .slice(i + 1, close)
          .split(',')
          .map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        out += `(?:${alts.join('|')})`
        i = close + 1
        continue
      }
    }
    out += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    i += 1
  }
  out += '$'
  return new RegExp(out)
}

export const DEFAULT_DENY_READ_GLOB_MAX_DEPTH = 5
export const DEFAULT_DENY_READ_GLOB_MAX_ENTRIES = 8_192

const SKIPPED_BUILD_VENDOR_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'target',
  '.next',
])

function isSkippedDirExplicitlyTargeted(segment: string, dirName: string): boolean {
  if (segment === dirName) return true
  if (segment.startsWith('{') && segment.endsWith('}')) {
    return segment
      .slice(1, -1)
      .split(',')
      .some(part => part === dirName)
  }
  return false
}

// Bounded up-to-5-level glob expansion for Linux `bwrap` `denyRead` patterns
// (e.g. `*.pem`, `.env*`, `.env.*`, recursive `.key`, `secrets/*.pem`, `~/.env.*`) across
// `workspaceRoot` and `homedir()`.
export function expandBoundedDenyReadGlobs(
  patterns: readonly string[],
  searchRoots: readonly string[],
  options: { homeDir?: string; maxScannedEntries?: number; maxDepth?: number } = {},
): string[] {
  const home = options.homeDir ?? homedir()
  const maxEntries = options.maxScannedEntries ?? DEFAULT_DENY_READ_GLOB_MAX_ENTRIES
  const maxDepth = options.maxDepth ?? DEFAULT_DENY_READ_GLOB_MAX_DEPTH
  let scanned = 0
  const matched = new Set<string>()
  const dirCache = new Map<string, Array<{ name: string; isDir: boolean }>>()

  const safeListDir = (dir: string): Array<{ name: string; isDir: boolean }> => {
    const cached = dirCache.get(dir)
    if (cached !== undefined) return cached
    if (scanned >= maxEntries) return []
    try {
      const entries = readdirSync(dir, { withFileTypes: true })
      const out: Array<{ name: string; isDir: boolean }> = []
      for (const entry of entries) {
        if (scanned >= maxEntries) break
        scanned += 1
        out.push({ name: entry.name, isDir: entry.isDirectory() })
      }
      dirCache.set(dir, out)
      return out
    } catch {
      dirCache.set(dir, [])
      return []
    }
  }

  const recordMatch = (candidate: string) => {
    if (!existsSync(candidate)) return
    matched.add(resolve(candidate))
    matched.add(safeRealpath(candidate, 'linux'))
  }

  const walkSegments = (baseDir: string, segments: readonly string[], wildcardDepth: number) => {
    if (scanned >= maxEntries && !dirCache.has(baseDir) && segments.length > 0) {
      const head = segments[0]!
      if (head === '**' || GLOB_META_RE.test(head)) return
    }
    if (segments.length === 0) {
      recordMatch(baseDir)
      return
    }
    const [head, ...rest] = segments as [string, ...string[]]
    if (head === '**') {
      // Bounded recursive match up to maxDepth (default 5), skipping heavy build/vendor dirs
      walkSegments(baseDir, rest, wildcardDepth)
      if (wildcardDepth + 1 < maxDepth || (wildcardDepth < maxDepth && rest.every(seg => !GLOB_META_RE.test(seg)))) {
        for (const entry of safeListDir(baseDir)) {
          if (!entry.isDir || SKIPPED_BUILD_VENDOR_DIRS.has(entry.name)) continue
          walkSegments(join(baseDir, entry.name), segments, wildcardDepth + 1)
        }
      }
      return
    }

    if (!GLOB_META_RE.test(head)) {
      const nextPath = join(baseDir, head)
      if (!existsSync(nextPath)) return
      walkSegments(nextPath, rest, wildcardDepth)
      return
    }

    if (wildcardDepth >= maxDepth) return
    const matcher = compileGlobSegmentRegex(head)
    for (const entry of safeListDir(baseDir)) {
      if (
        SKIPPED_BUILD_VENDOR_DIRS.has(entry.name)
        && (rest.length > 0 || entry.isDir)
        && !isSkippedDirExplicitlyTargeted(head, entry.name)
      ) {
        continue
      }
      if (matcher.test(entry.name)) {
        walkSegments(join(baseDir, entry.name), rest, wildcardDepth + 1)
      }
    }
  }

  const normalizedRoots = [...new Set([...searchRoots, home].map(r => safeRealpath(r, 'linux')))]

  for (const rawPattern of patterns) {
    const trimmed = rawPattern.trim()
    if (!trimmed || !GLOB_META_RE.test(trimmed)) continue
    const posixPattern = trimmed.replace(/\\/g, '/')

    if (posixPattern === '~' || posixPattern.startsWith('~/')) {
      const rel = posixPattern.slice(2).split('/').filter(Boolean)
      if (rel.length === 1) {
        walkSegments(home, ['**', rel[0]!], 0)
      } else {
        walkSegments(home, rel, 0)
      }
      continue
    }

    if (isAbsolute(posixPattern)) {
      const parts = posixPattern.split('/').filter(Boolean)
      let firstGlobIdx = parts.findIndex(p => GLOB_META_RE.test(p) || p === '**')
      if (firstGlobIdx < 0) firstGlobIdx = parts.length
      const staticPrefix = `/${parts.slice(0, firstGlobIdx).join('/')}`
      const rest = parts.slice(firstGlobIdx)
      if (existsSync(staticPrefix)) {
        walkSegments(staticPrefix, rest, 0)
      }
      continue
    }

    const relParts = posixPattern.replace(/^\.\/+/, '').split('/').filter(Boolean)
    if (relParts.length === 0) continue

    for (const root of normalizedRoots) {
      if (!existsSync(root)) continue
      if (relParts.length === 1) {
        // Single-segment sensitive globs (e.g. `*.pem`, `.env*`) expand up to maxDepth (default 5)
        walkSegments(root, ['**', relParts[0]!], 0)
      } else {
        walkSegments(root, relParts, 0)
      }
    }
  }

  return [...matched]
}

export interface BwrapCompilationInput {
  bwrapPath: string
  socatPath?: string
  /** Optional trusted `prlimit` binary path for enforcing RLIMIT_NPROC/RLIMIT_FSIZE when not shell-wrapped. */
  prlimitPath?: string
  profile: PlatformCapabilityProfile
  workspaceRoot: string
  cwd: string
  scratchDir: string
  config: PlatformSandboxConfig
  proxyUnixSockets?: {
    httpSocketPath: string
    socksSocketPath?: string
    innerHttpPort?: number
    innerSocksPort?: number
  }
  /** Optional open file descriptor containing compiled Seccomp-BPF `sock_filter` bytecode. */
  seccompFd?: number
  /** Optional host path to compiled Seccomp-BPF bytecode; opens on FD 3 via `/bin/sh` wrapper before `exec bwrap --seccomp 3`. */
  seccompBpfPath?: string
  /** Resource caps applied to sandboxed child processes; pass `false` to disable. */
  resourceLimits?: {
    maxProcesses?: number
    maxFileSizeBytes?: number
  } | false
}

export interface CompiledBwrapInvocation {
  executable: string
  writableRoots: string[]
  deniedWritePaths: string[]
  deniedReadPaths: string[]
  cleanupEmptyMountStubs: string[]
  dotfileGuardPlan: ProtectedDotfileGuardPlan
  /** Isolated toolchain cache environment variables pointing into `${scratchDir}/cache`. */
  extraEnv: Record<string, string>
  buildCommandArgs(command: string, args: readonly string[]): string[]
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

export function compileLinuxBwrapInvocation(input: BwrapCompilationInput): CompiledBwrapInvocation {
  const rawWritableRoots: string[] = [input.scratchDir]
  const toolchainCacheRoots = input.profile === 'workspace-write'
    ? detectToolchainReadOnlyCaches(input.workspaceRoot, undefined, { platform: 'linux' })
    : []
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
  // Mount shallower paths before deeper paths
  writableRoots.sort((a, b) => a.length - b.length)

  const canonicalScratch = safeRealpath(input.scratchDir, 'linux')
  const extraEnv = buildIsolatedToolchainCacheEnv(canonicalScratch)
  const userWriteRoots = writableRoots.filter(r => r !== canonicalScratch)
  const carveouts = computeProtectedWriteCarveouts(userWriteRoots, input.config.filesystem.denyWrite, {
    allowGitConfig: input.config.filesystem.allowGitConfig,
    platform: 'linux',
  })

  const canonicalWorkspace = safeRealpath(input.workspaceRoot, 'linux')
  const defaultDenyReads = computeDefaultDenyReadPaths('linux')
  const denyReadPaths = new Set<string>(defaultDenyReads)
  const globPatterns: string[] = []
  for (const extra of input.config.filesystem.denyRead) {
    if (GLOB_META_RE.test(extra)) {
      globPatterns.push(extra)
    } else {
      denyReadPaths.add(safeRealpath(extra, 'linux'))
    }
  }
  if (globPatterns.length > 0) {
    const expandedGlobs = expandBoundedDenyReadGlobs(globPatterns, [canonicalWorkspace])
    for (const match of expandedGlobs) {
      if (match !== canonicalWorkspace && match !== canonicalScratch) {
        denyReadPaths.add(match)
      }
    }
  }
  for (const item of [...denyReadPaths]) {
    if (canonicalWorkspace === item || canonicalWorkspace.startsWith(`${item}/`)) {
      if (!input.config.filesystem.denyRead.some(u => !GLOB_META_RE.test(u) && safeRealpath(u, 'linux') === item)) {
        denyReadPaths.delete(item)
      }
    }
  }

  const bwrapArgs: string[] = [
    '--new-session',
    '--die-with-parent',
    '--unshare-user',
    '--unshare-ipc',
    '--unshare-pid',
    '--unshare-uts',
    '--cap-drop', 'ALL',
  ]

  const effectiveSeccompFd = input.seccompBpfPath ? 3 : input.seccompFd
  if (effectiveSeccompFd !== undefined) {
    bwrapArgs.push('--seccomp', String(effectiveSeccompFd))
  }

  const netMode = input.config.network.mode
  if (netMode !== 'open') {
    bwrapArgs.push('--unshare-net')
  }

  // Base read-only root + safe /dev + /proc
  bwrapArgs.push('--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc')

  // Mask WSL2 interop & WSLg duplicate host root escape paths when present
  if (existsSync('/run/WSL')) {
    bwrapArgs.push('--tmpfs', '/run/WSL')
  }
  if (existsSync('/mnt/wslg/distro')) {
    bwrapArgs.push('--perms', '000', '--tmpfs', '/mnt/wslg/distro', '--remount-ro', '/mnt/wslg/distro')
  }

  // Apply writable roots
  for (const root of writableRoots) {
    if (existsSync(root)) {
      bwrapArgs.push('--bind', root, root)
    }
  }

  // Mount global host toolchain caches READ-ONLY (never RW) to prevent host cache poisoning;
  // package managers write into isolated `${scratchDir}/cache` via --setenv below.
  for (const cacheRoot of toolchainCacheRoots) {
    const resolvedCache = safeRealpath(cacheRoot, 'linux')
    if (existsSync(resolvedCache)) {
      bwrapArgs.push('--ro-bind', resolvedCache, resolvedCache)
    }
  }

  // Direct package manager caches into isolated scratch directory inside the sandbox
  for (const [envKey, envValue] of Object.entries(extraEnv)) {
    bwrapArgs.push('--setenv', envKey, envValue)
  }

  // Overlay read-only carveouts inside writable roots (shallowest first).
  // Never mount `--tmpfs` onto non-existent files (which would create empty directories on host workspace).
  const sortedCarveouts = [...carveouts].sort((a, b) => a.resolvedPath.length - b.resolvedPath.length)
  const cleanupEmptyMountStubs: string[] = []
  const mountedReadOnlyDirs: string[] = []
  const deniedWriteSet = new Set<string>()
  for (const carveout of sortedCarveouts) {
    deniedWriteSet.add(carveout.resolvedPath)
    const coveredByParentRo = mountedReadOnlyDirs.some(
      roDir => carveout.resolvedPath === roDir || carveout.resolvedPath.startsWith(`${roDir}/`),
    )
    if (coveredByParentRo) continue

    if (carveout.exists) {
      bwrapArgs.push('--ro-bind', carveout.resolvedPath, carveout.resolvedPath)
      if (carveout.isDirectory) {
        mountedReadOnlyDirs.push(carveout.resolvedPath)
      }
    } else if (carveout.expectedKind === 'directory' && carveout.mountStubWhenMissing) {
      const parentDir = dirname(carveout.resolvedPath)
      try {
        if (existsSync(parentDir) && lstatSync(parentDir).isDirectory()) {
          cleanupEmptyMountStubs.push(carveout.resolvedPath)
          mountedReadOnlyDirs.push(carveout.resolvedPath)
          bwrapArgs.push('--perms', '0555', '--tmpfs', carveout.resolvedPath, '--remount-ro', carveout.resolvedPath)
        }
      } catch {
        // Ignore transient disappearance of parent directory
      }
    }
  }
  const deniedWriteReport = [...deniedWriteSet]
  const dotfileGuardPlan = prepareProtectedDotfileGuardPlan(sortedCarveouts, cleanupEmptyMountStubs)

  // Mask denied read paths (follow symlinks via statSync so directory symlinks receive --tmpfs, not --ro-bind /dev/null)
  const deniedReadReport: string[] = []
  for (const denied of denyReadPaths) {
    let st: ReturnType<typeof statSync>
    try {
      st = statSync(denied)
    } catch {
      try {
        st = lstatSync(denied)
      } catch {
        continue
      }
    }
    deniedReadReport.push(denied)
    if (st.isDirectory()) {
      bwrapArgs.push('--perms', '000', '--tmpfs', denied, '--remount-ro', denied)
    } else {
      bwrapArgs.push('--ro-bind', '/dev/null', denied)
    }
  }

  // Re-bind narrow allowRead exceptions as read-only
  for (const allowed of input.config.filesystem.allowRead) {
    const real = safeRealpath(allowed, 'linux')
    if (existsSync(real)) {
      bwrapArgs.push('--ro-bind', real, real)
    }
  }

  // Bind Unix domain proxy sockets when allowlist proxy bridge is active
  const useSocatBridge = netMode === 'allowlist'
    && Boolean(input.socatPath && input.proxyUnixSockets?.httpSocketPath)
  if (useSocatBridge && input.proxyUnixSockets) {
    const socksDir = dirname(input.proxyUnixSockets.httpSocketPath)
    if (socksDir.startsWith(`${canonicalScratch}/`) && existsSync(socksDir)) {
      // Lock down the socket directory inside scratchDir as read-only so sandboxed code cannot unlink/swap sockets
      bwrapArgs.push('--ro-bind', socksDir, socksDir)
    }
    bwrapArgs.push('--ro-bind', input.proxyUnixSockets.httpSocketPath, input.proxyUnixSockets.httpSocketPath)
    if (input.proxyUnixSockets.socksSocketPath) {
      bwrapArgs.push('--ro-bind', input.proxyUnixSockets.socksSocketPath, input.proxyUnixSockets.socksSocketPath)
    }
  }

  if (input.seccompBpfPath && existsSync(input.seccompBpfPath)) {
    // Hide the raw BPF file inside the sandbox namespace after bwrap reads FD 3
    bwrapArgs.push('--ro-bind', '/dev/null', input.seccompBpfPath)
  }

  bwrapArgs.push('--chdir', safeRealpath(input.cwd, 'linux'))

  const limitsConfig = input.resourceLimits
  const limitsEnabled = limitsConfig !== false
  const maxProcs = limitsEnabled
    ? Math.max(16, Math.floor(limitsConfig?.maxProcesses ?? DEFAULT_BWRAP_MAX_PROCS))
    : 0
  const maxFsizeBytes = limitsEnabled
    ? Math.max(1024 * 1024, Math.floor(limitsConfig?.maxFileSizeBytes ?? DEFAULT_BWRAP_MAX_FSIZE_BYTES))
    : 0
  const maxFsizeBlocks = limitsEnabled ? Math.max(1, Math.floor(maxFsizeBytes / 512)) : 0
  const ulimitPrelude = limitsEnabled
    ? `ulimit -u ${maxProcs} 2>/dev/null || ulimit -p ${maxProcs} 2>/dev/null || true; ulimit -f ${maxFsizeBlocks} 2>/dev/null || true;`
    : ''

  const wrapWithSeccompFd = (rawBwrapArgs: string[]): string[] => {
    if (!input.seccompBpfPath) return rawBwrapArgs
    return [
      '-c',
      'exec 3<"$1"; shift; exec "$@"',
      'fluxsbx',
      input.seccompBpfPath,
      input.bwrapPath,
      ...rawBwrapArgs,
    ]
  }

  return {
    executable: input.seccompBpfPath ? '/bin/sh' : input.bwrapPath,
    writableRoots,
    deniedWritePaths: deniedWriteReport,
    deniedReadPaths: deniedReadReport,
    cleanupEmptyMountStubs,
    dotfileGuardPlan,
    extraEnv,
    buildCommandArgs(command: string, args: readonly string[]): string[] {
      const execLine = `exec ${[command, ...args].map(shellSingleQuote).join(' ')}`
      if (useSocatBridge && input.socatPath && input.proxyUnixSockets) {
        const socat = shellSingleQuote(input.socatPath)
        const httpSock = shellSingleQuote(input.proxyUnixSockets.httpSocketPath)
        const httpPort = input.proxyUnixSockets.innerHttpPort ?? DEFAULT_INNER_HTTP_PROXY_PORT
        const socksPort = input.proxyUnixSockets.innerSocksPort ?? DEFAULT_INNER_SOCKS_PROXY_PORT
        const bridgeCommands = [
          `${socat} TCP-LISTEN:${httpPort},bind=127.0.0.1,fork,reuseaddr,max-children=64 UNIX-CONNECT:${httpSock} >/dev/null 2>&1 &`,
        ]
        if (input.proxyUnixSockets.socksSocketPath) {
          const socksSock = shellSingleQuote(input.proxyUnixSockets.socksSocketPath)
          bridgeCommands.push(
            `${socat} TCP-LISTEN:${socksPort},bind=127.0.0.1,fork,reuseaddr,max-children=64 UNIX-CONNECT:${socksSock} >/dev/null 2>&1 &`,
          )
        }
        // Bounded ~150ms readiness wait polling /proc/net/tcp so fast commands don't hit ECONNREFUSED
        const httpPortHex = httpPort.toString(16).toUpperCase().padStart(4, '0')
        const socksPortHex = input.proxyUnixSockets.socksSocketPath
          ? socksPort.toString(16).toUpperCase().padStart(4, '0')
          : null
        const readyCheck = socksPortHex
          ? `case "$_t" in *":${httpPortHex} "*) case "$_t" in *":${socksPortHex} "*) break;; esac;; esac`
          : `case "$_t" in *":${httpPortHex} "*) break;; esac`
        const waitLoop = `_i=0; while [ "$_i" -lt 15 ]; do _t="$(cat /proc/net/tcp 2>/dev/null)" || break; ${readyCheck}; sleep 0.01 2>/dev/null || break; _i=$((_i+1)); done;`
        const script = [ulimitPrelude, ...bridgeCommands, waitLoop, execLine].filter(Boolean).join(' ')
        return wrapWithSeccompFd([...bwrapArgs, '--', '/bin/sh', '-c', script])
      }
      if (limitsEnabled && input.prlimitPath) {
        return wrapWithSeccompFd([
          ...bwrapArgs,
          '--',
          input.prlimitPath,
          `--nproc=${maxProcs}`,
          `--fsize=${maxFsizeBytes}`,
          '--',
          command,
          ...args,
        ])
      }
      if (limitsEnabled) {
        return wrapWithSeccompFd([...bwrapArgs, '--', '/bin/sh', '-c', `${ulimitPrelude} ${execLine}`])
      }
      return wrapWithSeccompFd([...bwrapArgs, '--', command, ...args])
    },
  }
}
