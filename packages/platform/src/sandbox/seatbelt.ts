import { existsSync, lstatSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename } from 'node:path'
import {
  buildIsolatedToolchainCacheEnv,
  collectProtectedAncestorsWithinRoots,
  computeDefaultDenyReadPaths,
  computeProtectedWriteCarveouts,
  findSymlinkedWritableRootComponent,
  normalizeMacSystemAliases,
  PROTECTED_METADATA_DIR_NAMES,
  PROTECTED_METADATA_FILE_NAMES,
  safeRealpath,
} from './pathCarveouts'
import type { PlatformCapabilityProfile, PlatformSandboxConfig, SandboxResourceLimits } from './types'

export const MACOS_SEATBELT_EXECUTABLE = '/usr/bin/sandbox-exec'

const POSIX_SHELL_BASENAMES = new Set(['sh', 'zsh', 'bash', 'dash'])

const SEATBELT_BASE_BODY = `
(allow process-exec)
(allow process-fork)
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))

(allow file-write-data
  (require-all
    (path "/dev/null")
    (vnode-type CHARACTER-DEVICE)))

(allow sysctl-read
  (sysctl-name "hw.activecpu")
  (sysctl-name "hw.busfrequency_compat")
  (sysctl-name "hw.byteorder")
  (sysctl-name "hw.cacheconfig")
  (sysctl-name "hw.cachelinesize_compat")
  (sysctl-name "hw.cpufamily")
  (sysctl-name "hw.cpufrequency_compat")
  (sysctl-name "hw.cputype")
  (sysctl-name "hw.l1dcachesize_compat")
  (sysctl-name "hw.l1icachesize_compat")
  (sysctl-name "hw.l2cachesize_compat")
  (sysctl-name "hw.l3cachesize_compat")
  (sysctl-name "hw.logicalcpu_max")
  (sysctl-name "hw.machine")
  (sysctl-name "hw.model")
  (sysctl-name "hw.memsize")
  (sysctl-name "hw.ncpu")
  (sysctl-name "hw.nperflevels")
  (sysctl-name-prefix "hw.optional.arm.")
  (sysctl-name-prefix "hw.optional.armv8_")
  (sysctl-name "hw.packages")
  (sysctl-name "hw.pagesize_compat")
  (sysctl-name "hw.pagesize")
  (sysctl-name "hw.physicalcpu")
  (sysctl-name "hw.physicalcpu_max")
  (sysctl-name "hw.logicalcpu")
  (sysctl-name "hw.cpufrequency")
  (sysctl-name "hw.tbfrequency_compat")
  (sysctl-name "hw.vectorunit")
  (sysctl-name "machdep.cpu.brand_string")
  (sysctl-name "kern.argmax")
  (sysctl-name "kern.boottime")
  (sysctl-name "kern.hostname")
  (sysctl-name "kern.maxfilesperproc")
  (sysctl-name "kern.maxproc")
  (sysctl-name "kern.osproductversion")
  (sysctl-name "kern.osrelease")
  (sysctl-name "kern.ostype")
  (sysctl-name "kern.osvariant_status")
  (sysctl-name "kern.osversion")
  (sysctl-name "kern.secure_kernel")
  (sysctl-name "kern.sysv.semmns")
  (sysctl-name "kern.usrstack64")
  (sysctl-name "kern.version")
  (sysctl-name "sysctl.proc_cputype")
  (sysctl-name "vm.loadavg")
  (sysctl-name-prefix "hw.perflevel")
  (sysctl-name-prefix "kern.proc.pgrp.")
  (sysctl-name-prefix "kern.proc.pid.")
  (sysctl-name-prefix "net.routetable."))

(allow iokit-open
  (iokit-registry-entry-class "RootDomainUserClient"))

(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.PowerManagement.control")
  (global-name "com.apple.bsd.dirhelper")
  (global-name "com.apple.system.logger"))

(allow ipc-posix-sem)

(allow ipc-posix-shm-read-data
  ipc-posix-shm-write-create
  ipc-posix-shm-write-unlink
  (ipc-posix-name-regex #"^/__KMP_REGISTERED_LIB_[0-9]+$"))

(allow pseudo-tty)
(allow file-read* file-write* file-ioctl (literal "/dev/ptmx"))
(allow file-read* file-write*
  (require-all
    (regex #"^/dev/ttys[0-9]+")
    (extension "com.apple.sandbox.pty")))
(allow file-ioctl (regex #"^/dev/ttys[0-9]+"))
`.trim()

const SEATBELT_NETWORK_SUPPORT_SERVICES = `
(allow system-socket
  (require-all
    (socket-domain AF_SYSTEM)
    (socket-protocol 2)))

(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.networkd")
  (global-name "com.apple.ocspd")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.TrustEvaluationAgent")
  (global-name "com.apple.SystemConfiguration.DNSConfiguration")
  (global-name "com.apple.SystemConfiguration.configd"))
`.trim()

export function isMacosSeatbeltAvailable(executablePath = MACOS_SEATBELT_EXECUTABLE): boolean {
  return process.platform === 'darwin' && existsSync(executablePath)
}

export function escapeSbplRegexLiteral(text: string): string {
  return text.replace(/[\\^$.|?*+()[\]{}#"]/g, ch => {
    if (ch === '"') return '\\"'
    return `\\${ch}`
  })
}

/**
 * Converts a literal path segment into a case-insensitive SBPL POSIX ERE regex
 * (`a` -> `[aA]`) because macOS Seatbelt regexes do not support `(?i)` while APFS
 * is case-insensitive by default.
 */
export function toCaseInsensitiveSbplRegex(segment: string): string {
  let out = ''
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i]!
    const code = ch.charCodeAt(0)
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
      const lower = ch.toLowerCase()
      const upper = ch.toUpperCase()
      out += `[${lower}${upper}]`
    } else {
      out += escapeSbplRegexLiteral(ch)
    }
  }
  return out
}

function expandSbplCharClass(body: string, caseInsensitive: boolean): string {
  let inner = body
  let negated = false
  if (inner.startsWith('!') || inner.startsWith('^')) {
    negated = true
    inner = inner.slice(1)
  }
  let out = negated ? '[^' : '['
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i]!
    if (ch === '"') {
      out += '\\"'
      continue
    }
    if (
      caseInsensitive
      && i + 2 < inner.length
      && inner[i + 1] === '-'
      && /[A-Za-z]/.test(ch)
      && /[A-Za-z]/.test(inner[i + 2]!)
    ) {
      const end = inner[i + 2]!
      out += `${ch.toLowerCase()}-${end.toLowerCase()}${ch.toUpperCase()}-${end.toUpperCase()}`
      i += 2
      continue
    }
    if (caseInsensitive && /[A-Za-z]/.test(ch)) {
      out += `${ch.toLowerCase()}${ch.toUpperCase()}`
      continue
    }
    out += ch
  }
  out += ']'
  return out
}

function globFragmentToSbplRegex(fragment: string, caseInsensitive: boolean): string {
  let regex = ''
  let i = 0
  while (i < fragment.length) {
    const ch = fragment[i]!
    if (ch === '*') {
      if (fragment[i + 1] === '*') {
        if (fragment[i + 2] === '/') {
          regex += '(.*/)?'
          i += 3
          continue
        }
        regex += '.*'
        i += 2
        continue
      }
      regex += '[^/]*'
      i += 1
      continue
    }
    if (ch === '?') {
      regex += '[^/]'
      i += 1
      continue
    }
    if (ch === '{') {
      const closeIdx = fragment.indexOf('}', i + 1)
      if (closeIdx > i + 1) {
        const inner = fragment.slice(i + 1, closeIdx)
        const branches = inner.split(',').map(part => globFragmentToSbplRegex(part, caseInsensitive))
        regex += `(${branches.join('|')})`
        i = closeIdx + 1
        continue
      }
    }
    if (ch === '[') {
      const closeIdx = fragment.indexOf(']', i + 1)
      if (closeIdx > i + 1) {
        regex += expandSbplCharClass(fragment.slice(i + 1, closeIdx), caseInsensitive)
        i = closeIdx + 1
        continue
      }
    }
    regex += caseInsensitive ? toCaseInsensitiveSbplRegex(ch) : escapeSbplRegexLiteral(ch)
    i += 1
  }
  return regex
}

export function globToSbplRegex(
  pattern: string,
  options: { caseInsensitive?: boolean; homeDir?: string } = {},
): string {
  const caseInsensitive = options.caseInsensitive !== false
  const home = (options.homeDir ?? homedir()).replace(/\\/g, '/').replace(/\/+$/, '')

  let normalized = pattern.trim().replace(/\\/g, '/')
  if (normalized === '~') {
    normalized = home
  } else if (normalized.startsWith('~/')) {
    normalized = `${home}${normalized.slice(1)}`
  }

  let anchor = '^'
  if (normalized.startsWith('/')) {
    normalized = normalizeMacSystemAliases(normalized, 'darwin')
  } else {
    if (normalized.startsWith('./')) {
      normalized = normalized.slice(2)
    }
    if (normalized.startsWith('**/')) {
      normalized = normalized.slice(3)
    }
    anchor = '(^|/)'
  }

  return `${anchor}${globFragmentToSbplRegex(normalized, caseInsensitive)}(/.*)?$`
}

function hasGlobSyntax(pattern: string): boolean {
  return /[*?[\]{}]/.test(pattern)
}

/**
 * Wraps POSIX shell `-c <script>` invocations with `ulimit -f` / `ulimit -u` guards
 * when `resourceLimits` are configured, leaving direct non-shell binaries untouched.
 */
export function wrapShellCommandWithResourceLimits(
  command: string,
  args: readonly string[],
  limits?: SandboxResourceLimits,
): { command: string; args: string[] } {
  if (!limits) {
    return { command, args: [...args] }
  }
  const shellName = basename(command).toLowerCase()
  if (!POSIX_SHELL_BASENAMES.has(shellName)) {
    return { command, args: [...args] }
  }
  if (args.length < 2 || args[0] !== '-c' || typeof args[1] !== 'string') {
    return { command, args: [...args] }
  }

  const ulimitCommands: string[] = []
  if (typeof limits.maxFileSizeBytes === 'number' && Number.isFinite(limits.maxFileSizeBytes) && limits.maxFileSizeBytes > 0) {
    const blocks512 = Math.max(1, Math.ceil(limits.maxFileSizeBytes / 512))
    ulimitCommands.push(`ulimit -f ${blocks512} 2>/dev/null || true`)
  }
  if (typeof limits.maxProcesses === 'number' && Number.isFinite(limits.maxProcesses) && limits.maxProcesses > 0) {
    const maxProcs = Math.max(1, Math.floor(limits.maxProcesses))
    ulimitCommands.push(`ulimit -u ${maxProcs} 2>/dev/null || true`)
  }

  if (ulimitCommands.length === 0) {
    return { command, args: [...args] }
  }

  const nextArgs = [...args]
  nextArgs[1] = `${ulimitCommands.join('; ')}; ${args[1]}`
  return { command, args: nextArgs }
}

function buildArbitraryDepthProtectedWriteRegexes(
  canonicalRoot: string,
  allowGitConfig: boolean,
): string[] {
  const ciRoot = toCaseInsensitiveSbplRegex(canonicalRoot)
  const protectedNames: string[] = ['.fluxagent', '.git/hooks']
  for (const dirName of PROTECTED_METADATA_DIR_NAMES) {
    if (dirName === '.git' && allowGitConfig) continue
    protectedNames.push(dirName)
  }
  for (const fileName of PROTECTED_METADATA_FILE_NAMES) {
    if (fileName === '.gitconfig' && allowGitConfig) continue
    protectedNames.push(fileName)
  }

  const seen = new Set<string>()
  const regexes: string[] = []
  for (const name of protectedNames) {
    const ciName = toCaseInsensitiveSbplRegex(name)
    const pattern = `^${ciRoot}(/.*)?/${ciName}(/.*)?$`
    if (!seen.has(pattern)) {
      seen.add(pattern)
      regexes.push(pattern)
    }
  }
  return regexes
}

export interface SeatbeltCompilationInput {
  sessionTag: string
  profile: PlatformCapabilityProfile
  workspaceRoot: string
  scratchDir: string
  omitScratchDir?: boolean
  config: PlatformSandboxConfig
  proxyPorts?: {
    httpPort: number
    socksPort?: number
  }
  /** Optional explicit readable roots for minimal plugin sandboxes; omit for standard full-read minus denyRead. */
  explicitReadableRoots?: string[]
  /** Optional OS-level resource limits applied to shell commands (`ulimit -f` / `ulimit -u`). */
  resourceLimits?: SandboxResourceLimits
}

export interface CompiledSeatbeltInvocation {
  executable: string
  policy: string
  parameterArgs: string[]
  writableRoots: string[]
  deniedWritePaths: string[]
  deniedReadPaths: string[]
  /** Isolated per-invocation toolchain cache environment variables redirected into `scratchDir`. */
  extraEnv: Record<string, string>
  buildCommandArgs(command: string, args: readonly string[]): string[]
}

export function compileMacosSeatbeltPolicy(input: SeatbeltCompilationInput): CompiledSeatbeltInvocation {
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(input.sessionTag)) {
    throw new Error(`Invalid Seatbelt session tag: ${input.sessionTag}`)
  }
  const escapedTag = input.sessionTag.replace(/\\/g, '\\\\').replace(/"/g, '\\"')

  const params = new Map<string, string>()
  const bindParam = (prefix: string, value: string): string => {
    const key = `${prefix}_${params.size}`
    params.set(key, value)
    return key
  }

  // 1. Resolve and validate writable roots.
  // Host global toolchain caches (~/.npm, ~/.cargo/registry, ~/.cache/pip, ~/go/pkg/mod)
  // are NEVER mounted writable — instead we redirect them into scratchDir via extraEnv.
  const rawWritableRoots: string[] = input.omitScratchDir ? [] : [input.scratchDir]
  if (input.profile === 'workspace-write') {
    rawWritableRoots.unshift(input.workspaceRoot)
  }
  for (const extra of input.config.filesystem.writableRoots) {
    rawWritableRoots.push(extra)
  }

  const writableRoots: string[] = []
  const seenWritable = new Set<string>()
  for (const candidate of rawWritableRoots) {
    const symlinkHit = findSymlinkedWritableRootComponent(candidate, 'darwin')
    if (symlinkHit && candidate !== input.scratchDir) {
      throw new Error(`Refusing symlinked writable sandbox root component: ${symlinkHit}`)
    }
    const resolved = safeRealpath(candidate, 'darwin')
    if (!seenWritable.has(resolved)) {
      seenWritable.add(resolved)
      writableRoots.push(resolved)
    }
  }

  // 2. Compute protected write carveouts and protected ancestors on user workspace roots
  const canonicalScratch = safeRealpath(input.scratchDir, 'darwin')
  const extraEnv = input.omitScratchDir ? {} : buildIsolatedToolchainCacheEnv(canonicalScratch)
  const userWriteRoots = writableRoots.filter(r => r !== canonicalScratch)
  const carveouts = computeProtectedWriteCarveouts(userWriteRoots, input.config.filesystem.denyWrite, {
    allowGitConfig: input.config.filesystem.allowGitConfig,
    platform: 'darwin',
  })
  const protectedAncestors = collectProtectedAncestorsWithinRoots(userWriteRoots, carveouts, 'darwin')

  // 3. Compute denyRead & allowRead paths/globs
  const defaultDenyReads = computeDefaultDenyReadPaths('darwin')
  const userDenyReads = input.config.filesystem.denyRead
  const denyReadLiterals = new Set<string>(defaultDenyReads)
  const denyReadGlobs: string[] = []
  for (const entry of userDenyReads) {
    if (hasGlobSyntax(entry)) {
      denyReadGlobs.push(entry)
    } else {
      denyReadLiterals.add(normalizeMacSystemAliases(entry, 'darwin'))
      denyReadLiterals.add(safeRealpath(entry, 'darwin'))
    }
  }

  // Do not block reading the active workspace root itself if workspace happens to sit inside a test path,
  // unless the user explicitly added it to denyRead.
  const canonicalWorkspace = safeRealpath(input.workspaceRoot, 'darwin')
  for (const item of [...denyReadLiterals]) {
    if (canonicalWorkspace === item || canonicalWorkspace.startsWith(`${item}/`)) {
      if (!userDenyReads.some(u => safeRealpath(u, 'darwin') === item)) {
        denyReadLiterals.delete(item)
      }
    }
  }

  const allowReadPaths = new Set<string>()
  for (const entry of input.config.filesystem.allowRead) {
    allowReadPaths.add(normalizeMacSystemAliases(entry, 'darwin'))
    allowReadPaths.add(safeRealpath(entry, 'darwin'))
  }

  const sections: string[] = [
    '(version 1)',
    `(deny default (with message "${escapedTag}"))`,
    SEATBELT_BASE_BODY,
  ]

  // 4. File Read Section
  if (input.explicitReadableRoots && input.explicitReadableRoots.length > 0) {
    sections.push('(allow file-read-metadata (vnode-type DIRECTORY))')
    const systemReadPaths = [
      '/System',
      '/Library/Apple',
      '/usr/lib',
      '/usr/share',
      '/bin',
      '/sbin',
      '/usr/bin',
      '/usr/sbin',
      '/opt/homebrew/lib',
      '/usr/local/lib',
      '/private/etc',
      '/private/var/db/timezone',
      '/dev',
    ]
    for (const sysPath of systemReadPaths) {
      const key = bindParam('SYS_READ', sysPath)
      sections.push(`(allow file-read* (subpath (param "${key}")))`)
    }
    for (const root of input.explicitReadableRoots) {
      const resolved = safeRealpath(root, 'darwin')
      const key = bindParam('READABLE_ROOT', resolved)
      sections.push(`(allow file-read* (literal (param "${key}")) (subpath (param "${key}")))`)
    }
  } else {
    sections.push('(allow file-read*)')
  }

  // 5. File Write Section
  const finalCaseInsensitiveDenyWriteRegexes = new Set<string>()
  for (const root of writableRoots) {
    const rootKey = bindParam('WRITABLE_ROOT', root)
    let isFile = false
    try {
      const stat = lstatSync(root)
      isFile = !stat.isDirectory()
    } catch {
      isFile = false
    }
    if (isFile) {
      sections.push(`(allow file-write* (literal (param "${rootKey}")))`)
      continue
    }

    const exclusions: string[] = []
    const seenRootRegexes = new Set<string>()

    if (root !== canonicalScratch) {
      // Arbitrary-depth case-insensitive protection against APFS case bypasses
      // (e.g. `.FLUXAGENT/settings.json`, `a/b/.Git/hooks/pre-commit`, `.EnvRc`)
      const depthRegexes = buildArbitraryDepthProtectedWriteRegexes(
        root,
        input.config.filesystem.allowGitConfig,
      )
      for (const re of depthRegexes) {
        if (!seenRootRegexes.has(re)) {
          seenRootRegexes.add(re)
          exclusions.push(`(require-not (regex #"${re}"))`)
          finalCaseInsensitiveDenyWriteRegexes.add(re)
        }
      }
    }

    for (const carveout of carveouts) {
      const matchesRoot = carveout.logicalPath.startsWith(`${root}/`) || carveout.resolvedPath.startsWith(`${root}/`)
      if (!matchesRoot) continue
      const logicalKey = bindParam('CARVEOUT', carveout.logicalPath)
      exclusions.push(`(require-not (literal (param "${logicalKey}")))`)
      exclusions.push(`(require-not (subpath (param "${logicalKey}")))`)
      if (carveout.resolvedPath !== carveout.logicalPath) {
        const resolvedKey = bindParam('CARVEOUT_REAL', carveout.resolvedPath)
        exclusions.push(`(require-not (literal (param "${resolvedKey}")))`)
        exclusions.push(`(require-not (subpath (param "${resolvedKey}")))`)
      }
      if (carveout.writableRootCreationGuard && carveout.writableRootCreationGuard.rootPath === root) {
        const ciRoot = toCaseInsensitiveSbplRegex(root)
        const ciRel = toCaseInsensitiveSbplRegex(carveout.writableRootCreationGuard.relativeName)
        const guardRegex = `^${ciRoot}/${ciRel}(/.*)?$`
        if (!seenRootRegexes.has(guardRegex)) {
          seenRootRegexes.add(guardRegex)
          exclusions.push(`(require-not (regex #"${guardRegex}"))`)
          finalCaseInsensitiveDenyWriteRegexes.add(guardRegex)
        }
      }
    }

    if (exclusions.length === 0) {
      sections.push(`(allow file-write* (subpath (param "${rootKey}")))`)
    } else {
      sections.push(
        `(allow file-write*\n  (require-all\n    (subpath (param "${rootKey}"))\n    ${exclusions.join('\n    ')}))`,
      )
    }

    // Prevent unlinking or renaming the writable root directory boundary itself
    sections.push(
      `(deny file-write-unlink (require-all (literal (param "${rootKey}")) (vnode-type DIRECTORY)) (with message "${escapedTag}"))`,
    )
  }

  // 6. Network Section (Fail-Closed by Default)
  const netMode = input.config.network.mode
  if (netMode === 'open') {
    sections.push(SEATBELT_NETWORK_SUPPORT_SERVICES)
    sections.push('(allow network-outbound)')
    sections.push('(allow network-inbound)')
    sections.push('(allow network-bind)')
    sections.push('(allow system-socket (socket-domain AF_UNIX))')
  } else if (netMode === 'allowlist') {
    // Fail-closed guard: if proxy ports are missing or invalid, emit NO outbound rules!
    const httpPort = input.proxyPorts?.httpPort
    const socksPort = input.proxyPorts?.socksPort
    if (httpPort && Number.isInteger(httpPort) && httpPort > 0) {
      sections.push(SEATBELT_NETWORK_SUPPORT_SERVICES)
      sections.push(`(allow network-outbound (remote ip "localhost:${httpPort}"))`)
      if (socksPort && Number.isInteger(socksPort) && socksPort > 0) {
        sections.push(`(allow network-outbound (remote ip "localhost:${socksPort}"))`)
      }
    }
    if (input.config.network.allowLocalBinding === true && input.profile !== 'read-only') {
      sections.push('(allow network-bind (local ip "localhost:*"))')
      sections.push('(allow network-inbound (local ip "localhost:*"))')
      sections.push('(allow network-outbound (remote ip "localhost:*"))')
    }
  } else {
    // 'isolated' mode: block loopback bind/inbound/outbound by default unless allowLocalBinding === true
    // (and read-only profile never opens unrestricted loopback outbound).
    if (input.config.network.allowLocalBinding === true && input.profile !== 'read-only') {
      sections.push('(allow network-bind (local ip "localhost:*"))')
      sections.push('(allow network-inbound (local ip "localhost:*"))')
      sections.push('(allow network-outbound (remote ip "localhost:*"))')
    }
  }

  if (netMode !== 'open' && input.config.network.allowUnixSockets.length > 0) {
    sections.push('(allow system-socket (socket-domain AF_UNIX))')
    for (const sockPath of input.config.network.allowUnixSockets) {
      const resolvedSock = safeRealpath(sockPath, 'darwin')
      const sockKey = bindParam('UNIX_SOCK', resolvedSock)
      sections.push(`(allow network-outbound (remote unix-socket (path-literal (param "${sockKey}"))))`)
      sections.push(`(allow network-inbound (local unix-socket (path-literal (param "${sockKey}"))))`)
    }
  }

  // Allow AF_UNIX socketpair() for internal pipes/jobservers while keeping filesystem socket connects blocked
  sections.push('(allow system-socket (socket-domain AF_UNIX))')

  // 7. Final Mandatory Kernel Overrides (Last-Rule-Wins, all tagged with sessionTag)
  sections.push(`(deny mach-lookup (xpc-service-name-prefix "") (with message "${escapedTag}"))`)

  // Enforce denyRead literals and globs (including file-read-metadata to block stat() existence probing,
  // and blocking writes to denied targets as well).
  const deniedReadReport: string[] = []
  for (const deniedPath of denyReadLiterals) {
    deniedReadReport.push(deniedPath)
    const key = bindParam('DENY_READ', deniedPath)
    sections.push(
      `(deny file-read-data file-read-xattr file-read-metadata (literal (param "${key}")) (subpath (param "${key}")) (with message "${escapedTag}"))`,
    )
    sections.push(
      `(deny file-write* (literal (param "${key}")) (subpath (param "${key}")) (with message "${escapedTag}"))`,
    )
  }
  for (const glob of denyReadGlobs) {
    deniedReadReport.push(glob)
    const sbplRegex = globToSbplRegex(glob, { caseInsensitive: true })
    sections.push(
      `(deny file-read-data file-read-xattr file-read-metadata (regex #"${sbplRegex}") (with message "${escapedTag}"))`,
    )
    sections.push(`(deny file-write* (regex #"${sbplRegex}") (with message "${escapedTag}"))`)
  }

  // Re-open explicit narrow allowRead exceptions (for read only, never write)
  for (const allowedRead of allowReadPaths) {
    const key = bindParam('ALLOW_READ', allowedRead)
    sections.push(`(allow file-read* (literal (param "${key}")) (subpath (param "${key}")))`)
  }

  // Re-assert write denial on all protected carveouts, case-insensitive regex guards, & ancestor unlink protection
  const deniedWriteReport = new Set<string>()
  const emittedFinalDenyWrite = new Set<string>()
  for (const carveout of carveouts) {
    deniedWriteReport.add(carveout.resolvedPath)
    for (const targetPath of [carveout.logicalPath, carveout.resolvedPath]) {
      if (emittedFinalDenyWrite.has(targetPath)) continue
      emittedFinalDenyWrite.add(targetPath)
      const key = bindParam('FINAL_DENY_WRITE', targetPath)
      sections.push(
        `(deny file-write* (literal (param "${key}")) (subpath (param "${key}")) (with message "${escapedTag}"))`,
      )
    }
  }
  for (const re of finalCaseInsensitiveDenyWriteRegexes) {
    sections.push(`(deny file-write* (regex #"${re}") (with message "${escapedTag}"))`)
  }
  for (const ancestor of protectedAncestors) {
    const ancKey = bindParam('PROTECTED_ANCESTOR', ancestor)
    sections.push(
      `(deny file-write-unlink (require-all (literal (param "${ancKey}")) (vnode-type DIRECTORY)) (with message "${escapedTag}"))`,
    )
  }

  // Block APFS mutating fcntl commands F_MAKECOMPRESSED (80) and F_TRANSFEREXTENTS (110)
  // which can truncate/corrupt files opened O_RDONLY, bypassing file-write* rules.
  sections.push(`(deny system-fcntl (fcntl-command 80 110) (with message "${escapedTag}"))`)

  // Block TIOCSTI (0x80017472) terminal input injection on all file descriptors including PTYs.
  sections.push(`; Block TIOCSTI (0x80017472)`)
  sections.push(`(deny file-ioctl (ioctl-command #x80017472) (with message "${escapedTag}"))`)

  const policy = sections.join('\n\n')
  const parameterArgs: string[] = []
  for (const [key, value] of params.entries()) {
    parameterArgs.push(`-D${key}=${value}`)
  }

  const extraEnvEntries = Object.entries(extraEnv)

  return {
    executable: MACOS_SEATBELT_EXECUTABLE,
    policy,
    parameterArgs,
    writableRoots,
    deniedWritePaths: [...deniedWriteReport],
    deniedReadPaths: deniedReadReport,
    extraEnv,
    buildCommandArgs(command: string, args: readonly string[]): string[] {
      const wrapped = wrapShellCommandWithResourceLimits(command, args, input.resourceLimits)
      if (extraEnvEntries.length > 0) {
        const envArgs = extraEnvEntries.map(([k, v]) => `${k}=${v}`)
        return ['-p', policy, ...parameterArgs, '--', '/usr/bin/env', ...envArgs, wrapped.command, ...wrapped.args]
      }
      return ['-p', policy, ...parameterArgs, '--', wrapped.command, ...wrapped.args]
    },
  }
}
