import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readlinkSync, realpathSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path'
import type { CapabilityProfile } from '@kailoongos/contracts/agentTypes'
import type { SandboxConfig } from '@kailoongos/contracts/sandboxTypes'
import { getActiveProfilePaths } from '@kailoongos/platform/profilePaths'
import {
  computeDefaultDenyReadPaths,
  detectSandboxRuntimeStatus,
  matchesDenyReadGlob,
  normalizeMacSystemAliases,
  PROTECTED_FLUXAGENT_SUBPATHS,
  PROTECTED_METADATA_DIR_NAMES,
  PROTECTED_METADATA_FILE_NAMES,
  resolveGitdirFromDotGitFile,
} from '@kailoongos/platform/sandbox'
import { analyzeShellCommandSecurity } from './shellSecurity'

const PROTECTED_DIRS_LOWER = new Set(PROTECTED_METADATA_DIR_NAMES.map(name => name.toLowerCase()))
const PROTECTED_FILES_LOWER = new Set(PROTECTED_METADATA_FILE_NAMES.map(name => name.toLowerCase()))
const DOS_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..+)?$/i
const WINDOWS_SHORT_PROTECTED_RE = /^(?:GIT|FLUXAG|CLAUDE|VSCODE|SETTIN|BASHRC|ZSHRC|ENVRC)~\d+/i
const GLOB_SYNTAX_RE = /[*?[\]{}]/

export type FilesystemAccess = 'read' | 'write'

export type CommandExecutionMode = 'sandboxed' | 'unsandboxed'

export class CapabilityViolationError extends Error {
  readonly code = 'CAPABILITY_VIOLATION'

  constructor(
    readonly profile: CapabilityProfile,
    readonly operation: FilesystemAccess | 'command',
    readonly target?: string,
  ) {
    const detail = target ? `: ${target}` : ''
    super(`Capability profile "${profile}" does not allow ${operation}${detail}`)
    this.name = 'CapabilityViolationError'
  }
}

function assertNoPathAnomalies(inputPath: string): void {
  if (inputPath.includes('\0')) {
    throw new Error('Path contains a null byte')
  }
  if (/^[A-Za-z]:(?![\\/])/.test(inputPath)) {
    throw new Error(`Drive-relative paths are not supported: ${inputPath}`)
  }
  // Block NTFS Alternate Data Streams (e.g. file.txt::$DATA) across platforms
  const withoutDrive = inputPath.replace(/^[A-Za-z]:/, '')
  if (withoutDrive.includes('::') || (process.platform === 'win32' && withoutDrive.includes(':'))) {
    throw new Error(`Alternate data stream paths are not permitted: ${inputPath}`)
  }
  const segments = withoutDrive.split(/[\\/]+/).filter(Boolean)
  for (const segment of segments) {
    const trimmed = segment.replace(/[. ]+$/, '')
    if (DOS_DEVICE_RE.test(trimmed)) {
      throw new Error(`Reserved device path segment is not permitted: ${segment}`)
    }
    if (WINDOWS_SHORT_PROTECTED_RE.test(segment)) {
      throw new Error(`Ambiguous Windows 8.3 short path segment is not permitted: ${segment}`)
    }
  }
}

function isUncPath(inputPath: string): boolean {
  return /^\\\\/.test(inputPath) || /^\/\/[^/]/.test(inputPath)
}

function resolveInputPath(workspaceRoot: string, inputPath: string, profile: CapabilityProfile): string {
  assertNoPathAnomalies(inputPath)
  if (isUncPath(inputPath) && profile !== 'danger-full-access') {
    throw new CapabilityViolationError(profile, 'read', inputPath)
  }

  const value = inputPath || '.'
  const windowsWorkspace = /^[A-Za-z]:[\\/]/.test(workspaceRoot)
  const modelStyleRootedPath = windowsWorkspace && /^[\\/](?![\\/])/.test(value)
  const resolved = modelStyleRootedPath
    ? resolve(workspaceRoot, value.replace(/^[\\/]+/, ''))
    : isAbsolute(value)
      ? resolve(value)
      : resolve(workspaceRoot, value)
  return process.platform === 'darwin' ? resolved.normalize('NFC') : resolved
}

function safeNativeRealpath(cursor: string): string {
  const stat = lstatSync(cursor)
  if (stat.isFIFO() || stat.isSocket() || stat.isCharacterDevice() || stat.isBlockDevice()) {
    return cursor
  }
  const real = realpathSync.native(cursor)
  return process.platform === 'darwin' ? real.normalize('NFC') : real
}

function collectSymlinkResolutionChain(inputPath: string, depth = 0, hops: string[] = []): string[] {
  if (depth > 40) throw new Error(`Symlink recursion limit exceeded: ${inputPath}`)
  let cursor = normalizeMacSystemAliases(resolve(inputPath))
  if (process.platform === 'darwin') cursor = cursor.normalize('NFC')
  const missingSegments: string[] = []

  while (true) {
    try {
      const stat = lstatSync(cursor)
      if (stat.isSymbolicLink()) {
        const linkParent = dirname(cursor)
        const canonicalLinkParent = linkParent === cursor ? cursor : safeNativeRealpath(linkParent)
        const canonicalHop = resolve(canonicalLinkParent, basename(cursor), ...missingSegments)
        hops.push(process.platform === 'darwin' ? canonicalHop.normalize('NFC') : canonicalHop)
        const linkTarget = readlinkSync(cursor)
        const resolvedTarget = resolve(linkParent, linkTarget)
        const nextPath = resolve(resolvedTarget, ...missingSegments)
        return collectSymlinkResolutionChain(nextPath, depth + 1, hops)
      }
      break
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error
      const parent = dirname(cursor)
      if (parent === cursor) {
        hops.push(resolve(cursor, ...missingSegments))
        return hops
      }
      missingSegments.unshift(basename(cursor))
      cursor = parent
    }
  }

  const canonicalAncestor = safeNativeRealpath(cursor)
  const finalTarget = resolve(canonicalAncestor, ...missingSegments)
  hops.push(process.platform === 'darwin' ? finalTarget.normalize('NFC') : finalTarget)
  return hops
}

function canonicalizeExistingRealAncestor(inputPath: string): string {
  let cursor = normalizeMacSystemAliases(resolve(inputPath))
  const trailingSegments: string[] = []

  while (true) {
    try {
      return resolve(safeNativeRealpath(cursor), ...trailingSegments)
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error
      const parent = dirname(cursor)
      if (parent === cursor) return resolve(cursor, ...trailingSegments)
      trailingSegments.unshift(basename(cursor))
      cursor = parent
    }
  }
}

function isCaseInsensitivePlatform(platform: NodeJS.Platform = process.platform): boolean {
  return platform === 'darwin' || platform === 'win32'
}

function normalizePathForComparison(inputPath: string, platform: NodeJS.Platform = process.platform): string {
  return isCaseInsensitivePlatform(platform) ? inputPath.toLowerCase() : inputPath
}

function relativeIfContained(root: string, target: string, platform: NodeJS.Platform = process.platform): string | null {
  const normalizedRoot = normalizePathForComparison(root, platform)
  const normalizedTarget = normalizePathForComparison(target, platform)
  const relativePath = relative(normalizedRoot, normalizedTarget)
  if (relativePath === '') return ''
  if (isAbsolute(relativePath) || relativePath === '..' || relativePath.startsWith(`..${sep}`)) {
    return null
  }
  return relativePath
}

function isContainedBy(root: string, target: string, platform: NodeJS.Platform = process.platform): boolean {
  return relativeIfContained(root, target, platform) !== null
}

function hasDifferentFilesystemRoot(root: string, target: string, platform: NodeJS.Platform = process.platform): boolean {
  const rootVolume = parse(root).root
  const targetVolume = parse(target).root
  if (platform === 'win32') {
    return rootVolume.toLowerCase() !== targetVolume.toLowerCase()
  }
  return rootVolume !== targetVolume
}

function computeRepoWorktreeReadRoots(workspaceRoot: string): string[] {
  const candidateRepoRoots = new Set<string>([workspaceRoot])
  let cursor = workspaceRoot
  while (true) {
    const dotGit = join(cursor, '.git')
    if (existsSync(dotGit)) {
      candidateRepoRoots.add(canonicalizeExistingRealAncestor(cursor))
      for (const externalGitdir of resolveGitdirFromDotGitFile(dotGit)) {
        if (basename(externalGitdir).toLowerCase() === '.git') {
          candidateRepoRoots.add(canonicalizeExistingRealAncestor(dirname(externalGitdir)))
        }
      }
      break
    }
    const parent = dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }

  const worktreeBases = new Set<string>([
    join(getActiveProfilePaths().configRoot, 'worktrees'),
  ])
  const roots = new Set<string>()
  for (const repoRoot of candidateRepoRoots) {
    const repoHash = createHash('sha256').update(repoRoot).digest('hex').slice(0, 12)
    for (const base of worktreeBases) {
      const bucket = join(base, repoHash)
      roots.add(normalizeMacSystemAliases(resolve(bucket)))
      roots.add(canonicalizeExistingRealAncestor(bucket))
    }
  }
  return [...roots]
}

export interface ResolvePathOptions {
  /** True for trusted kernel persistence paths (.fluxagent/memory, .fluxagent/runtime-logs, .fluxagent/web-sources). */
  kernelInternal?: boolean
  /** True when user explicitly confirmed mutating or reading a protected metadata/credential path. */
  allowProtectedTarget?: boolean
}

export interface AssertCommandOptions {
  sandboxAvailable?: boolean
  sandboxEnabled?: boolean
  failIfUnavailable?: boolean
  unsandboxed?: boolean
  isStrictlyReadOnly?: boolean
  command?: string
}

export interface CapabilityBoundaryOptions {
  /** Override host platform (defaults to `process.platform`) for cross-platform testing. */
  platform?: NodeJS.Platform
}

export class CapabilityBoundary {
  readonly workspaceRoot: string
  private readonly platform: NodeJS.Platform
  private profile: CapabilityProfile
  private sandboxConfig?: SandboxConfig
  private readonly extraReadRoots = new Set<string>()

  constructor(
    workspacePath: string,
    profile: CapabilityProfile = 'workspace-write',
    sandboxConfig?: SandboxConfig,
    options?: CapabilityBoundaryOptions,
  ) {
    this.platform = options?.platform ?? process.platform
    const chain = collectSymlinkResolutionChain(resolve(workspacePath))
    this.workspaceRoot = chain[chain.length - 1]!
    this.profile = profile
    this.sandboxConfig = sandboxConfig
  }

  getProfile(): CapabilityProfile {
    return this.profile
  }

  setProfile(profile: CapabilityProfile): void {
    this.profile = profile
  }

  setSandboxConfig(config: SandboxConfig | undefined): void {
    this.sandboxConfig = config
  }

  getSandboxConfig(): SandboxConfig | undefined {
    return this.sandboxConfig
  }

  addAllowedReadRoot(dirPath: string): void {
    if (!dirPath || typeof dirPath !== 'string' || !dirPath.trim()) return
    assertNoPathAnomalies(dirPath)
    const resolved = resolveInputPath(this.workspaceRoot, dirPath.trim(), 'danger-full-access')
    this.extraReadRoots.add(normalizeMacSystemAliases(resolved))
    this.extraReadRoots.add(canonicalizeExistingRealAncestor(resolved))
  }

  getAllowedReadRoots(): string[] {
    const roots = new Set<string>(this.extraReadRoots)
    for (const allowed of this.sandboxConfig?.filesystem.allowRead ?? []) {
      if (!allowed || /[*?[\]{}]/.test(allowed)) continue
      try {
        const resolved = resolveInputPath(this.workspaceRoot, allowed, 'danger-full-access')
        roots.add(normalizeMacSystemAliases(resolved))
        roots.add(canonicalizeExistingRealAncestor(resolved))
      } catch {
        continue
      }
    }
    for (const wtRoot of computeRepoWorktreeReadRoots(this.workspaceRoot)) {
      roots.add(wtRoot)
    }
    return [...roots]
  }

  private getDeniedReadPaths(): string[] {
    const defaults = computeDefaultDenyReadPaths(this.platform)
    const userDenied = (this.sandboxConfig?.filesystem.denyRead ?? [])
      .map(entry => entry.trim())
      .filter(entry => entry.length > 0 && !GLOB_SYNTAX_RE.test(entry))
      .map(entry => canonicalizeExistingRealAncestor(resolveInputPath(this.workspaceRoot, entry, 'danger-full-access')))
    const combined = new Set<string>([...defaults, ...userDenied])
    for (const item of [...combined]) {
      const explicitlyDenied = userDenied.some(
        u => normalizePathForComparison(u, this.platform) === normalizePathForComparison(item, this.platform),
      )
      if (isContainedBy(item, this.workspaceRoot, this.platform) && !explicitlyDenied) {
        combined.delete(item)
      }
    }
    return [...combined]
  }

  private getDeniedReadGlobs(): string[] {
    return (this.sandboxConfig?.filesystem.denyRead ?? [])
      .map(entry => entry.trim())
      .filter(entry => entry.length > 0 && GLOB_SYNTAX_RE.test(entry))
  }

  private isAllowedReadException(target: string): boolean {
    const normalizedTarget = normalizeMacSystemAliases(target, this.platform)
    for (const rawAllowed of this.sandboxConfig?.filesystem.allowRead ?? []) {
      const allowed = rawAllowed.trim()
      if (!allowed || GLOB_SYNTAX_RE.test(allowed)) continue
      const rawResolved = resolveInputPath(this.workspaceRoot, allowed, 'danger-full-access')
      const logicalResolved = normalizeMacSystemAliases(rawResolved, this.platform)
      const canonicalResolved = canonicalizeExistingRealAncestor(rawResolved)
      if (
        isContainedBy(canonicalResolved, target, this.platform)
        || isContainedBy(logicalResolved, target, this.platform)
        || isContainedBy(logicalResolved, normalizedTarget, this.platform)
      ) {
        return true
      }
    }
    return false
  }

  isProtectedWritePath(target: string, kernelInternal = false): boolean {
    const base = basename(target).toLowerCase()
    if (PROTECTED_FILES_LOWER.has(base)) {
      if (base === '.gitconfig' && this.sandboxConfig?.filesystem.allowGitConfig) return false
      return true
    }

    const rel = relativeIfContained(this.workspaceRoot, target, this.platform)
    if (rel) {
      const segments = rel.split(sep)
      const lowerSegments = segments.map(s => s.toLowerCase())
      if (lowerSegments.some((seg, idx) => {
        if (!PROTECTED_DIRS_LOWER.has(seg)) return false
        if (seg === '.git' && this.sandboxConfig?.filesystem.allowGitConfig) {
          return lowerSegments[idx + 1] === 'hooks'
        }
        return true
      })) {
        return true
      }

      if (!kernelInternal) {
        const caseInsensitive = isCaseInsensitivePlatform(this.platform)
        const normalizedRel = (caseInsensitive ? lowerSegments : segments).join('/')
        for (const fluxProtected of PROTECTED_FLUXAGENT_SUBPATHS) {
          const rawProtected = fluxProtected.replace(/\\/g, '/')
          const normalizedProtected = caseInsensitive ? rawProtected.toLowerCase() : rawProtected
          if (normalizedRel === normalizedProtected || normalizedRel.startsWith(`${normalizedProtected}/`)) {
            return true
          }
        }
      }
    }

    // Protect external gitdir when `<workspace>/.git` is a worktree/submodule file pointer
    for (const externalGitdir of resolveGitdirFromDotGitFile(join(this.workspaceRoot, '.git'))) {
      if (isContainedBy(externalGitdir, target, this.platform)) {
        if (this.sandboxConfig?.filesystem.allowGitConfig) {
          return isContainedBy(join(externalGitdir, 'hooks'), target, this.platform)
        }
        return true
      }
    }

    for (const extra of this.sandboxConfig?.filesystem.denyWrite ?? []) {
      const resolvedExtra = canonicalizeExistingRealAncestor(
        resolveInputPath(this.workspaceRoot, extra, 'danger-full-access'),
      )
      if (isContainedBy(resolvedExtra, target, this.platform)) return true
    }

    return false
  }

  resolvePath(inputPath: string, access: FilesystemAccess = 'read', options: ResolvePathOptions = {}): string {
    const resolvedPath = resolveInputPath(this.workspaceRoot, inputPath, this.profile)
    if (access === 'write' && this.profile === 'read-only') {
      throw new CapabilityViolationError(this.profile, access, resolvedPath)
    }

    const extraWriteRoots = access === 'write' && this.profile === 'workspace-write'
      ? (this.sandboxConfig?.filesystem.writableRoots ?? []).map(r => canonicalizeExistingRealAncestor(resolve(r)))
      : []
    const controlledReadRoots = access === 'read' ? this.getAllowedReadRoots() : []

    if (this.profile !== 'danger-full-access' && hasDifferentFilesystemRoot(this.workspaceRoot, resolvedPath, this.platform)) {
      const inExtraVolume = extraWriteRoots.some(r => !hasDifferentFilesystemRoot(r, resolvedPath, this.platform))
        || (access === 'read' && controlledReadRoots.some(r => !hasDifferentFilesystemRoot(r, resolvedPath, this.platform)))
      if (!inExtraVolume) {
        throw new CapabilityViolationError(this.profile, access, resolvedPath)
      }
    }

    const hops = collectSymlinkResolutionChain(resolvedPath)
    const canonicalPath = canonicalizeExistingRealAncestor(resolvedPath)
    const allTargets = [...new Set([...hops, canonicalPath])]

    // 1. Enforce sensitive credential / denyRead protection across ALL profiles (including danger-full-access)
    if (!options.allowProtectedTarget) {
      const deniedReadRoots = this.getDeniedReadPaths()
      const deniedReadGlobs = this.getDeniedReadGlobs()
      const caseInsensitive = isCaseInsensitivePlatform(this.platform)
      const logicalTarget = normalizeMacSystemAliases(resolvedPath, this.platform)
      const denyCheckTargets = [...new Set([logicalTarget, ...allTargets])]
      for (const target of denyCheckTargets) {
        if (access === 'read' && this.isAllowedReadException(target)) continue
        if (deniedReadRoots.some(deniedRoot => isContainedBy(deniedRoot, target, this.platform))) {
          throw new CapabilityViolationError(this.profile, access, target)
        }
        if (deniedReadGlobs.some(pattern => matchesDenyReadGlob(target, pattern, caseInsensitive))) {
          throw new CapabilityViolationError(this.profile, access, target)
        }
      }
    }

    // 2. Enforce workspace containment in read-only and workspace-write
    if (this.profile !== 'danger-full-access') {
      const allowedRoots = [this.workspaceRoot, ...extraWriteRoots]
      for (const hop of allTargets) {
        const contained = allowedRoots.some(root => isContainedBy(root, hop, this.platform))
          || (access === 'read' && (
            this.isAllowedReadException(hop)
            || controlledReadRoots.some(root => isContainedBy(root, hop, this.platform))
          ))
        if (!contained) {
          throw new CapabilityViolationError(this.profile, access, hop)
        }
      }
    }

    // 3. Enforce protected metadata write guards
    if (access === 'write' && !options.allowProtectedTarget) {
      if (this.profile !== 'danger-full-access') {
        for (const hop of allTargets) {
          if (this.isProtectedWritePath(hop, options.kernelInternal === true)) {
            throw new CapabilityViolationError(this.profile, access, hop)
          }
        }
      } else {
        // Even in danger-full-access, protect FluxAgent's own workspace trust settings & git hooks unless explicitly overridden
        for (const hop of allTargets) {
          const rel = relativeIfContained(this.workspaceRoot, hop, this.platform)
          if (rel) {
            const normalized = rel.replace(/\\/g, '/')
            if (
              normalized === '.git/hooks'
              || normalized.startsWith('.git/hooks/')
              || normalized === '.fluxagent/settings.json'
              || normalized === '.fluxagent/settings.local.json'
              || normalized === '.fluxagent/hooks.json'
              || normalized === '.fluxagent/hooks'
              || normalized.startsWith('.fluxagent/hooks/')
            ) {
              throw new CapabilityViolationError(this.profile, access, hop)
            }
          }
        }
      }
    }

    return canonicalPath
  }

  resolveCommandExecutionMode(options: AssertCommandOptions = {}): CommandExecutionMode {
    const sandboxEnabled = options.sandboxEnabled ?? (this.sandboxConfig?.enabled ?? true)
    const sandboxAvailable = options.sandboxAvailable ?? detectSandboxRuntimeStatus(process.platform, [this.workspaceRoot]).available
    const failIfUnavailable = options.failIfUnavailable ?? this.sandboxConfig?.failIfUnavailable ?? true
    const hasCustomDenyReads = (this.sandboxConfig?.filesystem.denyRead.length ?? 0) > 0
    const isStrictlyReadOnly = options.isStrictlyReadOnly
      ?? (typeof options.command === 'string' && options.command.trim().length > 0
        ? (() => {
            const sec = analyzeShellCommandSecurity(options.command)
            return sec.verdict === 'allow' && sec.isReadOnly
          })()
        : false)

    // In `read-only`, commands require an OS sandbox unless verified strictly read-only on an unsandboxed host with failIfUnavailable=false
    if (this.profile === 'read-only') {
      if (options.unsandboxed === true) {
        throw new CapabilityViolationError(this.profile, 'command', 'unsandboxed execution is not permitted in read-only profile')
      }
      if (sandboxEnabled && sandboxAvailable) {
        return 'sandboxed'
      }
      if (!failIfUnavailable && isStrictlyReadOnly && !hasCustomDenyReads) {
        return 'unsandboxed'
      }
      throw new CapabilityViolationError(
        this.profile,
        'command',
        !sandboxEnabled
          ? 'OS sandbox is disabled (Set sandbox.enabled=true or switch profile)'
          : 'OS kernel sandbox is unavailable on this host (Set sandbox.failIfUnavailable=false or approve unsandboxed execution)',
      )
    }

    const permissiveFallbackAllowed = (!sandboxEnabled || !sandboxAvailable)
      && !failIfUnavailable
      && this.sandboxConfig?.allowUnsandboxedCommands !== false

    if (options.unsandboxed === true || this.profile === 'danger-full-access' || permissiveFallbackAllowed) {
      if (options.unsandboxed === true && this.sandboxConfig?.allowUnsandboxedCommands === false) {
        throw new CapabilityViolationError(this.profile, 'command', 'unsandboxed escalation disabled by policy')
      }
      if (hasCustomDenyReads) {
        if (!sandboxAvailable || !sandboxEnabled) {
          throw new CapabilityViolationError(this.profile, 'command', 'OS sandbox required to enforce denyRead rules')
        }
        return 'sandboxed'
      }
      return 'unsandboxed'
    }

    if (!sandboxEnabled || !sandboxAvailable) {
      throw new CapabilityViolationError(
        this.profile,
        'command',
        !sandboxEnabled
          ? 'OS sandbox is disabled (Set sandbox.failIfUnavailable=false or approve unsandboxed execution)'
          : 'OS kernel sandbox is unavailable on this host (Set sandbox.failIfUnavailable=false or approve unsandboxed execution)',
      )
    }
    return 'sandboxed'
  }

  assertCommandAllowed(options: AssertCommandOptions = {}): CommandExecutionMode {
    return this.resolveCommandExecutionMode(options)
  }
}
