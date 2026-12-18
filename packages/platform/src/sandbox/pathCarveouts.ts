import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path'
import { getActiveProfilePaths } from '../profilePaths'

/**
 * Directories inside any writable root that must remain read-only inside the OS sandbox
 * to prevent hook injection, agent config tampering, or editor task execution on the host.
 */
export const PROTECTED_METADATA_DIR_NAMES: readonly string[] = [
  '.git',
  '.hg',
  '.svn',
  '.claude',
  '.codex',
  '.agents',
  '.husky',
  '.githooks',
  '.direnv',
  '.vscode',
  '.idea',
] as const

const MISSING_DIR_MOUNT_STUB_NAMES = new Set<string>([
  '.fluxagent',
  '.claude',
  '.codex',
  '.agents',
  '.husky',
  '.githooks',
])

/**
 * Specific subpaths under `<workspace>/.fluxagent` that carry executable/trust policy
 * and must never be writable by sandboxed subprocesses.
 */
export const PROTECTED_FLUXAGENT_SUBPATHS: readonly string[] = [
  join('.fluxagent', 'settings.json'),
  join('.fluxagent', 'settings.local.json'),
  join('.fluxagent', 'hooks.json'),
  join('.fluxagent', 'hooks'),
  join('.fluxagent', 'rules'),
  join('.fluxagent', 'agents'),
  join('.fluxagent', 'skills'),
  join('.fluxagent', 'plugins'),
] as const

const PROTECTED_FLUXAGENT_FILE_SUBPATHS = new Set<string>([
  '.fluxagent/settings.json',
  '.fluxagent/settings.local.json',
  '.fluxagent/hooks.json',
])

/**
 * Protected top-level files inside writable roots (shell rc, git config, direnv, MCP).
 */
export const PROTECTED_METADATA_FILE_NAMES: readonly string[] = [
  '.gitconfig',
  '.gitmodules',
  '.bashrc',
  '.bash_profile',
  '.bash_login',
  '.zshrc',
  '.zshenv',
  '.zprofile',
  '.zlogin',
  '.zlogout',
  '.profile',
  '.envrc',
  '.mcp.json',
] as const

export const MAX_SCANNED_WORKSPACE_SUBDIRS = 64

const SKIPPED_SUBDIR_SCAN_NAMES = new Set<string>([
  'node_modules',
  'dist',
  'build',
  'target',
  '.next',
  'vendor',
  'coverage',
  'out',
])

const MONOREPO_GROUP_DIR_NAMES = new Set<string>([
  'packages',
  'apps',
  'crates',
  'services',
  'libs',
  'modules',
  'plugins',
])

/**
 * Bare-git markers in non-git workspaces that could trigger `core.fsmonitor` RCE
 * when an unsandboxed host `git status` inspects the directory after command exit.
 */
export const BARE_GIT_ESCAPE_MARKERS: readonly string[] = [
  'HEAD',
  'objects',
  'refs',
  'hooks',
  'config',
] as const

export function normalizeMacSystemAliases(inputPath: string, platform: NodeJS.Platform = process.platform): string {
  const resolved = resolve(inputPath)
  if (platform !== 'darwin') return resolved
  for (const [alias, real] of [
    ['/tmp', '/private/tmp'],
    ['/var', '/private/var'],
    ['/etc', '/private/etc'],
  ] as const) {
    if (resolved === alias) return real
    if (resolved.startsWith(`${alias}/`)) return `${real}${resolved.slice(alias.length)}`
  }
  return resolved
}

export function safeRealpath(inputPath: string, platform: NodeJS.Platform = process.platform): string {
  const normalized = normalizeMacSystemAliases(inputPath, platform)
  let cursor = normalized
  const trailing: string[] = []
  while (true) {
    try {
      const stat = lstatSync(cursor)
      if (stat.isFIFO() || stat.isSocket() || stat.isCharacterDevice() || stat.isBlockDevice()) {
        return resolve(cursor, ...trailing)
      }
      const real = realpathSync.native(cursor)
      const resolved = resolve(real, ...trailing)
      return platform === 'darwin' ? resolved.normalize('NFC') : resolved
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        return resolve(cursor, ...trailing)
      }
      const parent = dirname(cursor)
      if (parent === cursor) return resolve(cursor, ...trailing)
      trailing.unshift(basename(cursor))
      cursor = parent
    }
  }
}

/**
 * Rejects writable roots that traverse user-controlled symlinks below depth 1
 * (allowing macOS top-level `/tmp -> /private/tmp` firmlinks/symlinks).
 */
export function findSymlinkedWritableRootComponent(
  inputPath: string,
  platform: NodeJS.Platform = process.platform,
): string | null {
  const normalized = normalizeMacSystemAliases(inputPath, platform)
  const parsed = parse(normalized)
  const rel = normalized.slice(parsed.root.length)
  if (!rel) return null
  const segments = rel.split(sep).filter(Boolean)
  let cursor = parsed.root
  for (let i = 0; i < segments.length; i += 1) {
    cursor = join(cursor, segments[i]!)
    // Depth 0 is top-level under `/` (e.g., `/var`, `/tmp`, `/Users`); check depth >= 1.
    if (i === 0) continue
    try {
      const stat = lstatSync(cursor)
      if (stat.isSymbolicLink()) {
        const target = readlinkSync(cursor)
        return `${cursor} -> ${target}`
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') break
    }
  }
  return null
}

/**
 * If `<root>/.git` is a regular file (`gitdir: <target>`, as in Git worktrees & submodules),
 * resolves the target directory so both `.git` and the external `gitdir` are protected.
 */
export function resolveGitdirFromDotGitFile(dotGitPath: string): string[] {
  try {
    const stat = lstatSync(dotGitPath)
    if (!stat.isFile() || stat.size > 8192) return []
    const content = readFileSync(dotGitPath, 'utf8').trim()
    const match = /^gitdir:\s*(.+)$/m.exec(content)
    if (!match?.[1]) return []
    const rawGitdir = match[1].trim()
    const resolvedGitdir = isAbsolute(rawGitdir)
      ? resolve(rawGitdir)
      : resolve(dirname(dotGitPath), rawGitdir)
    const results = [resolvedGitdir, safeRealpath(resolvedGitdir)]
    // Also check commondir if inside `.git/worktrees/<name>`
    const commonDirFile = join(resolvedGitdir, 'commondir')
    if (existsSync(commonDirFile)) {
      const commonRaw = readFileSync(commonDirFile, 'utf8').trim()
      if (commonRaw) {
        const commonResolved = isAbsolute(commonRaw)
          ? resolve(commonRaw)
          : resolve(resolvedGitdir, commonRaw)
        results.push(commonResolved, safeRealpath(commonResolved))
      }
    }
    return [...new Set(results)]
  } catch {
    return []
  }
}

export interface CarveoutTarget {
  logicalPath: string
  resolvedPath: string
  exists: boolean
  isDirectory: boolean
  /** Expected target kind when `exists === false` so Linux bwrap never mounts `--tmpfs` onto missing files. */
  expectedKind: 'directory' | 'file'
  /** Whether Linux bwrap should mount a read-only `0555` tmpfs stub when this directory is missing on host. */
  mountStubWhenMissing?: boolean
  /** Relative segment inside a writable root used to block initial creation when missing. */
  writableRootCreationGuard?: {
    rootPath: string
    relativeName: string
  }
}

export function computeDefaultDenyReadPaths(platform: NodeJS.Platform = process.platform): string[] {
  const home = homedir()
  const activeProfile = getActiveProfilePaths()
  const profileParent = dirname(activeProfile.configRoot)
  const candidates = [
    // SSH, GPG, cloud CLIs, and signing keys
    join(home, '.ssh'),
    join(home, '.gnupg'),
    join(home, '.aws'),
    join(home, '.kube'),
    join(home, '.azure'),
    join(home, '.config', 'gcloud'),
    join(home, '.config', 'gh'),
    join(home, '.config', 'op'),
    join(home, '.config', 'stripe'),
    join(home, '.config', 'fluxagent', 'signing'),
    // Package manager, VCS, database, and vault credentials
    join(home, '.netrc'),
    join(home, '.npmrc'),
    join(home, '.pypirc'),
    join(home, '.git-credentials'),
    join(home, '.docker', 'config.json'),
    join(home, '.vault-token'),
    join(home, '.cargo', 'credentials'),
    join(home, '.cargo', 'credentials.toml'),
    join(home, '.gem', 'credentials'),
    join(home, '.composer', 'auth.json'),
    join(home, '.m2', 'settings.xml'),
    join(home, '.gradle', 'gradle.properties'),
    join(home, '.terraform.d', 'credentials.tfrc.json'),
    join(home, '.pgpass'),
    join(home, '.my.cnf'),
    // Shell and REPL command histories (frequently contain pasted tokens/passwords)
    join(home, '.zsh_history'),
    join(home, '.bash_history'),
    join(home, '.sh_history'),
    join(home, '.node_repl_history'),
    join(home, '.python_history'),
    join(home, '.psql_history'),
    // macOS Keychains & FluxAgent profile secrets
    join(home, 'Library', 'Keychains'),
    join(activeProfile.configRoot, 'config.json'),
    join(activeProfile.configRoot, 'connection-state.json'),
    join(activeProfile.configRoot, 'connections'),
    join(activeProfile.configRoot, 'connections.secrets.json'),
    join(activeProfile.configRoot, 'connections.tx.json'),
    join(profileParent, 'device-bound'),
  ]
  if (platform === 'darwin') {
    candidates.push(
      join(home, 'Library', 'Cookies'),
      join(home, 'Library', 'Messages'),
      join(home, 'Library', 'Mail'),
      join(home, 'Library', 'Safari'),
      join(home, 'Library', 'Application Support', 'Google', 'Chrome'),
      join(home, 'Library', 'Application Support', 'Firefox'),
      join(home, 'Library', 'Application Support', 'Arc'),
    )
  }
  const out = new Set<string>()
  for (const item of candidates) {
    const logical = normalizeMacSystemAliases(item, platform)
    const real = safeRealpath(item, platform)
    out.add(logical)
    out.add(real)
  }
  return [...out]
}

export interface CompileGlobRegexOptions {
  /** Case-insensitive matching (defaults to `true` on darwin/win32, `false` on Linux). */
  caseInsensitive?: boolean
  /** Match subpaths beneath a matched directory (defaults to `true`). */
  matchSubpaths?: boolean
  /** Override `homedir()` for `~/` expansion in tests. */
  homeDir?: string
  /** Override platform for macOS alias normalization. */
  platform?: NodeJS.Platform
}

function escapeJsRegexChar(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function compileSafeGlobCharClass(rawBody: string): string | null {
  if (!rawBody || rawBody.includes('/')) return null
  const negated = rawBody.startsWith('!') || rawBody.startsWith('^')
  const inner = negated ? rawBody.slice(1) : rawBody
  if (!inner) return null
  const escapedInner = inner.replace(/\\/g, '\\\\').replace(/\[/g, '\\[')
  const candidate = `[${negated ? '^' : ''}${escapedInner}]`
  try {
    new RegExp(candidate)
    return candidate
  } catch {
    return null
  }
}

function globFragmentToJsRegexSource(fragment: string): string {
  let out = ''
  let i = 0
  while (i < fragment.length) {
    const ch = fragment[i]!
    if (ch === '*') {
      if (fragment[i + 1] === '*') {
        if (fragment[i + 2] === '/') {
          out += '(?:.*/)?'
          i += 3
          continue
        }
        out += '.*'
        i += 2
        continue
      }
      out += '[^/]*'
      i += 1
      continue
    }
    if (ch === '?') {
      out += '[^/]'
      i += 1
      continue
    }
    if (ch === '{') {
      const closeIdx = fragment.indexOf('}', i + 1)
      if (closeIdx > i + 1) {
        const inner = fragment.slice(i + 1, closeIdx)
        const parts = inner.split(',').map(part => globFragmentToJsRegexSource(part))
        out += `(?:${parts.join('|')})`
        i = closeIdx + 1
        continue
      }
    }
    if (ch === '[') {
      const nextSlash = fragment.indexOf('/', i + 1)
      const closeIdx = fragment.indexOf(']', i + 1)
      if (closeIdx > i + 1 && (nextSlash === -1 || closeIdx < nextSlash)) {
        const compiledClass = compileSafeGlobCharClass(fragment.slice(i + 1, closeIdx))
        if (compiledClass) {
          out += compiledClass
          i = closeIdx + 1
          continue
        }
      }
      out += '\\['
      i += 1
      continue
    }
    out += escapeJsRegexChar(ch)
    i += 1
  }
  return out
}

function normalizeGlobPath(rawPath: string, platform: NodeJS.Platform): string {
  let normalized = rawPath.replace(/\\/g, '/')
  if (platform === 'darwin') {
    for (const [alias, real] of [
      ['/tmp', '/private/tmp'],
      ['/var', '/private/var'],
      ['/etc', '/private/etc'],
    ] as const) {
      if (normalized === alias) return real
      if (normalized.startsWith(`${alias}/`)) return `${real}${normalized.slice(alias.length)}`
    }
  }
  return normalized
}

const MAX_COMPILED_GLOB_CACHE_SIZE = 512
const compiledGlobRegexCache = new Map<string, RegExp>()

export function clearCompiledGlobRegexCache(): void {
  compiledGlobRegexCache.clear()
}

/**
 * Compiles a `denyRead` glob pattern (e.g. `*.pem`, `.env*`, `secrets/*.key`, `~/.aws/*`, `*.{pem,key}`)
 * into a deterministic JS RegExp shared across OS sandbox backends and `CapabilityBoundary`.
 */
export function compileGlobRegex(pattern: string, options: CompileGlobRegexOptions = {}): RegExp {
  const platform = options.platform ?? process.platform
  const caseInsensitive = options.caseInsensitive ?? (platform === 'darwin' || platform === 'win32')
  const matchSubpaths = options.matchSubpaths !== false
  const home = (options.homeDir ?? homedir()).replace(/\\/g, '/').replace(/\/+$/, '')
  const cacheKey = `${platform}\0${caseInsensitive ? '1' : '0'}\0${matchSubpaths ? '1' : '0'}\0${home}\0${pattern}`
  const cached = compiledGlobRegexCache.get(cacheKey)
  if (cached) {
    return cached
  }

  let normalized = pattern.trim().replace(/\\/g, '/')
  if (normalized === '~') {
    normalized = home
  } else if (normalized.startsWith('~/')) {
    normalized = `${home}${normalized.slice(1)}`
  }
  normalized = normalizeGlobPath(normalized, platform)

  const isAbsolutePattern = normalized.startsWith('/') || /^[A-Za-z]:\//.test(normalized)
  let body = normalized
  let prefix = '^'
  if (!isAbsolutePattern) {
    if (body.startsWith('./')) {
      body = body.slice(2)
    }
    if (body.startsWith('**/')) {
      body = body.slice(3)
    }
    prefix = '(?:^|/)'
  }

  const suffix = matchSubpaths ? '(?:/.*)?$' : '$'
  const source = `${prefix}${globFragmentToJsRegexSource(body)}${suffix}`
  const compiled = new RegExp(source, caseInsensitive ? 'i' : '')
  if (compiledGlobRegexCache.size >= MAX_COMPILED_GLOB_CACHE_SIZE) {
    const oldestKey = compiledGlobRegexCache.keys().next().value
    if (oldestKey !== undefined) {
      compiledGlobRegexCache.delete(oldestKey)
    }
  }
  compiledGlobRegexCache.set(cacheKey, compiled)
  return compiled
}

/**
 * Evaluates whether `filePath` matches a `denyRead` glob pattern using the canonical
 * shared glob semantics across `@kailoongos/platform` and `@kailoongos/tools`.
 */
export function matchesDenyReadGlob(
  filePath: string,
  pattern: string,
  caseInsensitive?: boolean,
): boolean {
  const trimmed = pattern.trim()
  if (!trimmed) return false
  const platform = process.platform
  const regex = compileGlobRegex(trimmed, { caseInsensitive, platform })
  const normalizedForward = filePath.replace(/\\/g, '/')
  if (regex.test(normalizedForward)) return true
  const aliased = normalizeGlobPath(normalizedForward, platform)
  if (aliased !== normalizedForward && regex.test(aliased)) return true
  return false
}

function discoverBoundedWorkspaceSubdirectories(
  canonicalRoot: string,
  maxEntries: number = MAX_SCANNED_WORKSPACE_SUBDIRS,
): string[] {
  const discovered: string[] = []
  const listChildDirs = (dir: string): string[] => {
    try {
      const entries = readdirSync(dir, { withFileTypes: true })
      const children: string[] = []
      for (const entry of entries) {
        if (entry.name.startsWith('.') || SKIPPED_SUBDIR_SCAN_NAMES.has(entry.name)) continue
        if (entry.isSymbolicLink() || !entry.isDirectory()) continue
        children.push(entry.name)
      }
      children.sort()
      return children
    } catch {
      return []
    }
  }

  const level1 = listChildDirs(canonicalRoot)
  for (const name of level1) {
    if (discovered.length >= maxEntries) break
    const subPath = join(canonicalRoot, name)
    discovered.push(subPath)
    if (MONOREPO_GROUP_DIR_NAMES.has(name.toLowerCase()) && discovered.length < maxEntries) {
      for (const nestedName of listChildDirs(subPath)) {
        if (discovered.length >= maxEntries) break
        discovered.push(join(subPath, nestedName))
      }
    }
  }
  return discovered
}

export function computeProtectedWriteCarveouts(
  writableRoots: readonly string[],
  extraDenyWrite: readonly string[],
  options: { allowGitConfig?: boolean; platform?: NodeJS.Platform } = {},
): CarveoutTarget[] {
  const platform = options.platform ?? process.platform
  const allowGitConfig = options.allowGitConfig === true
  const seen = new Map<string, CarveoutTarget>()

  const register = (
    rawPath: string,
    expectedKind: 'directory' | 'file',
    creationGuard?: { rootPath: string; relativeName: string },
    mountStubWhenMissing = false,
  ) => {
    const logicalPath = normalizeMacSystemAliases(rawPath, platform)
    const resolvedPath = safeRealpath(rawPath, platform)
    let exists = false
    let isDirectory = false
    try {
      const stat = lstatSync(resolvedPath)
      exists = true
      isDirectory = stat.isDirectory()
    } catch {
      exists = false
    }
    const key = `${logicalPath}::${resolvedPath}`
    const existing = seen.get(key)
    if (!existing) {
      seen.set(key, {
        logicalPath,
        resolvedPath,
        exists,
        isDirectory,
        expectedKind,
        mountStubWhenMissing: mountStubWhenMissing && expectedKind === 'directory',
        writableRootCreationGuard: creationGuard,
      })
    } else if (mountStubWhenMissing && expectedKind === 'directory' && !existing.mountStubWhenMissing) {
      existing.mountStubWhenMissing = true
    }
  }

  const isExistingDir = (targetPath: string): boolean => {
    try {
      return lstatSync(targetPath).isDirectory()
    } catch {
      return false
    }
  }

  for (const root of writableRoots) {
    const canonicalRoot = safeRealpath(root, platform)
    const dotGitRoot = join(canonicalRoot, '.git')
    const dotGitDirExists = isExistingDir(dotGitRoot)

    // Always guard `<root>/.fluxagent` directory in OS subprocess sandboxes (even when missing!)
    register(
      join(canonicalRoot, '.fluxagent'),
      'directory',
      { rootPath: canonicalRoot, relativeName: '.fluxagent' },
      true,
    )

    for (const dirName of PROTECTED_METADATA_DIR_NAMES) {
      if (dirName === '.git' && allowGitConfig) {
        register(
          join(canonicalRoot, '.git', 'hooks'),
          'directory',
          { rootPath: canonicalRoot, relativeName: '.git/hooks' },
          dotGitDirExists,
        )
        const gitPointerTargets = resolveGitdirFromDotGitFile(dotGitRoot)
        for (const gitdir of gitPointerTargets) {
          register(join(gitdir, 'hooks'), 'directory', undefined, isExistingDir(gitdir))
        }
        continue
      }
      const candidate = join(canonicalRoot, dirName)
      register(
        candidate,
        'directory',
        { rootPath: canonicalRoot, relativeName: dirName },
        MISSING_DIR_MOUNT_STUB_NAMES.has(dirName),
      )
      if (dirName === '.git') {
        if (dotGitDirExists) {
          register(
            join(canonicalRoot, '.git', 'hooks'),
            'directory',
            { rootPath: canonicalRoot, relativeName: '.git/hooks' },
            true,
          )
        }
        for (const gitdir of resolveGitdirFromDotGitFile(candidate)) {
          register(gitdir, 'directory')
        }
      }
    }

    for (const fluxSubpath of PROTECTED_FLUXAGENT_SUBPATHS) {
      const normalizedRel = fluxSubpath.replace(/\\/g, '/')
      const expectedKind = PROTECTED_FLUXAGENT_FILE_SUBPATHS.has(normalizedRel) ? 'file' : 'directory'
      register(join(canonicalRoot, fluxSubpath), expectedKind, {
        rootPath: canonicalRoot,
        relativeName: normalizedRel,
      })
    }

    for (const fileName of PROTECTED_METADATA_FILE_NAMES) {
      if (fileName === '.gitconfig' && allowGitConfig) continue
      register(join(canonicalRoot, fileName), 'file', { rootPath: canonicalRoot, relativeName: fileName })
    }

    // Scan 1 level of workspace subdirectories (plus monorepo containers `packages/*`, `apps/*`, etc. up to 64 dirs)
    for (const subDir of discoverBoundedWorkspaceSubdirectories(canonicalRoot, MAX_SCANNED_WORKSPACE_SUBDIRS)) {
      const relSub = relative(canonicalRoot, subDir).replace(/\\/g, '/')
      if (!relSub || relSub.startsWith('..')) continue
      const subDotGit = join(subDir, '.git')
      const subDotGitDirExists = isExistingDir(subDotGit)
      if (allowGitConfig) {
        register(
          join(subDir, '.git', 'hooks'),
          'directory',
          { rootPath: canonicalRoot, relativeName: `${relSub}/.git/hooks` },
          subDotGitDirExists,
        )
        for (const gitdir of resolveGitdirFromDotGitFile(subDotGit)) {
          register(join(gitdir, 'hooks'), 'directory', undefined, isExistingDir(gitdir))
        }
      } else {
        register(subDotGit, 'directory', { rootPath: canonicalRoot, relativeName: `${relSub}/.git` }, false)
        if (subDotGitDirExists) {
          register(
            join(subDir, '.git', 'hooks'),
            'directory',
            { rootPath: canonicalRoot, relativeName: `${relSub}/.git/hooks` },
            true,
          )
        }
        for (const gitdir of resolveGitdirFromDotGitFile(subDotGit)) {
          register(gitdir, 'directory')
        }
      }
      register(join(subDir, '.envrc'), 'file', { rootPath: canonicalRoot, relativeName: `${relSub}/.envrc` })
      register(join(subDir, '.mcp.json'), 'file', { rootPath: canonicalRoot, relativeName: `${relSub}/.mcp.json` })
    }
  }

  const home = homedir()
  for (const rcFile of PROTECTED_METADATA_FILE_NAMES) {
    register(join(home, rcFile), 'file')
  }

  for (const extra of extraDenyWrite) {
    const trimmed = extra.trim()
    if (!trimmed) continue
    const explicitDir = trimmed.endsWith('/') || trimmed.endsWith('\\')
    const cleanExtra = trimmed.replace(/[\\/]+$/, '')
    if (!cleanExtra) continue
    const expectedKind: 'directory' | 'file' = explicitDir ? 'directory' : 'file'
    if (isAbsolute(cleanExtra)) {
      register(cleanExtra, expectedKind)
    } else {
      for (const root of writableRoots) {
        const canonicalRoot = safeRealpath(root, platform)
        register(join(canonicalRoot, cleanExtra), expectedKind, {
          rootPath: canonicalRoot,
          relativeName: cleanExtra.replace(/\\/g, '/').replace(/^\.?\/+/, ''),
        })
      }
    }
  }

  return [...seen.values()]
}

/**
 * Redirects package manager and build toolchain caches into an ephemeral per-invocation
 * directory inside `scratchDir` so sandboxed commands can NEVER poison host caches
 * (`~/.npm`, `~/.pnpm-store`, `~/.cache/pip`, `~/.cache/uv`, `~/go/pkg/mod`, etc.).
 */
export function buildIsolatedToolchainCacheEnv(scratchDir: string): Record<string, string> {
  const cacheRoot = join(scratchDir, 'toolchain-cache')
  return {
    NPM_CONFIG_CACHE: join(cacheRoot, 'npm'),
    PNPM_STORE_DIR: join(cacheRoot, 'pnpm-store'),
    PIP_CACHE_DIR: join(cacheRoot, 'pip'),
    UV_CACHE_DIR: join(cacheRoot, 'uv'),
    GOMODCACHE: join(cacheRoot, 'gomod'),
    GOCACHE: join(cacheRoot, 'go-build'),
    YARN_CACHE_FOLDER: join(cacheRoot, 'yarn'),
  }
}

/**
 * Discovers validated host toolchain cache directories strictly for READ-ONLY reference/mounting.
 * Sandboxed processes MUST NOT be granted write access to these host directories; use
 * `buildIsolatedToolchainCacheEnv(scratchDir)` for writable per-run caches instead.
 */
export function detectToolchainReadOnlyCaches(
  workspaceRoot: string,
  homeDir: string = homedir(),
  options: { platform?: NodeJS.Platform; uid?: number | null } = {},
): string[] {
  const platform = options.platform ?? process.platform
  if (!workspaceRoot || !homeDir || !existsSync(workspaceRoot) || !existsSync(homeDir)) {
    return []
  }

  const currentUid = options.uid !== undefined
    ? options.uid
    : (typeof process.getuid === 'function' ? process.getuid() : null)

  const hasMarker = (fileNames: readonly string[]): boolean =>
    fileNames.some(name => existsSync(join(workspaceRoot, name)))

  const candidates: string[] = []
  if (hasMarker(['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'yarn.lock', 'package-lock.json'])) {
    candidates.push(
      join(homeDir, '.npm'),
      join(homeDir, '.pnpm-store'),
      join(homeDir, 'Library', 'Caches', 'pnpm'),
      join(homeDir, '.cache', 'pnpm'),
    )
  }
  if (hasMarker(['Cargo.toml'])) {
    candidates.push(
      join(homeDir, '.cargo', 'registry'),
      join(homeDir, '.cargo', 'git'),
    )
  }
  if (hasMarker(['pyproject.toml', 'uv.lock', 'requirements.txt'])) {
    candidates.push(
      join(homeDir, '.cache', 'uv'),
      join(homeDir, '.cache', 'pip'),
    )
  }
  if (hasMarker(['go.mod', 'go.work'])) {
    candidates.push(join(homeDir, 'go', 'pkg', 'mod'))
  }

  if (candidates.length === 0) return []

  const normalizedHome = normalizeMacSystemAliases(homeDir, platform)
  try {
    const homeStat = lstatSync(normalizedHome)
    if (homeStat.isSymbolicLink() || !homeStat.isDirectory()) return []
  } catch {
    return []
  }

  const accepted = new Set<string>()
  for (const candidate of candidates) {
    const normalizedCandidate = normalizeMacSystemAliases(candidate, platform)
    const rel = relative(normalizedHome, normalizedCandidate)
    if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) continue
    const segments = rel.split(sep).filter(Boolean)
    // Never include executable bin directories (e.g. ~/.cargo/bin, ~/.local/bin, ~/go/bin)
    if (segments.some(seg => seg.toLowerCase() === 'bin')) continue
    if (findSymlinkedWritableRootComponent(normalizedCandidate, platform) !== null) continue

    let cursor = normalizedHome
    let valid = true
    let leafUid = -1
    for (let i = 0; i < segments.length; i += 1) {
      cursor = join(cursor, segments[i]!)
      try {
        const st = lstatSync(cursor)
        if (st.isSymbolicLink() || !st.isDirectory()) {
          valid = false
          break
        }
        if (i === segments.length - 1) {
          leafUid = st.uid
        }
      } catch {
        valid = false
        break
      }
    }
    if (!valid) continue
    if (currentUid !== null && leafUid !== currentUid) continue
    accepted.add(safeRealpath(normalizedCandidate, platform))
  }

  return [...accepted]
}

/**
 * @deprecated Use `detectToolchainReadOnlyCaches` for read-only inspection and
 * `buildIsolatedToolchainCacheEnv(scratchDir)` for writable caches so sandboxed commands
 * never poison host `~/.npm`, `~/.cargo/registry`, `~/.cache/pip`, or `~/go/pkg/mod`.
 */
export function detectToolchainWritableCaches(
  workspaceRoot: string,
  homeDir: string = homedir(),
  options: { platform?: NodeJS.Platform; uid?: number | null } = {},
): string[] {
  return detectToolchainReadOnlyCaches(workspaceRoot, homeDir, options)
}

export function collectProtectedAncestorsWithinRoots(
  writableRoots: readonly string[],
  carveouts: readonly CarveoutTarget[],
  platform: NodeJS.Platform = process.platform,
): string[] {
  const roots = writableRoots.map(r => safeRealpath(r, platform))
  const ancestors = new Set<string>()
  for (const carveout of carveouts) {
    for (const pathCandidate of [carveout.logicalPath, carveout.resolvedPath]) {
      for (const root of roots) {
        const rel = relative(root, pathCandidate)
        if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) continue
        let cursor = dirname(pathCandidate)
        while (cursor !== root && cursor.startsWith(`${root}${sep}`)) {
          ancestors.add(cursor)
          const parent = dirname(cursor)
          if (parent === cursor) break
          cursor = parent
        }
      }
    }
  }
  return [...ancestors]
}

export interface BareGitScrubPlan {
  nonGitRoots: Array<{
    root: string
    preExistingMarkers: Set<string>
  }>
}

export function prepareBareGitScrubPlan(
  directoriesToGuard: readonly string[],
  platform: NodeJS.Platform = process.platform,
): BareGitScrubPlan {
  const seen = new Set<string>()
  const nonGitRoots: BareGitScrubPlan['nonGitRoots'] = []
  for (const dir of directoriesToGuard) {
    const canonical = safeRealpath(dir, platform)
    if (seen.has(canonical)) continue
    seen.add(canonical)
    if (!existsSync(canonical)) continue
    if (existsSync(join(canonical, '.git'))) continue
    const preExistingMarkers = new Set<string>()
    for (const marker of BARE_GIT_ESCAPE_MARKERS) {
      if (existsSync(join(canonical, marker))) {
        preExistingMarkers.add(marker)
      }
    }
    nonGitRoots.push({ root: canonical, preExistingMarkers })
  }
  return { nonGitRoots }
}

export const MAX_PROTECTED_DOTFILE_SNAPSHOT_BYTES = 256 * 1024
export const MAX_PROTECTED_DOTFILE_SNAPSHOT_COUNT = 128

const HOST_OWNED_FLUXAGENT_RUNTIME_DIRS = new Set(['runtime-logs', 'web-sources'])

export interface ProtectedFileSnapshotEntry {
  path: string
  content: Buffer
  mode: number
}

export interface ProtectedDirectorySnapshotEntry {
  dirPath: string
  preExistingEntries: Set<string>
}

export interface ProtectedDotfileGuardPlan {
  nonExistentTargets: string[]
  existingFileSnapshots?: ProtectedFileSnapshotEntry[]
  watchedDirectories?: ProtectedDirectorySnapshotEntry[]
}

export interface PrepareProtectedDotfileGuardOptions {
  /** Snapshot pre-existing `.git/config`, `.git/hooks/*`, `.fluxagent/*`, and protected dotfiles (used when `protectedSubpathCarveouts === false`). */
  snapshotExisting?: boolean
  writableRoots?: readonly string[]
  allowGitConfig?: boolean
  maxSnapshotBytes?: number
}

export function prepareProtectedDotfileGuardPlan(
  carveouts: readonly CarveoutTarget[],
  mountStubPaths: readonly string[] = [],
  options: PrepareProtectedDotfileGuardOptions = {},
): ProtectedDotfileGuardPlan {
  const stubSet = new Set(mountStubPaths)
  const targets = new Set<string>()
  const existingFileSnapshots: ProtectedFileSnapshotEntry[] = []
  const seenSnapshotFiles = new Set<string>()
  const watchedDirMap = new Map<string, Set<string>>()
  const maxBytes = options.maxSnapshotBytes ?? MAX_PROTECTED_DOTFILE_SNAPSHOT_BYTES

  const trySnapshotFile = (filePath: string) => {
    if (seenSnapshotFiles.has(filePath) || existingFileSnapshots.length >= MAX_PROTECTED_DOTFILE_SNAPSHOT_COUNT) {
      return
    }
    try {
      const st = lstatSync(filePath)
      if (!st.isSymbolicLink() && st.isFile() && st.size <= maxBytes) {
        seenSnapshotFiles.add(filePath)
        existingFileSnapshots.push({
          path: filePath,
          content: readFileSync(filePath),
          mode: st.mode,
        })
      }
    } catch {
      // File absent or unreadable
    }
  }

  const snapshotProtectedDirectoryTree = (
    dirPath: string,
    skipChildNames?: ReadonlySet<string>,
    maxDepth = 2,
    depth = 0,
  ) => {
    if (depth > maxDepth || watchedDirMap.has(dirPath)) return
    try {
      const dirSt = lstatSync(dirPath)
      if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) return
      const entries = readdirSync(dirPath, { withFileTypes: true })
      const preExisting = new Set<string>()
      for (const entry of entries) {
        preExisting.add(entry.name)
      }
      watchedDirMap.set(dirPath, preExisting)
      for (const entry of entries) {
        if (skipChildNames?.has(entry.name)) continue
        const fullPath = join(dirPath, entry.name)
        if (entry.isSymbolicLink()) continue
        if (entry.isFile()) {
          trySnapshotFile(fullPath)
        } else if (entry.isDirectory() && depth < maxDepth) {
          snapshotProtectedDirectoryTree(fullPath, undefined, maxDepth, depth + 1)
        }
      }
    } catch {
      // Directory absent or unreadable
    }
  }

  for (const carveout of carveouts) {
    if (!carveout.exists && carveout.writableRootCreationGuard) {
      if (!stubSet.has(carveout.resolvedPath) && !stubSet.has(carveout.logicalPath)) {
        // Double-check lstatSync so pre-existing broken symlinks are not treated as newly created
        try {
          lstatSync(carveout.resolvedPath)
        } catch {
          targets.add(carveout.resolvedPath)
        }
      }
      continue
    }
    if (options.snapshotExisting && carveout.exists && !carveout.isDirectory) {
      trySnapshotFile(carveout.resolvedPath)
    }
  }

  if (options.snapshotExisting) {
    const candidateRoots = new Set<string>(options.writableRoots ?? [])
    for (const carveout of carveouts) {
      if (carveout.writableRootCreationGuard?.rootPath) {
        candidateRoots.add(carveout.writableRootCreationGuard.rootPath)
      }
    }

    for (const root of candidateRoots) {
      // 1. Guard `<root>/.git/config` and `<root>/.git/hooks/*` (plus external worktree gitdir)
      const dotGit = join(root, '.git')
      const gitDirs = new Set<string>()
      try {
        const gitSt = lstatSync(dotGit)
        if (gitSt.isDirectory()) {
          gitDirs.add(dotGit)
        } else if (gitSt.isFile()) {
          for (const extGitDir of resolveGitdirFromDotGitFile(dotGit)) {
            gitDirs.add(extGitDir)
          }
        }
      } catch {
        // .git missing (already covered by nonExistentTargets)
      }

      for (const gitDir of gitDirs) {
        if (!options.allowGitConfig) {
          const gitConfigPath = join(gitDir, 'config')
          try {
            lstatSync(gitConfigPath)
            trySnapshotFile(gitConfigPath)
          } catch {
            targets.add(gitConfigPath)
          }
        }
        const hooksDir = join(gitDir, 'hooks')
        try {
          lstatSync(hooksDir)
          snapshotProtectedDirectoryTree(hooksDir, undefined, 1)
        } catch {
          targets.add(hooksDir)
        }
      }

      // 2. Guard `<root>/.fluxagent/*` (excluding host-written runtime-logs and web-sources)
      const fluxDir = join(root, '.fluxagent')
      try {
        lstatSync(fluxDir)
        snapshotProtectedDirectoryTree(fluxDir, HOST_OWNED_FLUXAGENT_RUNTIME_DIRS, 2)
      } catch {
        targets.add(fluxDir)
      }
    }
  }

  return {
    nonExistentTargets: [...targets],
    ...(existingFileSnapshots.length > 0 ? { existingFileSnapshots } : {}),
    ...(watchedDirMap.size > 0
      ? {
          watchedDirectories: [...watchedDirMap.entries()].map(([dirPath, preExistingEntries]) => ({
            dirPath,
            preExistingEntries,
          })),
        }
      : {}),
  }
}
