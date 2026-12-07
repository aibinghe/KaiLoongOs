import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  buildIsolatedToolchainCacheEnv,
  computeDefaultDenyReadPaths,
  computeProtectedWriteCarveouts,
  prepareProtectedDotfileGuardPlan,
  safeRealpath,
  type ProtectedDotfileGuardPlan,
} from './pathCarveouts'
import {
  DEFAULT_SANDBOX_RESOURCE_LIMITS,
  type PlatformCapabilityProfile,
  type PlatformSandboxConfig,
  type SandboxResourceLimits,
} from './types'

export const WINDOWS_SANDBOX_HELPER_ENV = 'FLUX_WINDOWS_SANDBOX_HELPER'

export type WindowsSandboxMode = 'appcontainer' | 'restricted'

export interface WindowsHelperProbeResult {
  jobObject: boolean
  restrictedToken: boolean
  appContainer: boolean
}

export type WindowsHelperProbeRunner = (
  helperPath: string,
  args: readonly string[],
) => { status: number | null; stdout?: string; stderr?: string; error?: Error }

export interface WindowsSandboxSupport {
  available: boolean
  backend?: 'windows-appcontainer' | 'windows-restricted' | 'none'
  helperPath?: string
  capabilities?: WindowsHelperProbeResult
  /** @deprecated Legacy field kept for backwards compatibility; host ACL mutation is never performed. */
  powershellPath?: string
  /** @deprecated Legacy field kept for backwards compatibility; icacls is never invoked. */
  icaclsPath?: string
  /** @deprecated Legacy field kept for backwards compatibility. */
  currentPrincipal?: string
  reason?: string
}

export interface DetectWindowsSandboxOptions {
  platform?: NodeJS.Platform
  env?: NodeJS.ProcessEnv
  fileExists?: (candidatePath: string) => boolean
  helperPathOverride?: string
  probeRunner?: WindowsHelperProbeRunner
}

/** @deprecated Kept only for backwards-compatible type exports; host NTFS ACLs are NEVER mutated. */
export type WindowsAclRunner = (
  icaclsPath: string,
  args: readonly string[],
) => { status: number | null; stderr?: string; error?: Error }

export interface WindowsAclLockEntry {
  path: string
  isDirectory: boolean
  principal: string
}

export interface WindowsSandboxCompilationInput {
  support: WindowsSandboxSupport
  profile: PlatformCapabilityProfile
  workspaceRoot: string
  cwd: string
  scratchDir: string
  config: PlatformSandboxConfig
  preferredMode?: WindowsSandboxMode
  resourceLimits?: SandboxResourceLimits
  /** @deprecated Ignored; host NTFS ACLs are never mutated with icacls. */
  aclRunner?: WindowsAclRunner
}

export interface CompiledWindowsSandboxInvocation {
  backend: 'windows-appcontainer' | 'windows-restricted'
  mode: WindowsSandboxMode
  helperPath: string
  writableRoots: string[]
  deniedWritePaths: string[]
  deniedReadPaths: string[]
  lockedEntries: WindowsAclLockEntry[]
  dotfileGuardPlan: ProtectedDotfileGuardPlan
  extraEnv: Record<string, string>
  wrapExecutableAndArgs(executable: string, args: readonly string[]): { executable: string; args: string[] }
  restoreLocks(): void
}

const WINDOWS_HELPER_MISSING_REASON =
  'Windows native sandbox helper (fluxsbx-win.exe) was not found. '
  + 'Build packages/platform/native/fluxsbx-win.c '
  + '(MSVC: cl /O2 /Fe:fluxsbx-win.exe fluxsbx-win.c advapi32.lib userenv.lib kernel32.lib, '
  + 'or MinGW: x86_64-w64-mingw32-gcc -O2 -o fluxsbx-win.exe fluxsbx-win.c -ladvapi32 -luserenv -lkernel32) '
  + `or set ${WINDOWS_SANDBOX_HELPER_ENV}. Host NTFS ACLs are never mutated with icacls.`

function getDefaultHelperCandidatePaths(): string[] {
  const candidates: string[] = []
  try {
    const currentDir = dirname(fileURLToPath(import.meta.url))
    candidates.push(resolve(currentDir, '..', '..', 'native', 'fluxsbx-win.exe'))
    candidates.push(resolve(currentDir, '..', 'native', 'fluxsbx-win.exe'))
  } catch {
    // Ignore if import.meta.url cannot be converted
  }
  return [...new Set(candidates)]
}

/**
 * Resolves the compiled `fluxsbx-win.exe` native helper binary from an explicit override,
 * `FLUX_WINDOWS_SANDBOX_HELPER`, or `packages/platform/native/fluxsbx-win.exe`.
 */
export function resolveWindowsSandboxHelperPath(options: {
  env?: NodeJS.ProcessEnv
  fileExists?: (candidatePath: string) => boolean
  helperPathOverride?: string
} = {}): string | undefined {
  const checkExists = options.fileExists ?? existsSync
  const env = options.env ?? process.env
  const candidates: string[] = []
  if (options.helperPathOverride?.trim()) {
    candidates.push(options.helperPathOverride.trim())
  }
  const envOverride = env[WINDOWS_SANDBOX_HELPER_ENV]?.trim()
  if (envOverride) {
    candidates.push(envOverride)
  }
  candidates.push(...getDefaultHelperCandidatePaths())

  for (const candidate of candidates) {
    if (candidate && checkExists(candidate)) {
      return candidate
    }
  }
  return undefined
}

function parseWindowsProbeJson(stdout: string | undefined): WindowsHelperProbeResult | null {
  if (!stdout) return null
  const trimmed = stdout.trim()
  if (!trimmed) return null
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>
    if (
      typeof parsed.jobObject === 'boolean'
      && typeof parsed.restrictedToken === 'boolean'
      && typeof parsed.appContainer === 'boolean'
    ) {
      return {
        jobObject: parsed.jobObject,
        restrictedToken: parsed.restrictedToken,
        appContainer: parsed.appContainer,
      }
    }
    return null
  } catch {
    return null
  }
}

/**
 * Probes the native zero-host-mutation Windows sandbox helper (`fluxsbx-win.exe --probe`).
 * Returns `available: false` honestly when the helper binary is not present or fails probing.
 * Never mutates host NTFS ACLs (e.g. via `icacls /deny`).
 */
export function detectWindowsSandboxSupport(options: DetectWindowsSandboxOptions = {}): WindowsSandboxSupport {
  const effectivePlatform = options.platform ?? process.platform
  if (effectivePlatform !== 'win32') {
    return {
      available: false,
      backend: 'none',
      reason: `Windows native process sandboxing is not supported on ${effectivePlatform}`,
    }
  }

  const helperPath = resolveWindowsSandboxHelperPath({
    env: options.env,
    fileExists: options.fileExists,
    helperPathOverride: options.helperPathOverride,
  })
  if (!helperPath) {
    return {
      available: false,
      backend: 'none',
      reason: WINDOWS_HELPER_MISSING_REASON,
    }
  }

  try {
    const outcome = options.probeRunner
      ? options.probeRunner(helperPath, ['--probe'])
      : (() => {
          const proc = spawnSync(helperPath, ['--probe'], {
            timeout: 2000,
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

    if (outcome.error || outcome.status !== 0) {
      const detail = (outcome.stderr || outcome.error?.message || `exit code ${outcome.status ?? 'null'}`).trim()
      return {
        available: false,
        backend: 'none',
        helperPath,
        reason: `Windows sandbox helper (${helperPath}) probe failed: ${detail}`,
      }
    }

    const caps = parseWindowsProbeJson(outcome.stdout)
    if (!caps) {
      return {
        available: false,
        backend: 'none',
        helperPath,
        reason: `Windows sandbox helper (${helperPath}) returned invalid probe JSON`,
      }
    }

    // Default workspace commands to Restricted Token + Job Object because Win32 AppContainer
    // cannot traverse non-inheriting user workspace trees without recursive host DACL mutation.
    if (caps.jobObject && caps.restrictedToken) {
      return {
        available: true,
        backend: 'windows-restricted',
        helperPath,
        capabilities: caps,
      }
    }

    if (caps.appContainer && caps.jobObject) {
      return {
        available: true,
        backend: 'windows-appcontainer',
        helperPath,
        capabilities: caps,
      }
    }

    return {
      available: false,
      backend: 'none',
      helperPath,
      capabilities: caps,
      reason: 'Windows sandbox helper reported neither AppContainer nor Restricted Token + Job Object support',
    }
  } catch (error) {
    return {
      available: false,
      backend: 'none',
      helperPath,
      reason: `Windows sandbox helper (${helperPath}) probe threw: ${error instanceof Error ? error.message : String(error)}`,
    }
  }
}

function selectWindowsSandboxMode(
  support: WindowsSandboxSupport,
  preferredMode?: WindowsSandboxMode,
): { mode: WindowsSandboxMode; backend: 'windows-appcontainer' | 'windows-restricted' } {
  const canAppContainer = support.backend === 'windows-appcontainer' || support.capabilities?.appContainer === true
  const canRestricted = support.backend === 'windows-restricted'
    || (support.capabilities?.jobObject === true && support.capabilities?.restrictedToken === true)
    || canAppContainer

  if (preferredMode === 'appcontainer') {
    if (!canAppContainer) {
      throw new Error('Requested Windows AppContainer sandbox mode, but AppContainer is unavailable on this host')
    }
    return { mode: 'appcontainer', backend: 'windows-appcontainer' }
  }

  if (preferredMode === 'restricted') {
    if (!canRestricted) {
      throw new Error('Requested Windows Restricted Token sandbox mode, but Restricted Token + Job Object support is unavailable')
    }
    return { mode: 'restricted', backend: 'windows-restricted' }
  }

  if (canRestricted) {
    return { mode: 'restricted', backend: 'windows-restricted' }
  }
  return { mode: 'appcontainer', backend: 'windows-appcontainer' }
}

/**
 * Prepares a zero-host-mutation Windows OS sandbox invocation via `fluxsbx-win.exe`,
 * supporting both `'windows-appcontainer'` (kernel FS + network isolation using an ephemeral
 * AppContainer SID) and `'windows-restricted'` (Job Object + Restricted Token).
 * Host NTFS ACLs are NEVER mutated with `icacls`.
 */
export function prepareWindowsSandbox(
  input: WindowsSandboxCompilationInput,
): CompiledWindowsSandboxInvocation {
  if (!input.support.available || !input.support.helperPath) {
    throw new Error(input.support.reason || WINDOWS_HELPER_MISSING_REASON)
  }

  const helperPath = input.support.helperPath
  const { mode, backend } = selectWindowsSandboxMode(input.support, input.preferredMode)

  const canonicalScratch = safeRealpath(input.scratchDir, 'win32')
  const rawWritableRoots: string[] = [canonicalScratch]
  if (input.profile === 'workspace-write') {
    rawWritableRoots.unshift(safeRealpath(input.workspaceRoot, 'win32'))
    for (const extra of input.config.filesystem.writableRoots) {
      rawWritableRoots.push(safeRealpath(extra, 'win32'))
    }
  }
  const writableRoots = [...new Set(rawWritableRoots)]

  const userWriteRoots = writableRoots.filter(r => r !== canonicalScratch)
  const carveouts = computeProtectedWriteCarveouts(userWriteRoots, input.config.filesystem.denyWrite, {
    allowGitConfig: input.config.filesystem.allowGitConfig,
    platform: 'win32',
  })
  const dotfileGuardPlan = prepareProtectedDotfileGuardPlan(carveouts, [], {
    snapshotExisting: true,
    writableRoots: userWriteRoots,
    allowGitConfig: input.config.filesystem.allowGitConfig,
  })
  const deniedWritePaths = [...new Set(carveouts.map(c => c.resolvedPath))]
  const deniedReadPaths = [
    ...new Set([
      ...computeDefaultDenyReadPaths('win32'),
      ...input.config.filesystem.denyRead,
    ]),
  ]

  // Redirect toolchain caches into ephemeral scratchDir so host caches are never poisoned.
  const extraEnv = buildIsolatedToolchainCacheEnv(canonicalScratch)

  const maxProcesses = Math.max(
    1,
    Math.floor(input.resourceLimits?.maxProcesses ?? DEFAULT_SANDBOX_RESOURCE_LIMITS.maxProcesses),
  )
  const maxMemoryBytes = input.resourceLimits?.maxMemoryBytes ?? DEFAULT_SANDBOX_RESOURCE_LIMITS.maxMemoryBytes
  const maxMemMb = Math.max(64, Math.ceil(maxMemoryBytes / (1024 * 1024)))

  const effectiveNetworkMode = input.profile === 'read-only' && input.config.network.mode === 'open'
    ? 'isolated'
    : input.config.network.mode

  return {
    backend,
    mode,
    helperPath,
    writableRoots,
    deniedWritePaths,
    deniedReadPaths,
    lockedEntries: [],
    dotfileGuardPlan,
    extraEnv,
    wrapExecutableAndArgs(executable: string, args: readonly string[]): { executable: string; args: string[] } {
      const helperArgs: string[] = [
        '--mode',
        mode,
        '--cwd',
        input.cwd,
        '--max-procs',
        String(maxProcesses),
        '--max-mem-mb',
        String(maxMemMb),
      ]

      if (mode === 'appcontainer') {
        for (const root of writableRoots) {
          helperArgs.push('--allow-rw', root)
        }
        if (input.profile === 'read-only') {
          helperArgs.push('--allow-ro', safeRealpath(input.workspaceRoot, 'win32'))
        }
        for (const allowRead of input.config.filesystem.allowRead) {
          if (allowRead && !/[*?[\]{}]/.test(allowRead)) {
            helperArgs.push('--allow-ro', safeRealpath(allowRead, 'win32'))
          }
        }
        if (effectiveNetworkMode === 'isolated') {
          helperArgs.push('--deny-net')
          if (input.config.network.allowLocalBinding && input.profile !== 'read-only') {
            helperArgs.push('--allow-local-net')
          }
        } else if (effectiveNetworkMode === 'allowlist') {
          helperArgs.push('--deny-net', '--allow-local-net')
        }
      }

      helperArgs.push('--', executable, ...args)
      return {
        executable: helperPath,
        args: helperArgs,
      }
    },
    restoreLocks(): void {
      // Zero host ACL mutation — nothing to restore on exit or crash.
    },
  }
}

/**
 * Backwards-compatible alias for `prepareWindowsSandbox`.
 */
export function prepareWindowsRestrictedSandbox(
  input: WindowsSandboxCompilationInput,
): CompiledWindowsSandboxInvocation {
  return prepareWindowsSandbox(input)
}
