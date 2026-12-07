import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { buildSanitizedChildEnv } from '../envScrubber'
import {
  compileLinuxBwrapInvocation,
  detectLinuxBwrapAvailability,
  type LinuxSandboxAvailability,
} from './bwrap'
import {
  detectLinuxLandlockSupport,
  prepareLinuxLandlockSandbox,
  type LinuxLandlockSupport,
} from './linuxLandlock'
import {
  BARE_GIT_ESCAPE_MARKERS,
  computeDefaultDenyReadPaths,
  computeProtectedWriteCarveouts,
  prepareBareGitScrubPlan,
  prepareProtectedDotfileGuardPlan,
  safeRealpath,
  type BareGitScrubPlan,
  type ProtectedDotfileGuardPlan,
} from './pathCarveouts'
import { DEFAULT_INNER_HTTP_PROXY_PORT, DEFAULT_INNER_SOCKS_PROXY_PORT, SandboxNetworkProxy } from './sandboxProxy'
import { compileMacosSeatbeltPolicy, isMacosSeatbeltAvailable } from './seatbelt'
import { compileSeccompBpf, isSeccompArchSupported } from './seccompBpf'
import type {
  PlatformCapabilityProfile,
  PlatformSandboxBackendId,
  PlatformSandboxConfig,
  PlatformSandboxNetworkMode,
  PlatformSandboxReceipt,
  PlatformSandboxStatus,
  PlatformSandboxViolation,
  PreparedSandboxInvocation,
  SandboxWrapRequest,
} from './types'
import {
  analyzeOutputForSandboxDenial,
  DEFAULT_SEATBELT_LOG_TIMEOUT_MS,
  queryMacosSeatbeltViolations,
  shouldQueryMacosSeatbeltLog,
} from './violationDetector'
import {
  detectWindowsSandboxSupport,
  prepareWindowsSandbox,
  type WindowsSandboxSupport,
} from './windowsSandbox'

export class SandboxUnavailableError extends Error {
  readonly code = 'SANDBOX_UNAVAILABLE'

  constructor(message: string) {
    super(message)
    this.name = 'SandboxUnavailableError'
  }
}

export class SandboxPolicyViolationError extends Error {
  readonly code = 'SANDBOX_POLICY_VIOLATION'

  constructor(message: string) {
    super(message)
    this.name = 'SandboxPolicyViolationError'
  }
}

export interface DetectSandboxRuntimeStatusOptions {
  linuxBwrapProbe?: (disallowedRoots: readonly string[]) => LinuxSandboxAvailability
  linuxLandlockProbe?: () => LinuxLandlockSupport
  windowsSandboxProbe?: () => WindowsSandboxSupport
}

export function detectSandboxRuntimeStatus(
  platform: NodeJS.Platform = process.platform,
  disallowedRoots: readonly string[] = [],
  options?: DetectSandboxRuntimeStatusOptions,
): PlatformSandboxStatus {
  if (platform === 'darwin') {
    const available = isMacosSeatbeltAvailable()
    return {
      available,
      backend: available ? 'macos-seatbelt' : 'none',
      platform,
      ...(available ? {} : { reason: '/usr/bin/sandbox-exec is missing on this macOS host' }),
      capabilities: {
        filesystemReadDeny: available,
        filesystemWriteAllowlist: available,
        protectedSubpathCarveouts: available,
        networkIsolation: available,
        proxyDomainFiltering: available,
        violationTelemetry: available,
      },
    }
  }

  if (platform === 'linux') {
    const bwrapProbe = options?.linuxBwrapProbe
      ? options.linuxBwrapProbe(disallowedRoots)
      : detectLinuxBwrapAvailability(disallowedRoots)
    if (bwrapProbe.available) {
      return {
        available: true,
        backend: 'linux-bwrap',
        platform,
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: true,
          networkIsolation: true,
          proxyDomainFiltering: Boolean(bwrapProbe.socatPath),
          violationTelemetry: true,
        },
      }
    }

    // Automatic Ubuntu 24.04+ AppArmor userns fallback: probe kernel Landlock LSM + helper binary
    const landlockProbe = options?.linuxLandlockProbe
      ? options.linuxLandlockProbe()
      : detectLinuxLandlockSupport({ platform })
    if (landlockProbe.available && landlockProbe.helperPath) {
      const hasNetworkIsolation = landlockProbe.abiVersion >= 4
      return {
        available: true,
        backend: 'linux-landlock',
        platform,
        ...(bwrapProbe.reason
          ? { reason: `Falling back to Linux Landlock ABI v${landlockProbe.abiVersion} (${bwrapProbe.reason})` }
          : {}),
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: false,
          networkIsolation: hasNetworkIsolation,
          proxyDomainFiltering: hasNetworkIsolation,
          violationTelemetry: true,
        },
      }
    }

    const combinedReason = [bwrapProbe.reason, landlockProbe.reason].filter(Boolean).join('; ')
    return {
      available: false,
      backend: 'none',
      platform,
      ...(combinedReason ? { reason: combinedReason } : {}),
      capabilities: {
        filesystemReadDeny: false,
        filesystemWriteAllowlist: false,
        protectedSubpathCarveouts: false,
        networkIsolation: false,
        proxyDomainFiltering: false,
        violationTelemetry: false,
      },
    }
  }

  if (platform === 'win32') {
    const probe = options?.windowsSandboxProbe
      ? options.windowsSandboxProbe()
      : detectWindowsSandboxSupport({ platform })
    if (!probe.available || !probe.backend || probe.backend === 'none') {
      return {
        available: false,
        backend: 'none',
        platform,
        ...(probe.reason ? { reason: probe.reason } : {}),
        capabilities: {
          filesystemReadDeny: false,
          filesystemWriteAllowlist: false,
          protectedSubpathCarveouts: false,
          networkIsolation: false,
          proxyDomainFiltering: false,
          violationTelemetry: false,
        },
      }
    }

    if (probe.backend === 'windows-appcontainer') {
      return {
        available: true,
        backend: 'windows-appcontainer',
        platform,
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: false,
          networkIsolation: true,
          proxyDomainFiltering: true,
          violationTelemetry: true,
        },
      }
    }

    return {
      available: true,
      backend: 'windows-restricted',
      platform,
      capabilities: {
        filesystemReadDeny: false,
        filesystemWriteAllowlist: false,
        protectedSubpathCarveouts: false,
        networkIsolation: false,
        proxyDomainFiltering: true,
        violationTelemetry: true,
      },
    }
  }

  return {
    available: false,
    backend: 'none',
    platform,
    reason: `Native OS kernel sandboxing is not supported on ${platform}; explicit host approval is required for command execution`,
    capabilities: {
      filesystemReadDeny: false,
      filesystemWriteAllowlist: false,
      protectedSubpathCarveouts: false,
      networkIsolation: false,
      proxyDomainFiltering: false,
      violationTelemetry: false,
    },
  }
}

export type EffectiveSandboxPlan =
  | {
      kind: 'error'
      errorType: 'unavailable' | 'policy-violation'
      message: string
    }
  | {
      kind: 'unsandboxed'
      profile: PlatformCapabilityProfile
      allowDangerousOverrides: boolean
    }
  | {
      kind: 'sandboxed'
      profile: PlatformCapabilityProfile
      effectiveNetworkMode: PlatformSandboxNetworkMode
      forcedByDenyRead: boolean
      requiresReadDeny: boolean
      effectiveRequest: SandboxWrapRequest
    }

/**
 * Pure single source of truth shared by both `prepareInvocation()` (async) and
 * `prepareInvocationSync()` (sync) so policy validation, `forcedByDenyRead`
 * enforcement, and effective network/profile derivation can never diverge.
 */
export function resolveEffectiveSandboxPlan(request: SandboxWrapRequest): EffectiveSandboxPlan {
  const hasDenyRead = request.config.filesystem.denyRead.length > 0
  const wantsUnsandboxed =
    request.unsandboxed === true
    || request.profile === 'danger-full-access'
    || !request.config.enabled

  if (wantsUnsandboxed) {
    if (request.profile !== 'danger-full-access' && !request.config.enabled && request.config.failIfUnavailable) {
      return {
        kind: 'error',
        errorType: 'unavailable',
        message: `Capability profile "${request.profile}" requires OS sandboxing, which is currently disabled in configuration.`,
      }
    }
    if (request.unsandboxed === true && !request.config.allowUnsandboxedCommands) {
      return {
        kind: 'error',
        errorType: 'policy-violation',
        message: 'Unsandboxed command escalation is prohibited by sandbox.allowUnsandboxedCommands=false.',
      }
    }
    if (hasDenyRead) {
      // Denied-Read Invariant: whenever denyRead rules exist, NEVER drop the OS sandbox —
      // even when `enabled: false`, `profile === 'danger-full-access'`, or `unsandboxed === true`.
      const effectiveProfile: PlatformCapabilityProfile =
        request.profile === 'read-only' && !request.unsandboxed ? 'read-only' : 'workspace-write'
      const effectiveNetworkMode: PlatformSandboxNetworkMode =
        effectiveProfile === 'read-only' && request.config.network.mode === 'open'
          ? 'isolated'
          : request.config.network.mode
      return {
        kind: 'sandboxed',
        profile: effectiveProfile,
        effectiveNetworkMode,
        forcedByDenyRead: true,
        requiresReadDeny: true,
        effectiveRequest: {
          ...request,
          unsandboxed: false,
          profile: effectiveProfile,
        },
      }
    }
    return {
      kind: 'unsandboxed',
      profile: request.profile,
      allowDangerousOverrides:
        request.profile === 'danger-full-access' || Boolean(request.allowApprovedEnvOverrides),
    }
  }

  const effectiveProfile = request.profile
  const effectiveNetworkMode: PlatformSandboxNetworkMode =
    effectiveProfile === 'read-only' && request.config.network.mode === 'open'
      ? 'isolated'
      : request.config.network.mode
  return {
    kind: 'sandboxed',
    profile: effectiveProfile,
    effectiveNetworkMode,
    forcedByDenyRead: false,
    requiresReadDeny: hasDenyRead && request.config.failIfUnavailable,
    effectiveRequest: request,
  }
}

function createIsolatedScratchDir(platform: NodeJS.Platform = process.platform): string {
  const base = platform === 'darwin' && existsSync('/private/tmp') ? '/private/tmp' : tmpdir()
  const created = mkdtempSync(join(base, 'fluxagent-sbx-'))
  try {
    chmodSync(created, 0o700)
  } catch {
    // Best-effort mode tightening
  }
  return safeRealpath(created, platform)
}

function cleanupEmptyMountStubDirs(stubPaths: readonly string[]): void {
  const sorted = [...stubPaths].sort((a, b) => b.length - a.length)
  for (const stubPath of sorted) {
    try {
      if (!existsSync(stubPath)) continue
      const st = lstatSync(stubPath)
      if (!st.isSymbolicLink() && st.isDirectory()) {
        const entries = readdirSync(stubPath)
        if (entries.length === 0) {
          rmdirSync(stubPath)
        }
      }
    } catch {
      // Ignore cleanup race
    }
  }
}

export function scrubProtectedDotfileViolations(
  plan: ProtectedDotfileGuardPlan,
  backend: PlatformSandboxBackendId,
  commandLabel?: string,
): PlatformSandboxViolation[] {
  const violations: PlatformSandboxViolation[] = []
  for (const target of plan.nonExistentTargets) {
    let created = false
    try {
      lstatSync(target)
      created = true
    } catch {
      created = false
    }
    if (!created) continue
    try {
      rmSync(target, { recursive: true, force: true })
    } catch {
      // Best-effort removal
    }
    violations.push({
      timestamp: Date.now(),
      backend,
      kind: 'filesystem-write',
      operation: 'protected-path-scrubbed',
      target,
      ...(commandLabel ? { command: commandLabel } : {}),
      raw: `Scrubbed newly created protected file/directory "${target}" after sandboxed execution`,
    })
  }

  // Remove any newly planted entries inside pre-existing watched protected directories (.git/hooks, .fluxagent)
  for (const watched of plan.watchedDirectories ?? []) {
    try {
      const entries = readdirSync(watched.dirPath)
      for (const name of entries) {
        if (name === 'runtime-logs' || name === 'web-sources') continue
        if (watched.preExistingEntries.has(name)) continue
        const plantedPath = join(watched.dirPath, name)
        try {
          rmSync(plantedPath, { recursive: true, force: true })
        } catch {
          // Best-effort removal
        }
        violations.push({
          timestamp: Date.now(),
          backend,
          kind: 'filesystem-write',
          operation: 'protected-path-scrubbed',
          target: plantedPath,
          ...(commandLabel ? { command: commandLabel } : {}),
          raw: `Scrubbed newly planted protected entry "${plantedPath}" after sandboxed execution`,
        })
      }
    } catch {
      // Directory may have been removed; existingFileSnapshots below will restore snapshotted files.
    }
  }

  // Restore any modified, deleted, or symlink-replaced pre-existing protected files (.git/config, .git/hooks/*, .fluxagent/*)
  for (const snap of plan.existingFileSnapshots ?? []) {
    let needsRestore = false
    try {
      const st = lstatSync(snap.path)
      if (st.isSymbolicLink() || !st.isFile() || st.size !== snap.content.length) {
        needsRestore = true
      } else {
        const currentBytes = readFileSync(snap.path)
        if (!currentBytes.equals(snap.content) || ((st.mode & 0o777) !== (snap.mode & 0o777))) {
          needsRestore = true
        }
      }
    } catch {
      needsRestore = true
    }
    if (!needsRestore) continue

    try {
      rmSync(snap.path, { recursive: true, force: true })
      mkdirSync(dirname(snap.path), { recursive: true })
      writeFileSync(snap.path, snap.content, { mode: snap.mode & 0o777 })
      try {
        chmodSync(snap.path, snap.mode & 0o777)
      } catch {}
    } catch {
      // Best-effort restoration
    }
    violations.push({
      timestamp: Date.now(),
      backend,
      kind: 'filesystem-write',
      operation: 'protected-path-restored',
      target: snap.path,
      ...(commandLabel ? { command: commandLabel } : {}),
      raw: `Restored modified protected file "${snap.path}" to pre-execution snapshot`,
    })
  }

  return violations
}

function scrubBareGitEscapeMarkers(
  plan: BareGitScrubPlan,
  backend: PlatformSandboxBackendId,
  commandLabel?: string,
): PlatformSandboxViolation[] {
  const violations: PlatformSandboxViolation[] = []
  for (const entry of plan.nonGitRoots) {
    // If a normal `.git` directory was intentionally initialized, skip bare-git scrubbing
    if (existsSync(join(entry.root, '.git'))) continue
    for (const marker of BARE_GIT_ESCAPE_MARKERS) {
      if (entry.preExistingMarkers.has(marker)) continue
      const target = join(entry.root, marker)
      if (!existsSync(target)) continue
      try {
        rmSync(target, { recursive: true, force: true })
        violations.push({
          timestamp: Date.now(),
          backend,
          kind: 'filesystem-write',
          operation: 'bare-git-escape-scrubbed',
          target,
          ...(commandLabel ? { command: commandLabel } : {}),
          raw: `Scrubbed newly created bare-git marker "${marker}" in non-git root ${entry.root}`,
        })
      } catch {
        // Ignore
      }
    }
  }
  return violations
}

export interface PreparedProxyContext {
  httpPort: number
  socksPort: number
  env: Record<string, string>
  httpSocketPath?: string
  socksSocketPath?: string
  scratchDir?: string
  captureBlockedCursor?: () => number
  collectBlockedViolations?: (
    sinceCursor: number,
    backend: PlatformSandboxBackendId,
    commandLabel?: string,
  ) => PlatformSandboxViolation[]
  dispose?: () => Promise<void>
}

export interface SandboxManagerOptions {
  platform?: NodeJS.Platform
  statusResolver?: (workspaceRoot?: string) => PlatformSandboxStatus
  linuxBwrapProbe?: (disallowedRoots: readonly string[]) => LinuxSandboxAvailability
  linuxLandlockProbe?: () => LinuxLandlockSupport
  windowsSandboxProbe?: () => WindowsSandboxSupport
}

function mapBlockedProxyEntriesToViolations(
  proxy: SandboxNetworkProxy,
  sinceCursor: number,
  backend: PlatformSandboxBackendId,
  commandLabel?: string,
): PlatformSandboxViolation[] {
  const entries = proxy.getBlockedRequests(sinceCursor)
  const seenHosts = new Set<string>()
  const out: PlatformSandboxViolation[] = []
  for (const entry of entries) {
    const key = `${entry.host}`
    if (seenHosts.has(key)) continue
    seenHosts.add(key)
    out.push({
      timestamp: entry.timestamp,
      backend,
      kind: 'network',
      operation: 'proxy-connect',
      target: entry.host,
      ...(commandLabel ? { command: commandLabel } : {}),
      raw: entry.reason,
    })
  }
  return out
}

function backendToPlatform(backend: PlatformSandboxBackendId): NodeJS.Platform {
  if (backend === 'linux-bwrap' || backend === 'linux-landlock') return 'linux'
  if (backend === 'windows-appcontainer' || backend === 'windows-restricted') return 'win32'
  if (backend === 'macos-seatbelt') return 'darwin'
  return process.platform
}

export class SandboxManager {
  private readonly activeProxies = new Set<SandboxNetworkProxy>()
  private readonly recentViolations: PlatformSandboxViolation[] = []

  constructor(private readonly options: SandboxManagerOptions = {}) {}

  getStatus(workspaceRoot?: string): PlatformSandboxStatus {
    if (this.options.statusResolver) {
      return this.options.statusResolver(workspaceRoot)
    }
    return detectSandboxRuntimeStatus(
      this.options.platform ?? process.platform,
      workspaceRoot ? [workspaceRoot] : [],
      {
        linuxBwrapProbe: this.options.linuxBwrapProbe,
        linuxLandlockProbe: this.options.linuxLandlockProbe,
        windowsSandboxProbe: this.options.windowsSandboxProbe,
      },
    )
  }

  getRecentViolations(): PlatformSandboxViolation[] {
    return [...this.recentViolations]
  }

  private pushViolations(items: readonly PlatformSandboxViolation[]): void {
    for (const item of items) {
      this.recentViolations.push(item)
      if (this.recentViolations.length > 200) {
        this.recentViolations.shift()
      }
    }
  }

  private async startPerInvocationTcpProxy(
    config: PlatformSandboxConfig,
    backend: PlatformSandboxBackendId,
  ): Promise<PreparedProxyContext> {
    const proxy = new SandboxNetworkProxy({
      allowedDomains: config.network.allowedDomains,
      deniedDomains: config.network.deniedDomains,
      allowLocalBinding: config.network.allowLocalBinding,
      backend,
      immutablePolicy: true,
    })
    const ports = await proxy.start()
    this.activeProxies.add(proxy)
    const targetPlatform = backendToPlatform(backend)
    let disposed = false
    return {
      httpPort: ports.httpPort,
      socksPort: ports.socksPort,
      env: proxy.buildProxyEnvironment({ platform: targetPlatform }),
      captureBlockedCursor: () => proxy.getBlockedRequestCursor(),
      collectBlockedViolations: (sinceCursor, activeBackend, commandLabel) =>
        mapBlockedProxyEntriesToViolations(proxy, sinceCursor, activeBackend, commandLabel),
      dispose: async () => {
        if (disposed) return
        disposed = true
        this.activeProxies.delete(proxy)
        await proxy.stop()
      },
    }
  }

  private async startLinuxUdsProxy(
    config: PlatformSandboxConfig,
    scratchDir: string,
  ): Promise<PreparedProxyContext> {
    const unixSocketsDir = join(scratchDir, 'proxy')
    const udsProxy = new SandboxNetworkProxy({
      allowedDomains: config.network.allowedDomains,
      deniedDomains: config.network.deniedDomains,
      allowLocalBinding: config.network.allowLocalBinding,
      backend: 'linux-bwrap',
      unixSocketsDir,
      listenTcp: false,
      immutablePolicy: true,
    })
    const started = await udsProxy.start()
    this.activeProxies.add(udsProxy)
    const innerHttpPort = DEFAULT_INNER_HTTP_PROXY_PORT
    const innerSocksPort = DEFAULT_INNER_SOCKS_PROXY_PORT
    let disposed = false
    return {
      httpPort: innerHttpPort,
      socksPort: innerSocksPort,
      httpSocketPath: started.httpSocketPath,
      socksSocketPath: started.socksSocketPath,
      scratchDir,
      env: udsProxy.buildProxyEnvironment({
        httpPort: innerHttpPort,
        socksPort: innerSocksPort,
        platform: 'linux',
      }),
      captureBlockedCursor: () => udsProxy.getBlockedRequestCursor(),
      collectBlockedViolations: (sinceCursor, activeBackend, commandLabel) =>
        mapBlockedProxyEntriesToViolations(udsProxy, sinceCursor, activeBackend, commandLabel),
      dispose: async () => {
        if (disposed) return
        disposed = true
        this.activeProxies.delete(udsProxy)
        await udsProxy.stop()
      },
    }
  }

  private buildUnsandboxedInvocation(
    request: SandboxWrapRequest,
    plan: Extract<EffectiveSandboxPlan, { kind: 'unsandboxed' }>,
  ): PreparedSandboxInvocation {
    const env = buildSanitizedChildEnv({
      overrides: request.env,
      scrubVcsTokens: false,
      allowDangerousOverrides: plan.allowDangerousOverrides,
    })
    return {
      executable: request.executable,
      args: [...request.args],
      cwd: request.cwd,
      env,
      sandboxed: false,
      backend: 'none',
      finalize: async (): Promise<PlatformSandboxReceipt> => ({
        sandboxed: false,
        backend: 'none',
        profile: plan.profile,
        networkMode: 'open',
        writableRoots: [],
        deniedWritePaths: [],
        deniedReadPaths: [],
      }),
    }
  }

  async prepareInvocation(request: SandboxWrapRequest): Promise<PreparedSandboxInvocation> {
    const plan = resolveEffectiveSandboxPlan(request)
    if (plan.kind === 'error') {
      throw plan.errorType === 'policy-violation'
        ? new SandboxPolicyViolationError(plan.message)
        : new SandboxUnavailableError(plan.message)
    }
    if (plan.kind === 'unsandboxed') {
      return this.buildUnsandboxedInvocation(request, plan)
    }

    const status = this.getStatus(request.workspaceRoot)
    let proxyInfo: PreparedProxyContext | undefined

    if (status.available && plan.effectiveNetworkMode === 'allowlist') {
      const canEnforceReadDeny = !plan.requiresReadDeny || status.capabilities.filesystemReadDeny
      if (canEnforceReadDeny) {
        if (
          status.backend === 'macos-seatbelt'
          || status.backend === 'windows-appcontainer'
          || status.backend === 'windows-restricted'
        ) {
          proxyInfo = await this.startPerInvocationTcpProxy(request.config, status.backend)
        } else if (status.backend === 'linux-landlock') {
          if (status.capabilities.networkIsolation && status.capabilities.proxyDomainFiltering) {
            proxyInfo = await this.startPerInvocationTcpProxy(request.config, 'linux-landlock')
          } else if (request.config.failIfUnavailable) {
            throw new SandboxUnavailableError(
              'Linux Landlock network allowlist mode requires Landlock ABI v4+ (Linux 6.7+), which is unavailable on this host.',
            )
          }
        } else if (status.backend === 'linux-bwrap') {
          if (status.capabilities.proxyDomainFiltering) {
            const scratchDir = createIsolatedScratchDir('linux')
            try {
              proxyInfo = await this.startLinuxUdsProxy(request.config, scratchDir)
            } catch (error) {
              try { rmSync(scratchDir, { recursive: true, force: true }) } catch {}
              throw error
            }
          } else if (request.config.failIfUnavailable) {
            throw new SandboxUnavailableError(
              'Linux sandbox network allowlist mode requires both bubblewrap (bwrap) and socat, which is unavailable on this host.',
            )
          }
        }
      }
    }

    try {
      return this.prepareInvocationSyncWithPlan(plan, status, proxyInfo)
    } catch (error) {
      if (proxyInfo?.dispose) {
        await proxyInfo.dispose()
      }
      if (proxyInfo?.scratchDir) {
        try { rmSync(proxyInfo.scratchDir, { recursive: true, force: true }) } catch {}
      }
      throw error
    }
  }

  prepareInvocationSync(
    request: SandboxWrapRequest,
    prewarmedProxy?: PreparedProxyContext,
  ): PreparedSandboxInvocation {
    const plan = resolveEffectiveSandboxPlan(request)
    if (plan.kind === 'error') {
      throw plan.errorType === 'policy-violation'
        ? new SandboxPolicyViolationError(plan.message)
        : new SandboxUnavailableError(plan.message)
    }
    if (plan.kind === 'unsandboxed') {
      return this.buildUnsandboxedInvocation(request, plan)
    }

    const status = this.getStatus(request.workspaceRoot)
    return this.prepareInvocationSyncWithPlan(plan, status, prewarmedProxy)
  }

  private prepareInvocationSyncWithPlan(
    plan: Extract<EffectiveSandboxPlan, { kind: 'sandboxed' }>,
    status: PlatformSandboxStatus,
    proxyInfo?: PreparedProxyContext,
  ): PreparedSandboxInvocation {
    const request = plan.effectiveRequest

    if (!status.available) {
      if (plan.requiresReadDeny) {
        throw new SandboxUnavailableError(
          'Cannot enforce sandbox.filesystem.denyRead restrictions because OS read-deny sandboxing is unavailable on this host.',
        )
      }
      if (request.config.failIfUnavailable || plan.profile !== 'danger-full-access') {
        throw new SandboxUnavailableError(
          status.reason || `OS-level sandboxing is required for "${plan.profile}" profile, but no supported kernel sandbox is available.`,
        )
      }
      return this.buildUnsandboxedInvocation(request, {
        kind: 'unsandboxed',
        profile: plan.profile,
        allowDangerousOverrides: Boolean(request.allowApprovedEnvOverrides),
      })
    }

    if (plan.requiresReadDeny && !status.capabilities.filesystemReadDeny) {
      throw new SandboxUnavailableError(
        `Cannot enforce sandbox.filesystem.denyRead restrictions because backend "${status.backend}" does not support kernel read-deny.`,
      )
    }

    if (
      status.backend === 'linux-bwrap'
      && plan.effectiveNetworkMode === 'allowlist'
      && !status.capabilities.proxyDomainFiltering
      && request.config.failIfUnavailable
    ) {
      throw new SandboxUnavailableError(
        'Linux sandbox network allowlist mode requires both bubblewrap (bwrap) and socat, which is unavailable on this host.',
      )
    }

    if (
      status.backend === 'linux-landlock'
      && plan.effectiveNetworkMode === 'allowlist'
      && (!status.capabilities.networkIsolation || !status.capabilities.proxyDomainFiltering)
      && request.config.failIfUnavailable
    ) {
      throw new SandboxUnavailableError(
        'Linux Landlock network allowlist mode requires Landlock ABI v4+ (Linux 6.7+), which is unavailable on this host.',
      )
    }

    // Fail closed for sync callers requesting allowlist without a pre-started proxy:
    // drop to `isolated` instead of running with an unconfigured allowlist.
    const effectiveNetworkMode: PlatformSandboxNetworkMode =
      plan.effectiveNetworkMode === 'allowlist' && !proxyInfo
        ? 'isolated'
        : plan.effectiveNetworkMode

    const backendPlatform = backendToPlatform(status.backend)
    const scratchDir = proxyInfo?.scratchDir ?? createIsolatedScratchDir(backendPlatform)
    const sessionTag = `FLUXSBX_${randomBytes(6).toString('hex')}`
    const effectiveConfig: PlatformSandboxConfig = {
      ...request.config,
      network: {
        ...request.config.network,
        mode: effectiveNetworkMode,
      },
    }

    const bareGitPlan = request.profile === 'workspace-write'
      ? prepareBareGitScrubPlan([request.workspaceRoot, request.cwd], backendPlatform)
      : { nonGitRoots: [] }

    const proxyBlockedCursor = proxyInfo?.captureBlockedCursor?.() ?? 0
    const scrubVcsTokens = request.profile === 'read-only' || effectiveNetworkMode === 'isolated'

    // Sanitize baseEnv + caller overrides FIRST (preserving dangerous overrides ONLY when explicitly approved),
    // then layer trusted sandbox proxy & scratch variables so GIT_SSH_COMMAND from proxy is never stripped.
    const childEnv = buildSanitizedChildEnv({
      overrides: request.env,
      scrubVcsTokens,
      allowDangerousOverrides: Boolean(request.allowApprovedEnvOverrides),
      platform: backendPlatform,
    })

    if (proxyInfo) {
      for (const [key, value] of Object.entries(proxyInfo.env)) {
        if (key === 'GIT_SSH_COMMAND' && childEnv.GIT_SSH_COMMAND) {
          continue
        }
        childEnv[key] = value
      }
    }

    childEnv.FLUXAGENT_SANDBOX = '1'
    childEnv.FLUXAGENT_SANDBOX_BACKEND = status.backend
    childEnv.FLUXAGENT_SANDBOX_PROFILE = request.profile
    childEnv.TMPDIR = scratchDir
    childEnv.TMP = scratchDir
    childEnv.TEMP = scratchDir
    childEnv.TMPPREFIX = join(scratchDir, 'zsh')
    childEnv.GIT_EDITOR = 'true'

    if (status.backend === 'macos-seatbelt') {
      try {
        const compiled = compileMacosSeatbeltPolicy({
          sessionTag,
          profile: request.profile,
          workspaceRoot: request.workspaceRoot,
          scratchDir,
          config: effectiveConfig,
          proxyPorts: proxyInfo ? { httpPort: proxyInfo.httpPort, socksPort: proxyInfo.socksPort } : undefined,
          resourceLimits: request.resourceLimits,
        })
        for (const [key, value] of Object.entries(compiled.extraEnv)) {
          childEnv[key] = value
        }
        const wrappedArgs = compiled.buildCommandArgs(request.executable, request.args)
        return {
          executable: compiled.executable,
          args: wrappedArgs,
          cwd: request.cwd,
          env: childEnv,
          sandboxed: true,
          backend: 'macos-seatbelt',
          sessionTag,
          finalize: async outcome => {
            let proxyViolations: PlatformSandboxViolation[] = []
            try {
              proxyViolations = proxyInfo?.collectBlockedViolations
                ? proxyInfo.collectBlockedViolations(proxyBlockedCursor, 'macos-seatbelt', request.commandLabel)
                : []
            } finally {
              if (proxyInfo?.dispose) {
                await proxyInfo.dispose()
              }
              try {
                rmSync(scratchDir, { recursive: true, force: true })
              } catch {}
            }
            const scrubViolations = scrubBareGitEscapeMarkers(bareGitPlan, 'macos-seatbelt', request.commandLabel)
            const seatbeltViolations = shouldQueryMacosSeatbeltLog(
              outcome.exitCode,
              outcome.exitSignal,
              outcome.stderr,
              outcome.stdout,
              proxyViolations,
            )
              ? await queryMacosSeatbeltViolations(sessionTag, request.commandLabel, DEFAULT_SEATBELT_LOG_TIMEOUT_MS)
              : []
            const merged = [...proxyViolations, ...seatbeltViolations, ...scrubViolations]
            const analysis = analyzeOutputForSandboxDenial({
              backend: 'macos-seatbelt',
              exitCode: outcome.exitCode,
              exitSignal: outcome.exitSignal,
              stdout: outcome.stdout,
              stderr: outcome.stderr,
              commandLabel: request.commandLabel,
              existingViolations: merged,
              deniedWritePaths: compiled.deniedWritePaths,
              deniedReadPaths: compiled.deniedReadPaths,
            })
            const allViolations = [...merged, ...analysis.synthesizedViolations]
            if (allViolations.length > 0) {
              this.pushViolations(allViolations)
            }
            return {
              sandboxed: true,
              backend: 'macos-seatbelt',
              profile: request.profile,
              networkMode: effectiveNetworkMode,
              writableRoots: compiled.writableRoots,
              deniedWritePaths: compiled.deniedWritePaths,
              deniedReadPaths: compiled.deniedReadPaths,
              ...(proxyInfo ? { proxy: { httpPort: proxyInfo.httpPort, socksPort: proxyInfo.socksPort } } : {}),
              likelySandboxDenied: analysis.likelySandboxDenied || proxyViolations.length > 0 || scrubViolations.length > 0,
              ...(allViolations.length > 0 ? { violations: allViolations } : {}),
            }
          },
        }
      } catch (error) {
        try {
          rmSync(scratchDir, { recursive: true, force: true })
        } catch {}
        throw error
      }
    }

    if (status.backend === 'linux-bwrap') {
      try {
        const probe = this.options.linuxBwrapProbe
          ? this.options.linuxBwrapProbe([request.workspaceRoot])
          : detectLinuxBwrapAvailability([request.workspaceRoot])
        if (!probe.available || !probe.bwrapPath) {
          throw new SandboxUnavailableError(probe.reason || 'Linux bwrap executable unavailable')
        }

        let seccompBpfPath: string | undefined
        if (isSeccompArchSupported(process.arch)) {
          const bpfBytecode = compileSeccompBpf({
            arch: process.arch,
            blockVsock: effectiveNetworkMode !== 'open',
          })
          seccompBpfPath = join(scratchDir, 'seccomp.bpf')
          writeFileSync(seccompBpfPath, bpfBytecode, { mode: 0o400 })
        }

        const compiled = compileLinuxBwrapInvocation({
          bwrapPath: probe.bwrapPath,
          socatPath: probe.socatPath,
          profile: request.profile,
          workspaceRoot: request.workspaceRoot,
          cwd: request.cwd,
          scratchDir,
          config: effectiveConfig,
          seccompBpfPath,
          resourceLimits: request.resourceLimits,
          proxyUnixSockets: proxyInfo?.httpSocketPath
            ? {
                httpSocketPath: proxyInfo.httpSocketPath,
                socksSocketPath: proxyInfo.socksSocketPath,
                innerHttpPort: proxyInfo.httpPort,
                innerSocksPort: proxyInfo.socksPort,
              }
            : undefined,
        })
        for (const [key, value] of Object.entries(compiled.extraEnv)) {
          childEnv[key] = value
        }
        const wrappedArgs = compiled.buildCommandArgs(request.executable, request.args)
        return {
          executable: compiled.executable,
          args: wrappedArgs,
          cwd: request.cwd,
          env: childEnv,
          sandboxed: true,
          backend: 'linux-bwrap',
          sessionTag,
          cleanupEmptyMountStubs: [...compiled.cleanupEmptyMountStubs],
          finalize: async outcome => {
            let proxyViolations: PlatformSandboxViolation[] = []
            try {
              proxyViolations = proxyInfo?.collectBlockedViolations
                ? proxyInfo.collectBlockedViolations(proxyBlockedCursor, 'linux-bwrap', request.commandLabel)
                : []
            } finally {
              if (proxyInfo?.dispose) {
                await proxyInfo.dispose()
              }
              try {
                rmSync(scratchDir, { recursive: true, force: true })
              } catch {}
            }
            cleanupEmptyMountStubDirs(compiled.cleanupEmptyMountStubs)
            const dotfileViolations = scrubProtectedDotfileViolations(
              compiled.dotfileGuardPlan,
              'linux-bwrap',
              request.commandLabel,
            )
            const scrubViolations = scrubBareGitEscapeMarkers(bareGitPlan, 'linux-bwrap', request.commandLabel)
            const merged = [...proxyViolations, ...dotfileViolations, ...scrubViolations]
            const analysis = analyzeOutputForSandboxDenial({
              backend: 'linux-bwrap',
              exitCode: outcome.exitCode,
              exitSignal: outcome.exitSignal,
              stdout: outcome.stdout,
              stderr: outcome.stderr,
              commandLabel: request.commandLabel,
              existingViolations: merged,
              deniedWritePaths: compiled.deniedWritePaths,
              deniedReadPaths: compiled.deniedReadPaths,
            })
            const allViolations = [...merged, ...analysis.synthesizedViolations]
            if (allViolations.length > 0) {
              this.pushViolations(allViolations)
            }
            return {
              sandboxed: true,
              backend: 'linux-bwrap',
              profile: request.profile,
              networkMode: effectiveNetworkMode,
              writableRoots: compiled.writableRoots,
              deniedWritePaths: compiled.deniedWritePaths,
              deniedReadPaths: compiled.deniedReadPaths,
              ...(proxyInfo ? { proxy: { httpPort: proxyInfo.httpPort, socksPort: proxyInfo.socksPort } } : {}),
              likelySandboxDenied:
                analysis.likelySandboxDenied
                || proxyViolations.length > 0
                || dotfileViolations.length > 0
                || scrubViolations.length > 0,
              ...(allViolations.length > 0 ? { violations: allViolations } : {}),
            }
          },
        }
      } catch (error) {
        try {
          rmSync(scratchDir, { recursive: true, force: true })
        } catch {}
        throw error
      }
    }

    if (status.backend === 'linux-landlock') {
      try {
        const probe = this.options.linuxLandlockProbe
          ? this.options.linuxLandlockProbe()
          : detectLinuxLandlockSupport({ platform: 'linux' })
        if (!probe.available || !probe.helperPath) {
          throw new SandboxUnavailableError(probe.reason || 'Linux Landlock helper binary unavailable')
        }

        const compiled = prepareLinuxLandlockSandbox({
          helperPath: probe.helperPath,
          abiVersion: probe.abiVersion,
          profile: request.profile,
          workspaceRoot: request.workspaceRoot,
          cwd: request.cwd,
          scratchDir,
          config: effectiveConfig,
          proxyPorts: proxyInfo && probe.abiVersion >= 4
            ? { httpPort: proxyInfo.httpPort, socksPort: proxyInfo.socksPort }
            : undefined,
          resourceLimits: request.resourceLimits,
        })
        for (const [key, value] of Object.entries(compiled.extraEnv)) {
          childEnv[key] = value
        }

        const canonicalScratch = safeRealpath(scratchDir, 'linux')
        const userWriteRoots = compiled.writableRoots.filter(r => r !== canonicalScratch)
        const carveouts = computeProtectedWriteCarveouts(userWriteRoots, effectiveConfig.filesystem.denyWrite, {
          allowGitConfig: effectiveConfig.filesystem.allowGitConfig,
          platform: 'linux',
        })
        const dotfileGuardPlan = prepareProtectedDotfileGuardPlan(carveouts, [], {
          snapshotExisting: !status.capabilities.protectedSubpathCarveouts,
          writableRoots: userWriteRoots,
          allowGitConfig: effectiveConfig.filesystem.allowGitConfig,
        })
        const deniedWritePaths = [...new Set(carveouts.map(c => c.resolvedPath))]
        const deniedReadPaths = [
          ...new Set([
            ...computeDefaultDenyReadPaths('linux'),
            ...effectiveConfig.filesystem.denyRead,
          ]),
        ]

        const wrappedArgs = compiled.buildCommandArgs(request.executable, request.args)
        return {
          executable: compiled.executable,
          args: wrappedArgs,
          cwd: request.cwd,
          env: childEnv,
          sandboxed: true,
          backend: 'linux-landlock',
          sessionTag,
          finalize: async outcome => {
            let proxyViolations: PlatformSandboxViolation[] = []
            try {
              proxyViolations = proxyInfo?.collectBlockedViolations
                ? proxyInfo.collectBlockedViolations(proxyBlockedCursor, 'linux-landlock', request.commandLabel)
                : []
            } finally {
              if (proxyInfo?.dispose) {
                await proxyInfo.dispose()
              }
              try {
                rmSync(scratchDir, { recursive: true, force: true })
              } catch {}
            }
            const dotfileViolations = scrubProtectedDotfileViolations(
              dotfileGuardPlan,
              'linux-landlock',
              request.commandLabel,
            )
            const scrubViolations = scrubBareGitEscapeMarkers(bareGitPlan, 'linux-landlock', request.commandLabel)
            const merged = [...proxyViolations, ...dotfileViolations, ...scrubViolations]
            const analysis = analyzeOutputForSandboxDenial({
              backend: 'linux-landlock',
              exitCode: outcome.exitCode,
              exitSignal: outcome.exitSignal,
              stdout: outcome.stdout,
              stderr: outcome.stderr,
              commandLabel: request.commandLabel,
              existingViolations: merged,
              deniedWritePaths,
              deniedReadPaths,
            })
            const allViolations = [...merged, ...analysis.synthesizedViolations]
            if (allViolations.length > 0) {
              this.pushViolations(allViolations)
            }
            return {
              sandboxed: true,
              backend: 'linux-landlock',
              profile: request.profile,
              networkMode: effectiveNetworkMode,
              writableRoots: compiled.writableRoots,
              deniedWritePaths,
              deniedReadPaths,
              ...(proxyInfo ? { proxy: { httpPort: proxyInfo.httpPort, socksPort: proxyInfo.socksPort } } : {}),
              likelySandboxDenied:
                analysis.likelySandboxDenied
                || proxyViolations.length > 0
                || dotfileViolations.length > 0
                || scrubViolations.length > 0,
              ...(allViolations.length > 0 ? { violations: allViolations } : {}),
            }
          },
        }
      } catch (error) {
        try {
          rmSync(scratchDir, { recursive: true, force: true })
        } catch {}
        throw error
      }
    }

    if (status.backend === 'windows-appcontainer' || status.backend === 'windows-restricted') {
      try {
        const support = this.options.windowsSandboxProbe
          ? this.options.windowsSandboxProbe()
          : detectWindowsSandboxSupport({ platform: 'win32' })
        if (!support.available) {
          throw new SandboxUnavailableError(support.reason || 'Windows native sandbox is unavailable')
        }

        const compiled = prepareWindowsSandbox({
          support,
          profile: request.profile,
          workspaceRoot: request.workspaceRoot,
          cwd: request.cwd,
          scratchDir,
          config: effectiveConfig,
          preferredMode: status.backend === 'windows-appcontainer' ? 'appcontainer' : 'restricted',
          resourceLimits: request.resourceLimits,
        })

        for (const [key, value] of Object.entries(compiled.extraEnv)) {
          childEnv[key] = value
        }

        const wrapped = compiled.wrapExecutableAndArgs(request.executable, request.args)
        const activeBackend = compiled.backend
        return {
          executable: wrapped.executable,
          args: wrapped.args,
          cwd: request.cwd,
          env: childEnv,
          sandboxed: true,
          backend: activeBackend,
          sessionTag,
          finalize: async outcome => {
            let proxyViolations: PlatformSandboxViolation[] = []
            try {
              proxyViolations = proxyInfo?.collectBlockedViolations
                ? proxyInfo.collectBlockedViolations(proxyBlockedCursor, activeBackend, request.commandLabel)
                : []
            } finally {
              if (proxyInfo?.dispose) {
                await proxyInfo.dispose()
              }
              try {
                rmSync(scratchDir, { recursive: true, force: true })
              } catch {}
            }
            const dotfileViolations = scrubProtectedDotfileViolations(
              compiled.dotfileGuardPlan,
              activeBackend,
              request.commandLabel,
            )
            const scrubViolations = scrubBareGitEscapeMarkers(bareGitPlan, activeBackend, request.commandLabel)
            const merged = [...proxyViolations, ...dotfileViolations, ...scrubViolations]
            const analysis = analyzeOutputForSandboxDenial({
              backend: activeBackend,
              exitCode: outcome.exitCode,
              exitSignal: outcome.exitSignal,
              stdout: outcome.stdout,
              stderr: outcome.stderr,
              commandLabel: request.commandLabel,
              existingViolations: merged,
              deniedWritePaths: compiled.deniedWritePaths,
              deniedReadPaths: compiled.deniedReadPaths,
            })
            const allViolations = [...merged, ...analysis.synthesizedViolations]
            if (allViolations.length > 0) {
              this.pushViolations(allViolations)
            }
            return {
              sandboxed: true,
              backend: activeBackend,
              profile: request.profile,
              networkMode: effectiveNetworkMode,
              writableRoots: compiled.writableRoots,
              deniedWritePaths: compiled.deniedWritePaths,
              deniedReadPaths: compiled.deniedReadPaths,
              ...(proxyInfo ? { proxy: { httpPort: proxyInfo.httpPort, socksPort: proxyInfo.socksPort } } : {}),
              likelySandboxDenied:
                analysis.likelySandboxDenied
                || proxyViolations.length > 0
                || dotfileViolations.length > 0
                || scrubViolations.length > 0,
              ...(allViolations.length > 0 ? { violations: allViolations } : {}),
            }
          },
        }
      } catch (error) {
        try {
          rmSync(scratchDir, { recursive: true, force: true })
        } catch {}
        throw error
      }
    }

    try {
      rmSync(scratchDir, { recursive: true, force: true })
    } catch {}
    throw new SandboxUnavailableError(`Unsupported sandbox backend: ${status.backend}`)
  }

  async dispose(): Promise<void> {
    const tasks: Promise<void>[] = []
    for (const activeProxy of [...this.activeProxies]) {
      this.activeProxies.delete(activeProxy)
      tasks.push(activeProxy.stop())
    }
    await Promise.allSettled(tasks)
  }

  async shutdown(): Promise<void> {
    await this.dispose()
  }
}
