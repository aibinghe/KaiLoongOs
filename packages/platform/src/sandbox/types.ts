export type PlatformCapabilityProfile = 'read-only' | 'workspace-write' | 'danger-full-access'

export type PlatformSandboxBackendId =
  | 'macos-seatbelt'
  | 'linux-bwrap'
  | 'linux-landlock'
  | 'windows-appcontainer'
  | 'windows-restricted'
  | 'none'

export interface SandboxResourceLimits {
  /** Maximum concurrent processes/threads permitted inside the sandbox (fork-bomb cap). */
  maxProcesses?: number
  /** Maximum single file size in bytes (RLIMIT_FSIZE / ulimit -f). */
  maxFileSizeBytes?: number
  /** Maximum memory budget in bytes (Windows Job Object memory cap / Linux rlimit). */
  maxMemoryBytes?: number
}

export const DEFAULT_SANDBOX_RESOURCE_LIMITS: Readonly<Required<SandboxResourceLimits>> = {
  maxProcesses: 256,
  maxFileSizeBytes: 512 * 1024 * 1024, // 512 MiB
  maxMemoryBytes: 4 * 1024 * 1024 * 1024, // 4 GiB
} as const

export type PlatformSandboxNetworkMode = 'isolated' | 'allowlist' | 'open'

export interface PlatformSandboxFilesystemConfig {
  writableRoots: string[]
  denyWrite: string[]
  denyRead: string[]
  allowRead: string[]
  allowGitConfig: boolean
}

export interface PlatformSandboxNetworkConfig {
  mode: PlatformSandboxNetworkMode
  allowedDomains: string[]
  deniedDomains: string[]
  allowLocalBinding: boolean
  allowUnixSockets: string[]
}

export interface PlatformSandboxConfig {
  enabled: boolean
  failIfUnavailable: boolean
  autoAllowSandboxedCommands: boolean
  allowUnsandboxedCommands: boolean
  excludedCommands: string[]
  filesystem: PlatformSandboxFilesystemConfig
  network: PlatformSandboxNetworkConfig
}

export type PlatformSandboxViolationKind =
  | 'filesystem-read'
  | 'filesystem-write'
  | 'network'
  | 'process'
  | 'ipc'
  | 'syscall'

export interface PlatformSandboxViolation {
  timestamp: number
  backend: PlatformSandboxBackendId
  kind: PlatformSandboxViolationKind
  operation: string
  target?: string
  command?: string
  raw?: string
}

export interface PlatformSandboxReceipt {
  sandboxed: boolean
  backend: PlatformSandboxBackendId
  profile: PlatformCapabilityProfile
  networkMode: PlatformSandboxNetworkMode
  writableRoots: string[]
  deniedWritePaths: string[]
  deniedReadPaths: string[]
  proxy?: {
    httpPort: number
    socksPort?: number
  }
  likelySandboxDenied?: boolean
  violations?: PlatformSandboxViolation[]
}

export interface PlatformSandboxStatus {
  available: boolean
  backend: PlatformSandboxBackendId
  platform: string
  reason?: string
  capabilities: {
    filesystemReadDeny: boolean
    filesystemWriteAllowlist: boolean
    protectedSubpathCarveouts: boolean
    networkIsolation: boolean
    proxyDomainFiltering: boolean
    violationTelemetry: boolean
  }
}

export interface SandboxWrapRequest {
  executable: string
  args: string[]
  cwd: string
  workspaceRoot: string
  profile: PlatformCapabilityProfile
  config: PlatformSandboxConfig
  env?: Record<string, string | undefined>
  commandLabel?: string
  /** Force unsandboxed host execution when explicitly approved and permitted by policy. */
  unsandboxed?: boolean
  /** Permit explicit user-approved dangerous env overrides (e.g. PATH, PYTHONPATH) through env scrubbing. */
  allowApprovedEnvOverrides?: boolean
  /** Optional OS-level resource limits (fork-bomb cap, file size cap, memory cap). */
  resourceLimits?: SandboxResourceLimits
}

export type SandboxInvocationRequest = SandboxWrapRequest

export interface PreparedSandboxInvocation {
  executable: string
  args: string[]
  cwd: string
  env: NodeJS.ProcessEnv
  sandboxed: boolean
  backend: PlatformSandboxBackendId
  sessionTag?: string
  /** Empty mountpoint stub directories created for Linux bwrap read-only tmpfs masks, removed in finalize(). */
  cleanupEmptyMountStubs?: string[]
  finalize(outcome: {
    exitCode: number | null
    exitSignal?: string | null
    stdout?: string
    stderr?: string
  }): Promise<PlatformSandboxReceipt>
}
