import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import type {
  PlatformSandboxBackendId,
  PlatformSandboxViolation,
  PlatformSandboxViolationKind,
} from './types'

const IGNORED_MACOS_PROCESSES = new Set([
  'mDNSResponder',
  'diagnosticd',
  'analyticsd',
  'symptomsd',
  'trustd',
  'cfprefsd',
])

function classifySeatbeltOperation(operation: string): PlatformSandboxViolationKind {
  const op = operation.toLowerCase()
  if (op.startsWith('file-read')) return 'filesystem-read'
  if (op.startsWith('file-write') || op === 'system-fcntl') return 'filesystem-write'
  if (op.startsWith('network')) return 'network'
  if (op.startsWith('mach-') || op.startsWith('ipc-')) return 'ipc'
  if (op.startsWith('process-')) return 'process'
  return 'syscall'
}

export function parseMacosUnifiedLogSeatbeltEntries(
  rawJsonOrCompact: string,
  sessionTag: string,
  commandLabel?: string,
): PlatformSandboxViolation[] {
  if (!rawJsonOrCompact.trim()) return []
  const violations: PlatformSandboxViolation[] = []
  const seen = new Set<string>()

  // Parse lines or JSON array items containing Sandbox: <proc>(<pid>) deny(<errno>) <operation> <target>
  const sandboxLineRegex = /Sandbox:\s*([A-Za-z0-9_.-]+)\(\d+\)\s+deny(?:\([^)]*\))?\s+([A-Za-z0-9_.*-]+)(?:\s+([^\n\r"]+))?/g
  let match: RegExpExecArray | null
  while ((match = sandboxLineRegex.exec(rawJsonOrCompact)) !== null) {
    const procName = match[1] || ''
    if (IGNORED_MACOS_PROCESSES.has(procName)) continue
    const operation = match[2] || 'unknown'
    let target = (match[3] || '').trim()
    // Strip embedded sessionTag suffix if present in message
    target = target.replace(new RegExp(`\\s*\\(?${sessionTag}\\)?.*$`), '').trim()
    const dedupeKey = `${operation}::${target}`
    if (seen.has(dedupeKey)) continue
    seen.add(dedupeKey)
    violations.push({
      timestamp: Date.now(),
      backend: 'macos-seatbelt',
      kind: classifySeatbeltOperation(operation),
      operation,
      ...(target ? { target } : {}),
      ...(commandLabel ? { command: commandLabel } : {}),
      raw: match[0].slice(0, 300),
    })
  }
  return violations
}

export const DEFAULT_SEATBELT_LOG_TIMEOUT_MS = 350

const KERNEL_DENIAL_HINTS: readonly string[] = [
  'operation not permitted',
  'permission denied',
  'read-only file system',
  'sandbox-exec:',
  'sandbox:',
  'eperm',
  'eacces',
  'erofs',
  'network is unreachable',
] as const

export interface SeatbeltLogQueryGateInput {
  exitCode: number | null
  exitSignal?: string | null
  stderr?: string
  stdout?: string
  proxyViolations?: readonly PlatformSandboxViolation[]
}

export function shouldQueryMacosSeatbeltLog(input: SeatbeltLogQueryGateInput): boolean
export function shouldQueryMacosSeatbeltLog(
  exitCode: number | null,
  exitSignal?: string | null,
  stderr?: string,
  stdout?: string,
  proxyViolations?: readonly PlatformSandboxViolation[],
): boolean
export function shouldQueryMacosSeatbeltLog(
  exitCodeOrInput: number | null | SeatbeltLogQueryGateInput,
  exitSignal?: string | null,
  stderr?: string,
  stdout?: string,
  proxyViolations?: readonly PlatformSandboxViolation[],
): boolean {
  const input: SeatbeltLogQueryGateInput = typeof exitCodeOrInput === 'object' && exitCodeOrInput !== null
    ? exitCodeOrInput
    : {
        exitCode: exitCodeOrInput,
        exitSignal,
        stderr,
        stdout,
        proxyViolations,
      }

  if (input.exitCode === 0 && !input.exitSignal) return false
  if ((input.proxyViolations?.length ?? 0) > 0) return false

  if (
    input.exitSignal === 'SIGSYS'
    || input.exitSignal === 'SIGABRT'
    || input.exitSignal === 'SIGKILL'
    || input.exitCode === 159
    || input.exitCode === 134
    || input.exitCode === 137
  ) {
    return true
  }

  const combinedLower = `${input.stderr || ''}\n${input.stdout || ''}`.toLowerCase()
  if (!combinedLower.trim()) return false
  return KERNEL_DENIAL_HINTS.some(hint => combinedLower.includes(hint))
}

export async function queryMacosSeatbeltViolations(
  sessionTag: string,
  commandLabel?: string,
  timeoutMs = DEFAULT_SEATBELT_LOG_TIMEOUT_MS,
): Promise<PlatformSandboxViolation[]> {
  if (process.platform !== 'darwin' || !existsSync('/usr/bin/log')) return []
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(sessionTag)) return []

  return new Promise(resolveViolations => {
    execFile(
      '/usr/bin/log',
      [
        'show',
        '--style', 'compact',
        '--last', '5s',
        '--predicate', `eventMessage CONTAINS "${sessionTag}"`,
      ],
      { timeout: timeoutMs, maxBuffer: 512 * 1024 },
      (error, stdout) => {
        if (error && !stdout) {
          resolveViolations([])
          return
        }
        resolveViolations(parseMacosUnifiedLogSeatbeltEntries(stdout || '', sessionTag, commandLabel))
      },
    )
  })
}

const READ_SYSCALL_VERBS = new Set([
  'scandir',
  'opendir',
  'readdir',
  'read',
  'readlink',
  'stat',
  'lstat',
  'access',
])

function matchesAnyPathBoundary(target: string, boundaries?: readonly string[]): boolean {
  if (!target || !boundaries?.length) return false
  const cleanTarget = target.trim().replace(/['"`]+$/g, '').replace(/^['"`]+/g, '')
  for (const boundary of boundaries) {
    if (!boundary || /[*?[\]{}]/.test(boundary)) continue
    if (
      cleanTarget === boundary
      || cleanTarget.startsWith(`${boundary}/`)
      || cleanTarget.startsWith(`${boundary}\\`)
      || boundary.endsWith(`/${cleanTarget.replace(/^\.\//, '')}`)
      || boundary.endsWith(`\\${cleanTarget.replace(/^\.\\/, '')}`)
    ) {
      return true
    }
  }
  return false
}

type FsKindResolver = (
  target: string | undefined,
  defaultKind: 'filesystem-write' | 'filesystem-read',
) => 'filesystem-write' | 'filesystem-read'

interface StderrViolationRule {
  readonly pattern: RegExp
  extract(
    match: RegExpExecArray,
    line: string,
    resolveFsKind: FsKindResolver,
  ): { kind: PlatformSandboxViolationKind; operation: string; target?: string } | null
}

const STDERR_VIOLATION_RULES: readonly StderrViolationRule[] = [
  {
    // 1. KaiLoongOs Sandbox Network Proxy explicit block line
    pattern: /Connection blocked by KaiLoongOs OS sandbox network policy:\s*([^\r\n]+)/i,
    extract: match => {
      const detail = match[1] || ''
      const domainMatch = /Domain\s+"([^"]+)"/i.exec(detail)
      return { kind: 'network', operation: 'proxy-connect', target: domainMatch?.[1] || detail.trim() }
    },
  },
  {
    // 2. Node.js / Python / Rust structured errno line (e.g. `EPERM: operation not permitted, open '/path'`)
    pattern: /\b(EPERM|EROFS|EACCES):\s*[^,]+,\s*([a-z0-9_]+)\s+['"]([^'"]+)['"]/i,
    extract: (match, _line, resolveFsKind) => {
      const code = (match[1] || '').toUpperCase()
      const verb = (match[2] || 'io').toLowerCase()
      const target = match[3]
      const defaultKind: 'filesystem-write' | 'filesystem-read' = code === 'EROFS'
        ? 'filesystem-write'
        : (READ_SYSCALL_VERBS.has(verb) ? 'filesystem-read' : 'filesystem-write')
      const kind = code === 'EROFS' ? 'filesystem-write' : resolveFsKind(target, defaultKind)
      return { kind, operation: `fs-${verb}-denied`, target }
    },
  },
  {
    // 3. PowerShell / .NET ACL denial (`Access to the path 'C:\...' is denied`)
    pattern: /Access to the path\s+['"]([^'"]+)['"]\s+is denied/i,
    extract: (match, _line, resolveFsKind) => ({
      kind: resolveFsKind(match[1], 'filesystem-write'),
      operation: 'acl-write-denied',
      target: match[1],
    }),
  },
  {
    // 4. Coreutils `cannot create directory / touch / remove`
    pattern: /\bcannot\s+(create directory|create|touch|remove|unlink|move|open)\s+['"`]?([^'"`:\r\n]+)['"`]?:\s*(?:Read-only file system|Operation not permitted|Permission denied|Access is denied)/i,
    extract: (match, _line, resolveFsKind) => {
      const defaultKind = (match[1] || '').toLowerCase() === 'open' ? 'filesystem-read' : 'filesystem-write'
      return { kind: resolveFsKind(match[2], defaultKind), operation: 'fs-write-denied', target: match[2] }
    },
  },
  {
    // 5a. Zsh reversed format (`zsh:1: operation not permitted: .git/hooks/pre-commit`)
    pattern: /(?:read-only file system|operation not permitted):\s*([^\r\n]+)/i,
    extract: (match, line, resolveFsKind) => {
      const target = match[1]?.trim()
      if (/^(?:read-only file system|operation not permitted)/i.test(target || '')) return null
      const kind = /read-only file system/i.test(line) ? 'filesystem-write' : resolveFsKind(target, 'filesystem-write')
      return { kind, operation: kind === 'filesystem-read' ? 'fs-read-denied' : 'fs-write-denied', target }
    },
  },
  {
    // 5b. Zsh reversed permission denied (`zsh:1: permission denied: /path`)
    pattern: /permission denied:\s*([^\r\n]+)/i,
    extract: (match, _line, resolveFsKind) => {
      const target = match[1]?.trim()
      const kind = resolveFsKind(target, 'filesystem-read')
      return { kind, operation: kind === 'filesystem-write' ? 'fs-write-denied' : 'fs-permission-denied', target }
    },
  },
  {
    // 6. Standard POSIX `<tool>: <path>: Operation not permitted / Read-only file system / Access is denied`
    pattern: /(?:^|:\s+|\s)([A-Za-z]:[\\/][^\r\n:']+|[^\s:'"]+):\s*(Read-only file system|Operation not permitted|Access is denied)\b/i,
    extract: (match, _line, resolveFsKind) => {
      const target = match[1]?.trim()
      const kind = (match[2] || '').toLowerCase().includes('read-only')
        ? 'filesystem-write'
        : resolveFsKind(target, 'filesystem-write')
      return { kind, operation: kind === 'filesystem-read' ? 'fs-read-denied' : 'fs-write-denied', target }
    },
  },
  {
    // 7. Standard POSIX `<tool>: <path>: Permission denied`
    pattern: /(?:^|:\s+|\s)([A-Za-z]:[\\/][^\r\n:']+|[^\s:'"]+):\s*Permission denied\b/i,
    extract: (match, _line, resolveFsKind) => {
      const target = match[1]?.trim()
      const kind = resolveFsKind(target, 'filesystem-read')
      return { kind, operation: kind === 'filesystem-write' ? 'fs-write-denied' : 'fs-permission-denied', target }
    },
  },
]

export function detectStderrSandboxViolations(options: {
  backend: PlatformSandboxBackendId
  stdout?: string
  stderr?: string
  commandLabel?: string
  deniedWritePaths?: readonly string[]
  deniedReadPaths?: readonly string[]
}): PlatformSandboxViolation[] {
  const combined = `${options.stderr || ''}\n${options.stdout || ''}`
  if (!combined.trim()) return []

  const violations: PlatformSandboxViolation[] = []
  const seen = new Set<string>()
  const pushViolation = (
    kind: PlatformSandboxViolationKind,
    operation: string,
    target: string | undefined,
    raw: string,
  ) => {
    const cleanTarget = target?.trim().replace(/^['"`]+|['"`]+$/g, '') || undefined
    const key = `${kind}::${operation}::${cleanTarget ?? ''}`
    if (seen.has(key)) return
    seen.add(key)
    violations.push({
      timestamp: Date.now(),
      backend: options.backend,
      kind,
      operation,
      ...(cleanTarget ? { target: cleanTarget } : {}),
      ...(options.commandLabel ? { command: options.commandLabel } : {}),
      raw: raw.trim().slice(0, 240),
    })
  }

  const resolveFsKind: FsKindResolver = (target, defaultKind) => {
    if (!target) return defaultKind
    const hitRead = matchesAnyPathBoundary(target, options.deniedReadPaths)
    const hitWrite = matchesAnyPathBoundary(target, options.deniedWritePaths)
    if (hitRead && !hitWrite) return 'filesystem-read'
    if (hitWrite && !hitRead) return 'filesystem-write'
    return defaultKind
  }

  for (const rawLine of combined.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    for (const rule of STDERR_VIOLATION_RULES) {
      const match = rule.pattern.exec(line)
      if (!match) continue
      const parsed = rule.extract(match, line, resolveFsKind)
      if (parsed) {
        pushViolation(parsed.kind, parsed.operation, parsed.target, line)
        break
      }
    }
  }

  return violations
}

const QUICK_NON_SANDBOX_EXIT_CODES = new Set([0, 2, 126, 127])

export function analyzeOutputForSandboxDenial(options: {
  backend: PlatformSandboxBackendId
  exitCode: number | null
  exitSignal?: string | null
  stdout?: string
  stderr?: string
  commandLabel?: string
  existingViolations?: readonly PlatformSandboxViolation[]
  deniedWritePaths?: readonly string[]
  deniedReadPaths?: readonly string[]
}): {
  likelySandboxDenied: boolean
  synthesizedViolations: PlatformSandboxViolation[]
} {
  const existing = options.existingViolations ?? []
  if (options.backend === 'none') {
    return { likelySandboxDenied: false, synthesizedViolations: [] }
  }
  if (options.exitCode === 0 && !options.exitSignal) {
    return { likelySandboxDenied: false, synthesizedViolations: [] }
  }

  const stderrViolations = detectStderrSandboxViolations({
    backend: options.backend,
    stdout: options.stdout,
    stderr: options.stderr,
    commandLabel: options.commandLabel,
    deniedWritePaths: options.deniedWritePaths,
    deniedReadPaths: options.deniedReadPaths,
  })

  if (existing.length > 0) {
    // Supplement existing violations only with non-duplicate kinds/targets (e.g. when unified log returned empty)
    const novel = stderrViolations.filter(candidate =>
      !existing.some(e => e.kind === candidate.kind && (e.target === candidate.target || !candidate.target)),
    )
    return { likelySandboxDenied: true, synthesizedViolations: novel }
  }

  if (stderrViolations.length > 0) {
    return { likelySandboxDenied: true, synthesizedViolations: stderrViolations }
  }

  // Linux seccomp SIGSYS (signal 31 -> exit 159)
  if (options.exitSignal === 'SIGSYS' || options.exitCode === 159) {
    return {
      likelySandboxDenied: true,
      synthesizedViolations: [{
        timestamp: Date.now(),
        backend: options.backend,
        kind: 'syscall',
        operation: 'seccomp-sigsys',
        ...(options.commandLabel ? { command: options.commandLabel } : {}),
      }],
    }
  }

  if (options.exitCode !== null && QUICK_NON_SANDBOX_EXIT_CODES.has(options.exitCode)) {
    return { likelySandboxDenied: false, synthesizedViolations: [] }
  }

  const lower = `${options.stderr || ''}\n${options.stdout || ''}`.toLowerCase()
  const keywordHit = lower.includes('operation not permitted')
    || lower.includes('read-only file system')
    || lower.includes('access is denied')
    || lower.includes('unauthorizedaccessexception')
    || lower.includes('sandbox-exec:')
    || lower.includes('bwrap:')
  return {
    likelySandboxDenied: keywordHit,
    synthesizedViolations: keywordHit
      ? [{
        timestamp: Date.now(),
        backend: options.backend,
        kind: 'syscall',
        operation: 'sandbox-eperm',
        ...(options.commandLabel ? { command: options.commandLabel } : {}),
      }]
      : [],
  }
}
