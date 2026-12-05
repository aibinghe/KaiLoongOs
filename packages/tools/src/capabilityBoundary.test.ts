import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DEFAULT_SANDBOX_CONFIG } from '@fluxos/contracts/sandboxTypes'
import { configureActiveProfilePaths, getActiveProfilePaths } from '@fluxos/platform/profilePaths'
import { CapabilityBoundary, CapabilityViolationError } from './capabilityBoundary'
import { NodeToolExecutor } from './nodeToolExecutor'
import { PermissionPipeline } from './permissions'
import { validateToolArgs } from './toolRegistry'

function withDirectories(run: (workspace: string, outside: string) => void): void {
  const workspace = mkdtempSync(join(tmpdir(), 'fluxagent-capability-workspace-'))
  const outside = mkdtempSync(join(tmpdir(), 'fluxagent-capability-outside-'))
  try {
    run(workspace, outside)
  } finally {
    rmSync(workspace, { recursive: true, force: true })
    rmSync(outside, { recursive: true, force: true })
  }
}

describe('CapabilityBoundary', () => {
  it('keeps workspace reads and writes inside the canonical root', () => withDirectories((workspace) => {
    const boundary = new CapabilityBoundary(workspace)

    expect(boundary.resolvePath('src/file.ts', 'read')).toBe(resolve(boundary.workspaceRoot, 'src/file.ts'))
    expect(boundary.resolvePath('src/file.ts', 'write')).toBe(resolve(boundary.workspaceRoot, 'src/file.ts'))
  }))

  it('blocks absolute and parent traversal escapes by default', () => withDirectories((workspace, outside) => {
    const boundary = new CapabilityBoundary(workspace)

    expect(() => boundary.resolvePath(join(outside, 'secret.txt'))).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath(join('..', 'secret.txt'))).toThrow(CapabilityViolationError)
  }))

  it('blocks symlink and junction escapes for existing and missing targets', () => withDirectories((workspace, outside) => {
    writeFileSync(join(outside, 'secret.txt'), 'outside', 'utf-8')
    const linkPath = join(workspace, 'linked')
    const danglingFileLink = join(workspace, 'dangling-outside.txt')
    try {
      symlinkSync(outside, linkPath, process.platform === 'win32' ? 'junction' : 'dir')
      symlinkSync(join('..', '..', outside.split(/[\\/]/).pop()!, 'new-outside.txt'), danglingFileLink)
    } catch {
      return
    }

    const boundary = new CapabilityBoundary(workspace)
    expect(() => boundary.resolvePath(join(linkPath, 'secret.txt'))).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath(join(linkPath, 'missing.txt'), 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath(danglingFileLink, 'write')).toThrow(CapabilityViolationError)
  }))

  it('blocks direct file writes into .git metadata unless danger-full-access is enabled', () => withDirectories((workspace) => {
    const boundary = new CapabilityBoundary(workspace, 'workspace-write')
    expect(() => boundary.resolvePath('.git/config', 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath('.git/hooks/pre-commit', 'write')).toThrow(CapabilityViolationError)
    expect(boundary.resolvePath('.git/config', 'read')).toBe(resolve(boundary.workspaceRoot, '.git/config'))
    expect(boundary.resolvePath('.github/workflows/ci.yml', 'write')).toBe(resolve(boundary.workspaceRoot, '.github/workflows/ci.yml'))
  }))

  it('blocks all writes in read-only mode and requires an active OS sandbox for commands', () => withDirectories((workspace) => {
    const boundary = new CapabilityBoundary(workspace, 'read-only')

    expect(() => boundary.resolvePath('new.txt', 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.assertCommandAllowed({ sandboxAvailable: false })).toThrow(CapabilityViolationError)
    expect(() => boundary.assertCommandAllowed({ sandboxEnabled: false })).toThrow(CapabilityViolationError)
    expect(boundary.assertCommandAllowed({ sandboxAvailable: true, sandboxEnabled: true })).toBe('sandboxed')
    expect(boundary.resolvePath('existing.txt', 'read')).toBe(resolve(boundary.workspaceRoot, 'existing.txt'))
  }))

  it('blocks protected agent config, shell rc, and NTFS ADS / 8.3 short-name bypasses', () => withDirectories((workspace) => {
    const boundary = new CapabilityBoundary(workspace, 'workspace-write')

    expect(() => boundary.resolvePath('.fluxagent/settings.json', 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath('.fluxagent/agents/hijack.md', 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath('.zshrc', 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath('.mcp.json', 'write')).toThrow(CapabilityViolationError)
    expect(() => boundary.resolvePath('src/file.ts::$DATA', 'write')).toThrow(/Alternate data stream/i)
    expect(() => boundary.resolvePath('GIT~1/config', 'write')).toThrow(/8\.3 short path/i)
  }))

  it('allows external paths and commands only in danger-full-access mode', () => withDirectories((workspace, outside) => {
    const boundary = new CapabilityBoundary(workspace, 'danger-full-access')

    expect(boundary.resolvePath(join(outside, 'new.txt'), 'write')).toBe(resolve(new CapabilityBoundary(outside).workspaceRoot, 'new.txt'))
    expect(() => boundary.assertCommandAllowed()).not.toThrow()
  }))

  it('rejects cross-drive and UNC paths before filesystem access on Windows', () => {
    if (process.platform !== 'win32') return
    withDirectories((workspace) => {
      const boundary = new CapabilityBoundary(workspace)
      const alternateDrive = workspace[0].toUpperCase() === 'Z' ? 'Y' : 'Z'

      expect(() => boundary.resolvePath(`${alternateDrive}:\\external\\file.txt`)).toThrow(CapabilityViolationError)
      expect(() => boundary.resolvePath('\\\\invalid-host\\share\\file.txt')).toThrow(CapabilityViolationError)
    })
  })

  it('allows explicit unsandboxed approval and permissive user-disabled sandbox in workspace-write while preserving fail-closed invariants', async () => {
    const workspace = mkdtempSync(join(tmpdir(), 'fluxagent-cap-unsandboxed-'))
    try {
      const boundary = new CapabilityBoundary(workspace, 'workspace-write')
      // Without explicit unsandboxed approval, unavailable host sandbox blocks in workspace-write
      expect(() => boundary.assertCommandAllowed({ sandboxAvailable: false })).toThrow(CapabilityViolationError)
      // Explicit user-approved unsandboxed escalation passes in workspace-write
      expect(boundary.assertCommandAllowed({ sandboxAvailable: false, unsandboxed: true })).toBe('unsandboxed')

      // Read-only never permits unsandboxed execution
      const roBoundary = new CapabilityBoundary(workspace, 'read-only')
      expect(() => roBoundary.assertCommandAllowed({ sandboxAvailable: false, unsandboxed: true })).toThrow(CapabilityViolationError)

      // User explicitly disabling sandbox (`enabled: false, failIfUnavailable: false`) permits execution
      const permissiveDisabled = new CapabilityBoundary(workspace, 'workspace-write', {
        ...DEFAULT_SANDBOX_CONFIG,
        enabled: false,
        failIfUnavailable: false,
      })
      expect(permissiveDisabled.assertCommandAllowed()).toBe('unsandboxed')

      // Fail-closed when `failIfUnavailable: true` and sandbox is disabled without unsandboxed approval
      const strictDisabled = new CapabilityBoundary(workspace, 'workspace-write', {
        ...DEFAULT_SANDBOX_CONFIG,
        enabled: false,
        failIfUnavailable: true,
      })
      expect(() => strictDisabled.assertCommandAllowed()).toThrow(CapabilityViolationError)
      expect(() => strictDisabled.assertCommandAllowed()).toThrow(/failIfUnavailable=false/i)

      // When host lacks kernel sandbox (`sandboxAvailable: false`) and `failIfUnavailable: false` (with `denyRead: []`):
      // 1) `workspace-write` downgrades cleanly to `unsandboxed`
      const wsFallback = new CapabilityBoundary(workspace, 'workspace-write', {
        ...DEFAULT_SANDBOX_CONFIG,
        enabled: true,
        failIfUnavailable: false,
      })
      expect(wsFallback.assertCommandAllowed({ sandboxAvailable: false })).toBe('unsandboxed')

      // 2) `read-only` allows verified strictly read-only commands (`isStrictlyReadOnly: true` or AST-verified `command`) when `failIfUnavailable: false`, while still blocking mutating commands and `denyRead` rules!
      const roFallback = new CapabilityBoundary(workspace, 'read-only', {
        ...DEFAULT_SANDBOX_CONFIG,
        enabled: true,
        failIfUnavailable: false,
      })
      expect(roFallback.assertCommandAllowed({ sandboxAvailable: false, isStrictlyReadOnly: true })).toBe('unsandboxed')
      expect(roFallback.assertCommandAllowed({ sandboxAvailable: false, command: 'git status' })).toBe('unsandboxed')
      expect(() => roFallback.assertCommandAllowed({ sandboxAvailable: false, command: 'rm -rf dist' })).toThrow(CapabilityViolationError)

      const roWithDenyRead = new CapabilityBoundary(workspace, 'read-only', {
        ...DEFAULT_SANDBOX_CONFIG,
        enabled: true,
        failIfUnavailable: false,
        filesystem: {
          ...DEFAULT_SANDBOX_CONFIG.filesystem,
          denyRead: ['/secret'],
        },
      })
      expect(() => roWithDenyRead.assertCommandAllowed({ sandboxAvailable: false, isStrictlyReadOnly: true })).toThrow(CapabilityViolationError)

      // Background command entry forwards `options.unsandboxed` cleanly
      const executor = new NodeToolExecutor(workspace, {
        capabilityProfile: 'workspace-write',
        sandbox: { enabled: false, failIfUnavailable: true },
        ptyProvider: null,
      })
      const blockedBg = await executor.startBackgroundCommand('echo bg-blocked', workspace, undefined, true)
      expect(blockedBg.success).toBe(false)

      const allowedBg = await executor.startBackgroundCommand(
        'echo bg-ok',
        workspace,
        undefined,
        true,
        undefined,
        [0],
        undefined,
        { unsandboxed: true },
      )
      expect(allowedBg.success).toBe(true)
      await executor.ptyKillAll()

      // PermissionPipeline requires confirmation for non-readonly write_terminal when sandbox is inactive
      const pipeline = new PermissionPipeline('agent')
      expect(
        pipeline.check('write_terminal', { terminal_id: 't1', data: 'python3 run.py\n' }, { sandboxAvailable: false }).verdict,
      ).toBe('ask')
      expect(
        pipeline.check('write_terminal', { terminal_id: 't1', data: '\n' }, { sandboxAvailable: false }).verdict,
      ).toBe('allow')
      expect(
        pipeline.check('write_terminal', { terminal_id: 't1', data: 'y\n' }, { sandboxAvailable: true }).verdict,
      ).toBe('allow')
    } finally {
      rmSync(workspace, { recursive: true, force: true })
    }
  })

  it('supports controlled additional read-only roots (addAllowedReadRoot & same-repo worktrees) while blocking writes and denyRead paths', async () => {
    const workspace = mkdtempSync(join(tmpdir(), 'fluxagent-cap-readroot-ws-'))
    const kbDir = mkdtempSync(join(tmpdir(), 'fluxagent-cap-readroot-kb-'))
    const secretDir = mkdtempSync(join(tmpdir(), 'fluxagent-cap-readroot-secret-'))
    const fakeProfileRoot = mkdtempSync(join(tmpdir(), 'fluxagent-cap-profile-'))
    const prevProfile = getActiveProfilePaths()
    try {
      configureActiveProfilePaths({
        configRoot: fakeProfileRoot,
        conversationsRoot: join(fakeProfileRoot, 'conversations'),
        userSkillsRoot: join(fakeProfileRoot, 'skills'),
        globalMcpSettingsPath: join(fakeProfileRoot, 'settings.json'),
      })

      writeFileSync(join(kbDir, 'cve-2024.md'), '# KB Advisory\n', 'utf-8')
      writeFileSync(join(secretDir, 'id_rsa'), 'PRIVATE KEY', 'utf-8')

      const executor = new NodeToolExecutor(workspace, {
        capabilityProfile: 'workspace-write',
        sandbox: {
          filesystem: {
            ...DEFAULT_SANDBOX_CONFIG.filesystem,
            denyRead: [secretDir],
          },
        },
      })

      // Before registering kbDir, outside read fails
      expect((await executor.readFile(join(kbDir, 'cve-2024.md'))).success).toBe(false)

      // Register kbDir via addAllowedReadRoot -> read succeeds, write still strictly blocked!
      executor.addAllowedReadRoot(kbDir)
      const kbRead = await executor.readFile(join(kbDir, 'cve-2024.md'))
      expect(kbRead).toMatchObject({ success: true, data: '# KB Advisory\n' })
      const kbWrite = await executor.writeFile(join(kbDir, 'tamper.md'), 'evil')
      expect(kbWrite.success).toBe(false)

      // Even if a symlink inside kbDir points to a denyRead target, read is blocked!
      const escapedLink = join(kbDir, 'leak-secret.md')
      symlinkSync(join(secretDir, 'id_rsa'), escapedLink)
      expect((await executor.readFile(escapedLink)).success).toBe(false)

      // Same-repo worktrees under `<configRoot>/worktrees/<repoHash>/...` are readable but never writable
      const canonicalWs = new CapabilityBoundary(workspace).workspaceRoot
      const repoHash = createHash('sha256').update(canonicalWs).digest('hex').slice(0, 12)
      const siblingWorktree = join(fakeProfileRoot, 'worktrees', repoHash, 'swarm-w1-s0')
      mkdirSync(siblingWorktree, { recursive: true })
      const receiptFile = join(siblingWorktree, 'artifact.ts')
      writeFileSync(receiptFile, 'export const wave1 = true\n', 'utf-8')

      const wtRead = await executor.readFile(receiptFile)
      expect(wtRead).toMatchObject({ success: true, data: 'export const wave1 = true\n' })
      const wtWrite = await executor.writeFile(receiptFile, 'overwritten')
      expect(wtWrite.success).toBe(false)

      // Different-repo worktree hash remains blocked
      const foreignWorktree = join(fakeProfileRoot, 'worktrees', '000000000000', 'foreign.ts')
      mkdirSync(join(fakeProfileRoot, 'worktrees', '000000000000'), { recursive: true })
      writeFileSync(foreignWorktree, 'secret', 'utf-8')
      expect((await executor.readFile(foreignWorktree)).success).toBe(false)

      // Validate toolRegistry swarm_plan optional parameters
      expect(
        validateToolArgs('swarm_plan', {
          tasks: [{ title: 'Wave 1 worker', mode: 'workspace-write', isolation: 'worktree' }],
          auto_execute: true,
          default_isolation: 'worktree',
          max_parallel_workers: 4,
          lease_duration_ms: 30_000,
          integrate_worktrees: true,
        }),
      ).toEqual({ valid: true })
    } finally {
      configureActiveProfilePaths(prevProfile)
      rmSync(workspace, { recursive: true, force: true })
      rmSync(kbDir, { recursive: true, force: true })
      rmSync(secretDir, { recursive: true, force: true })
      rmSync(fakeProfileRoot, { recursive: true, force: true })
    }
  })

  it('enforces denyRead glob patterns in resolvePath and read_file across case-insensitive platforms and symlinks', async () => {
    const workspace = mkdtempSync(join(tmpdir(), 'fluxagent-cap-deny-glob-'))
    try {
      mkdirSync(join(workspace, 'certs'), { recursive: true })
      writeFileSync(join(workspace, 'certs', 'server.pem'), 'PRIVATE-PEM', 'utf-8')
      writeFileSync(join(workspace, 'certs', 'public.pem'), 'PUBLIC-PEM', 'utf-8')
      writeFileSync(join(workspace, '.env.local'), 'API_KEY=secret', 'utf-8')
      writeFileSync(join(workspace, 'README.md'), '# Safe docs\n', 'utf-8')
      symlinkSync(join(workspace, 'certs', 'server.pem'), join(workspace, 'safe-link.txt'))

      const sandboxConfig = {
        ...DEFAULT_SANDBOX_CONFIG,
        filesystem: {
          ...DEFAULT_SANDBOX_CONFIG.filesystem,
          denyRead: ['*.pem', '.env*'],
          allowRead: ['certs/public.pem'],
        },
      }

      // 1. Direct CapabilityBoundary enforcement on darwin & win32 (case-insensitive)
      for (const platform of ['darwin', 'win32'] as const) {
        const boundary = new CapabilityBoundary(workspace, 'workspace-write', sandboxConfig, { platform })

        expect(() => boundary.resolvePath('certs/server.pem', 'read')).toThrow(CapabilityViolationError)
        expect(() => boundary.resolvePath('certs/server.PEM', 'read')).toThrow(CapabilityViolationError)
        expect(() => boundary.resolvePath('.env.local', 'read')).toThrow(CapabilityViolationError)
        expect(() => boundary.resolvePath('.ENV.LOCAL', 'read')).toThrow(CapabilityViolationError)
        // Symlink with benign name pointing to a denied glob target is also blocked
        expect(() => boundary.resolvePath('safe-link.txt', 'read')).toThrow(CapabilityViolationError)
        // Unrelated files remain readable
        expect(boundary.resolvePath('README.md', 'read')).toBe(resolve(boundary.workspaceRoot, 'README.md'))
        // Explicit allowRead exception permits read ONLY and still blocks write
        expect(boundary.resolvePath('certs/public.pem', 'read')).toBe(resolve(boundary.workspaceRoot, 'certs/public.pem'))
        expect(() => boundary.resolvePath('certs/public.pem', 'write')).toThrow(CapabilityViolationError)

        // Even danger-full-access enforces denyRead globs unless allowProtectedTarget is set
        const fullAccess = new CapabilityBoundary(workspace, 'danger-full-access', sandboxConfig, { platform })
        expect(() => fullAccess.resolvePath('certs/server.pem', 'read')).toThrow(CapabilityViolationError)
        expect(() => fullAccess.resolvePath('certs/server.PEM', 'read')).toThrow(CapabilityViolationError)
        expect(() => fullAccess.resolvePath('.env.local', 'read')).toThrow(CapabilityViolationError)
      }

      // 2. Case-sensitive Linux behavior: exact lowercase matches, uppercase distinct
      const linuxBoundary = new CapabilityBoundary(workspace, 'workspace-write', sandboxConfig, { platform: 'linux' })
      expect(() => linuxBoundary.resolvePath('certs/server.pem', 'read')).toThrow(CapabilityViolationError)
      expect(() => linuxBoundary.resolvePath('.env.local', 'read')).toThrow(CapabilityViolationError)
      expect(linuxBoundary.resolvePath('certs/nonexistent.PEM', 'read')).toBe(
        resolve(linuxBoundary.workspaceRoot, 'certs/nonexistent.PEM'),
      )

      // 3. End-to-end NodeToolExecutor.readFile enforcement
      const executor = new NodeToolExecutor(workspace, {
        capabilityProfile: 'workspace-write',
        sandbox: sandboxConfig,
      })
      expect((await executor.readFile('certs/server.pem')).success).toBe(false)
      expect((await executor.readFile('.env.local')).success).toBe(false)
      expect((await executor.readFile('safe-link.txt')).success).toBe(false)
      if (process.platform === 'darwin' || process.platform === 'win32') {
        expect((await executor.readFile('certs/server.PEM')).success).toBe(false)
      }
      expect(await executor.readFile('README.md')).toMatchObject({ success: true, data: '# Safe docs\n' })
      expect(await executor.readFile('certs/public.pem')).toMatchObject({ success: true, data: 'PUBLIC-PEM' })
      expect((await executor.writeFile('certs/public.pem', 'TAMPERED')).success).toBe(false)
    } finally {
      rmSync(workspace, { recursive: true, force: true })
    }
  })

  it('restricts allowRead inside a denyRead directory to read access only and denies writes', () => withDirectories((workspace, outside) => {
    const insideSecretDir = join(workspace, 'secrets')
    const insideAllowedFile = join(insideSecretDir, 'public-cert.txt')
    const insidePrivateFile = join(insideSecretDir, 'private.key')
    mkdirSync(insideSecretDir, { recursive: true })
    writeFileSync(insideAllowedFile, 'ok-to-read', 'utf-8')
    writeFileSync(insidePrivateFile, 'top-secret', 'utf-8')

    const outsideSecretDir = join(outside, 'vault')
    const outsideAllowedFile = join(outsideSecretDir, 'readme.txt')
    mkdirSync(outsideSecretDir, { recursive: true })
    writeFileSync(outsideAllowedFile, 'vault-readme', 'utf-8')

    const sandboxConfig = {
      ...DEFAULT_SANDBOX_CONFIG,
      filesystem: {
        ...DEFAULT_SANDBOX_CONFIG.filesystem,
        writableRoots: [outsideSecretDir],
        denyRead: [insideSecretDir, outsideSecretDir],
        allowRead: [insideAllowedFile, outsideAllowedFile],
      },
    }

    const wsBoundary = new CapabilityBoundary(workspace, 'workspace-write', sandboxConfig)
    // Inside workspace: allowRead permits read, strictly denies write, and keeps sibling denied
    expect(wsBoundary.resolvePath('secrets/public-cert.txt', 'read')).toBe(
      resolve(wsBoundary.workspaceRoot, 'secrets/public-cert.txt'),
    )
    expect(() => wsBoundary.resolvePath('secrets/public-cert.txt', 'write')).toThrow(CapabilityViolationError)
    expect(() => wsBoundary.resolvePath('secrets/private.key', 'read')).toThrow(CapabilityViolationError)
    expect(() => wsBoundary.resolvePath('secrets/private.key', 'write')).toThrow(CapabilityViolationError)

    // Outside workspace (even with writableRoots): allowRead permits read ONLY and denies write
    expect(wsBoundary.resolvePath(outsideAllowedFile, 'read')).toBe(
      resolve(new CapabilityBoundary(outside).workspaceRoot, 'vault/readme.txt'),
    )
    expect(() => wsBoundary.resolvePath(outsideAllowedFile, 'write')).toThrow(CapabilityViolationError)

    // Same invariant holds in danger-full-access
    const fullBoundary = new CapabilityBoundary(workspace, 'danger-full-access', sandboxConfig)
    expect(fullBoundary.resolvePath('secrets/public-cert.txt', 'read')).toBe(
      resolve(fullBoundary.workspaceRoot, 'secrets/public-cert.txt'),
    )
    expect(() => fullBoundary.resolvePath('secrets/public-cert.txt', 'write')).toThrow(CapabilityViolationError)
    expect(() => fullBoundary.resolvePath(outsideAllowedFile, 'write')).toThrow(CapabilityViolationError)
  }))

  it('blocks case-insensitive write bypasses for .FLUXAGENT and .Git metadata on darwin and win32', () => withDirectories((workspace) => {
    const protectedTargets = [
      '.FLUXAGENT/settings.json',
      '.FLUXAGENT/hooks.json',
      '.FluxAgent/SETTINGS.LOCAL.JSON',
      '.FLUXAGENT/hooks/pre-tool.sh',
      '.Git/hooks/pre-commit',
      '.GIT/HOOKS/post-checkout',
    ]

    for (const platform of ['darwin', 'win32'] as const) {
      const wsBoundary = new CapabilityBoundary(workspace, 'workspace-write', DEFAULT_SANDBOX_CONFIG, { platform })
      const wsAllowGitConfig = new CapabilityBoundary(
        workspace,
        'workspace-write',
        {
          ...DEFAULT_SANDBOX_CONFIG,
          filesystem: {
            ...DEFAULT_SANDBOX_CONFIG.filesystem,
            allowGitConfig: true,
          },
        },
        { platform },
      )
      const fullBoundary = new CapabilityBoundary(workspace, 'danger-full-access', DEFAULT_SANDBOX_CONFIG, { platform })

      for (const target of protectedTargets) {
        expect(() => wsBoundary.resolvePath(target, 'write')).toThrow(CapabilityViolationError)
        expect(() => wsAllowGitConfig.resolvePath(target, 'write')).toThrow(CapabilityViolationError)
        expect(() => fullBoundary.resolvePath(target, 'write')).toThrow(CapabilityViolationError)
      }

      // Literal denyRead directories also block case-variant lookups on darwin/win32
      const secretDir = join(workspace, 'secrets')
      const denyCaseBoundary = new CapabilityBoundary(
        workspace,
        'workspace-write',
        {
          ...DEFAULT_SANDBOX_CONFIG,
          filesystem: {
            ...DEFAULT_SANDBOX_CONFIG.filesystem,
            denyRead: [secretDir],
          },
        },
        { platform },
      )
      expect(() => denyCaseBoundary.resolvePath('SECRETS/token.txt', 'read')).toThrow(CapabilityViolationError)
    }
  }))
})
