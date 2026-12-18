import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import { normalizeSandboxConfig } from '@kailoongos/contracts/sandboxTypes'
import {
  detectSandboxRuntimeStatus,
  detectWindowsSandboxSupport,
  prepareWindowsRestrictedSandbox,
  prepareWindowsSandbox,
  resolveWindowsSandboxHelperPath,
  SandboxManager,
  SandboxUnavailableError,
  WINDOWS_SANDBOX_HELPER_ENV,
} from './index'

const tempDirs: string[] = []
afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

function makeTempDir(prefix: string): string {
  const base = process.platform === 'darwin' && existsSync('/private/tmp') ? '/private/tmp' : tmpdir()
  const dir = mkdtempSync(join(base, prefix))
  tempDirs.push(dir)
  return dir
}

describe('Windows Native Zero-Host-Mutation Sandbox (windowsSandbox.ts)', () => {
  it('honestly reports unavailable on non-win32 and when fluxsbx-win.exe is missing on disk', () => {
    const darwinSupport = detectWindowsSandboxSupport({ platform: 'darwin' })
    expect(darwinSupport.available).toBe(false)
    expect(darwinSupport.backend).toBe('none')
    expect(darwinSupport.reason).toContain('darwin')

    const missingHelperSupport = detectWindowsSandboxSupport({
      platform: 'win32',
      env: {},
      fileExists: () => false,
    })
    expect(missingHelperSupport.available).toBe(false)
    expect(missingHelperSupport.backend).toBe('none')
    expect(missingHelperSupport.reason).toContain('fluxsbx-win.exe')
    expect(missingHelperSupport.reason).toContain(WINDOWS_SANDBOX_HELPER_ENV)
    expect(missingHelperSupport.reason).toContain('never mutated with icacls')

    const runtimeStatus = detectSandboxRuntimeStatus('win32')
    expect(runtimeStatus.available).toBe(false)
    expect(runtimeStatus.backend).toBe('none')
    expect(runtimeStatus.capabilities).toEqual({
      filesystemReadDeny: false,
      filesystemWriteAllowlist: false,
      protectedSubpathCarveouts: false,
      networkIsolation: false,
      proxyDomainFiltering: false,
      violationTelemetry: false,
    })
  })

  it('locates fluxsbx-win.exe via FLUX_WINDOWS_SANDBOX_HELPER and probes AppContainer vs Restricted Token modes', () => {
    const helperPath = 'C:\\FluxAgent\\native\\fluxsbx-win.exe'
    expect(
      resolveWindowsSandboxHelperPath({
        env: { [WINDOWS_SANDBOX_HELPER_ENV]: helperPath },
        fileExists: p => p === helperPath,
      }),
    ).toBe(helperPath)

    // 1. Both Restricted Token and AppContainer supported -> defaults to windows-restricted so workspace trees never undergo recursive DACL mutation
    const probedArgs: string[][] = []
    const appContainerSupport = detectWindowsSandboxSupport({
      platform: 'win32',
      env: { [WINDOWS_SANDBOX_HELPER_ENV]: helperPath },
      fileExists: p => p === helperPath,
      probeRunner: (exe, args) => {
        probedArgs.push([exe, ...args])
        return {
          status: 0,
          stdout: JSON.stringify({ jobObject: true, restrictedToken: true, appContainer: true }),
        }
      },
    })
    expect(probedArgs).toEqual([[helperPath, '--probe']])
    expect(appContainerSupport).toEqual({
      available: true,
      backend: 'windows-restricted',
      helperPath,
      capabilities: { jobObject: true, restrictedToken: true, appContainer: true },
    })

    // 1b. AppContainer-only host (restrictedToken=false) selects windows-appcontainer
    const acOnlySupport = detectWindowsSandboxSupport({
      platform: 'win32',
      helperPathOverride: helperPath,
      fileExists: p => p === helperPath,
      probeRunner: () => ({
        status: 0,
        stdout: JSON.stringify({ jobObject: true, restrictedToken: false, appContainer: true }),
      }),
    })
    expect(acOnlySupport.backend).toBe('windows-appcontainer')

    // 2. Restricted Token + Job Object fallback when AppContainer is unavailable
    const restrictedSupport = detectWindowsSandboxSupport({
      platform: 'win32',
      helperPathOverride: helperPath,
      fileExists: p => p === helperPath,
      probeRunner: () => ({
        status: 0,
        stdout: JSON.stringify({ jobObject: true, restrictedToken: true, appContainer: false }),
      }),
    })
    expect(restrictedSupport).toEqual({
      available: true,
      backend: 'windows-restricted',
      helperPath,
      capabilities: { jobObject: true, restrictedToken: true, appContainer: false },
    })

    // 3. Fail-closed on invalid JSON or non-zero probe exit
    const badJsonSupport = detectWindowsSandboxSupport({
      platform: 'win32',
      helperPathOverride: helperPath,
      fileExists: p => p === helperPath,
      probeRunner: () => ({ status: 0, stdout: 'not-json' }),
    })
    expect(badJsonSupport.available).toBe(false)
    expect(badJsonSupport.backend).toBe('none')

    const failedProbeSupport = detectWindowsSandboxSupport({
      platform: 'win32',
      helperPathOverride: helperPath,
      fileExists: p => p === helperPath,
      probeRunner: () => ({ status: 1, stderr: 'access denied' }),
    })
    expect(failedProbeSupport.available).toBe(false)
    expect(failedProbeSupport.reason).toContain('access denied')
  })

  it('builds exact AppContainer and Restricted Token invocations with isolated cache env vars and zero icacls mutations', () => {
    const workspace = makeTempDir('fluxsbx-win-ws-')
    const scratch = makeTempDir('fluxsbx-win-scratch-')
    const helperPath = 'C:\\FluxAgent\\native\\fluxsbx-win.exe'
    let aclCalled = false

    const acSupport = {
      available: true,
      backend: 'windows-restricted' as const,
      helperPath,
      capabilities: { jobObject: true, restrictedToken: true, appContainer: true },
    }

    // 0. Default workspace mode uses Restricted Token + Job Object even when AppContainer capability is true
    const defaultWorkspaceSbx = prepareWindowsSandbox({
      support: acSupport,
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: normalizeSandboxConfig(),
    })
    expect(defaultWorkspaceSbx.backend).toBe('windows-restricted')
    expect(defaultWorkspaceSbx.mode).toBe('restricted')

    // 1. Explicit AppContainer opt-in (preferredMode: 'appcontainer') in isolated network mode
    const isolatedAc = prepareWindowsSandbox({
      support: acSupport,
      preferredMode: 'appcontainer',
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: normalizeSandboxConfig({
        network: {
          mode: 'isolated',
          allowedDomains: [],
          deniedDomains: [],
          allowLocalBinding: false,
          allowUnixSockets: [],
        },
      }),
      resourceLimits: { maxProcesses: 96, maxMemoryBytes: 2 * 1024 * 1024 * 1024 },
      aclRunner: () => {
        aclCalled = true
        return { status: 0 }
      },
    })

    expect(isolatedAc.backend).toBe('windows-appcontainer')
    expect(isolatedAc.mode).toBe('appcontainer')
    expect(isolatedAc.lockedEntries).toEqual([])
    expect(aclCalled).toBe(false)
    isolatedAc.restoreLocks()
    expect(aclCalled).toBe(false)

    // Isolated toolchain cache env vars point inside scratchDir (never host ~/.npm)
    expect(isolatedAc.extraEnv.NPM_CONFIG_CACHE).toBe(join(scratch, 'toolchain-cache', 'npm'))
    expect(isolatedAc.extraEnv.PNPM_STORE_DIR).toBe(join(scratch, 'toolchain-cache', 'pnpm-store'))
    expect(isolatedAc.extraEnv.PIP_CACHE_DIR).toBe(join(scratch, 'toolchain-cache', 'pip'))
    expect(isolatedAc.extraEnv.UV_CACHE_DIR).toBe(join(scratch, 'toolchain-cache', 'uv'))
    expect(isolatedAc.extraEnv.GOMODCACHE).toBe(join(scratch, 'toolchain-cache', 'gomod'))
    expect(isolatedAc.extraEnv.YARN_CACHE_FOLDER).toBe(join(scratch, 'toolchain-cache', 'yarn'))
    expect(isolatedAc.writableRoots.some(r => r.endsWith('.npm'))).toBe(false)

    const wrappedAc = isolatedAc.wrapExecutableAndArgs('powershell.exe', ['-Command', 'git status'])
    expect(wrappedAc.executable).toBe(helperPath)
    expect(wrappedAc.args).toEqual([
      '--mode',
      'appcontainer',
      '--cwd',
      workspace,
      '--max-procs',
      '96',
      '--max-mem-mb',
      '2048',
      '--allow-rw',
      workspace,
      '--allow-rw',
      scratch,
      '--deny-net',
      '--',
      'powershell.exe',
      '-Command',
      'git status',
    ])

    // 2. AppContainer in allowlist mode grants loopback/local-net for proxy while denying direct internet
    const allowlistAc = prepareWindowsSandbox({
      support: acSupport,
      preferredMode: 'appcontainer',
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: normalizeSandboxConfig(),
    })
    const allowlistWrapped = allowlistAc.wrapExecutableAndArgs('node.exe', ['-v'])
    expect(allowlistWrapped.args).toContain('--deny-net')
    expect(allowlistWrapped.args).toContain('--allow-local-net')

    // 3. AppContainer in read-only mode grants workspace only as --allow-ro (scratch remains --allow-rw)
    const readOnlyAc = prepareWindowsSandbox({
      support: acSupport,
      preferredMode: 'appcontainer',
      profile: 'read-only',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: normalizeSandboxConfig({
        network: {
          mode: 'open',
          allowedDomains: [],
          deniedDomains: [],
          allowLocalBinding: true,
          allowUnixSockets: [],
        },
      }),
    })
    const roWrapped = readOnlyAc.wrapExecutableAndArgs('cmd.exe', ['/c', 'dir'])
    expect(roWrapped.args).toContain('--allow-ro')
    expect(roWrapped.args).toContain('--deny-net')
    expect(roWrapped.args).not.toContain('--allow-local-net')

    // 4. Restricted Token mode (via prepareWindowsRestrictedSandbox alias)
    const restrictedCompiled = prepareWindowsRestrictedSandbox({
      support: {
        available: true,
        backend: 'windows-restricted',
        helperPath,
        capabilities: { jobObject: true, restrictedToken: true, appContainer: false },
      },
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: normalizeSandboxConfig(),
      aclRunner: () => {
        aclCalled = true
        return { status: 0 }
      },
    })
    expect(restrictedCompiled.backend).toBe('windows-restricted')
    expect(restrictedCompiled.mode).toBe('restricted')
    expect(restrictedCompiled.lockedEntries).toEqual([])
    expect(aclCalled).toBe(false)

    const restrictedWrapped = restrictedCompiled.wrapExecutableAndArgs('node.exe', ['index.js'])
    expect(restrictedWrapped.executable).toBe(helperPath)
    expect(restrictedWrapped.args.slice(0, 4)).toEqual(['--mode', 'restricted', '--cwd', workspace])
    expect(restrictedWrapped.args.slice(-3)).toEqual(['--', 'node.exe', 'index.js'])
    expect(restrictedWrapped.args).not.toContain('--allow-rw')
  })

  it('throws and never invokes aclRunner when helperPath is missing', () => {
    const workspace = makeTempDir('fluxsbx-win-nohelper-')
    const scratch = makeTempDir('fluxsbx-win-nohelper-scratch-')
    let aclCalled = false

    expect(() =>
      prepareWindowsRestrictedSandbox({
        support: { available: true },
        profile: 'workspace-write',
        workspaceRoot: workspace,
        cwd: workspace,
        scratchDir: scratch,
        config: normalizeSandboxConfig(),
        aclRunner: () => {
          aclCalled = true
          return { status: 0 }
        },
      }),
    ).toThrow(/fluxsbx-win\.exe/i)

    expect(aclCalled).toBe(false)
  })

  it('throws SandboxUnavailableError in SandboxManager when failIfUnavailable is enabled on win32 without helper', async () => {
    const workspace = makeTempDir('fluxsbx-win-mgr-')
    const manager = new SandboxManager({
      statusResolver: () => detectSandboxRuntimeStatus('win32'),
    })

    try {
      await expect(
        manager.prepareInvocation({
          executable: 'powershell.exe',
          args: ['-Command', 'git status'],
          cwd: workspace,
          workspaceRoot: workspace,
          profile: 'workspace-write',
          config: normalizeSandboxConfig({ failIfUnavailable: true }),
        }),
      ).rejects.toThrow(SandboxUnavailableError)
    } finally {
      await manager.shutdown()
    }
  })

  it('eliminates SUB_CONTAINERS_AND_OBJECTS_INHERIT in fluxsbx-win.c, bundles native/ in package.json, and runs build-native.mjs non-failingly', async () => {
    const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
    const winCSource = readFileSync(join(pkgRoot, 'native', 'fluxsbx-win.c'), 'utf8')
    expect(winCSource).toContain('ea.grfInheritance = NO_INHERITANCE;')
    expect(winCSource).not.toContain('ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;')

    const pkgJson = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8')) as {
      files: string[]
      scripts: Record<string, string>
    }
    expect(pkgJson.files).toContain('native/')
    expect(pkgJson.scripts.build).toContain('build-native.mjs')

    const { buildNativeHelpers } = await import('../../scripts/build-native.mjs')
    const linuxOk = buildNativeHelpers({
      platform: 'linux',
      nativeDir: join(pkgRoot, 'native'),
      runCompiler: () => ({ status: 0 }),
    })
    expect(linuxOk.built).toBe(true)

    const winNoCompiler = buildNativeHelpers({
      platform: 'win32',
      nativeDir: join(pkgRoot, 'native'),
      runCompiler: () => ({ status: null, error: new Error('ENOENT') }),
    })
    expect(winNoCompiler).toMatchObject({ built: false, skipped: true })
  })
})
