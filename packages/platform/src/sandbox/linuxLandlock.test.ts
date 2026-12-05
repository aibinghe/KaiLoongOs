import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  clearLinuxLandlockProbeCache,
  DEFAULT_LANDLOCK_READ_ONLY_SYSTEM_ROOTS,
  DEFAULT_LANDLOCK_WRITABLE_DEVICE_PATHS,
  detectLinuxLandlockSupport,
  isLandlockEnabledInLsm,
  prepareLinuxLandlockSandbox,
} from './linuxLandlock'
import type { PlatformSandboxConfig } from './types'

const tempDirs: string[] = []
afterEach(() => {
  clearLinuxLandlockProbeCache()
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

function makeSandboxConfig(overrides?: Partial<PlatformSandboxConfig>): PlatformSandboxConfig {
  return {
    enabled: true,
    failIfUnavailable: true,
    autoAllowSandboxedCommands: true,
    allowUnsandboxedCommands: false,
    excludedCommands: [],
    filesystem: {
      writableRoots: [],
      denyWrite: [],
      denyRead: [],
      allowRead: [],
      allowGitConfig: false,
      ...(overrides?.filesystem ?? {}),
    },
    network: {
      mode: 'isolated',
      allowedDomains: ['example.com'],
      deniedDomains: [],
      allowLocalBinding: false,
      allowUnixSockets: [],
      ...(overrides?.network ?? {}),
    },
    ...overrides,
    ...(overrides?.filesystem ? {
      filesystem: {
        writableRoots: [],
        denyWrite: [],
        denyRead: [],
        allowRead: [],
        allowGitConfig: false,
        ...overrides.filesystem,
      },
    } : {}),
    ...(overrides?.network ? {
      network: {
        mode: 'isolated',
        allowedDomains: ['example.com'],
        deniedDomains: [],
        allowLocalBinding: false,
        allowUnixSockets: [],
        ...overrides.network,
      },
    } : {}),
  }
}

describe('Linux Landlock LSM detection & ABI probing', () => {
  it('parses /sys/kernel/security/lsm text accurately', () => {
    expect(isLandlockEnabledInLsm('lockdown,capability,landlock,yama,apparmor\n')).toBe(true)
    expect(isLandlockEnabledInLsm('capability,yama,apparmor\n')).toBe(false)
    expect(isLandlockEnabledInLsm('')).toBe(false)
  })

  it('returns unavailable on non-Linux hosts without running probe', () => {
    let calls = 0
    const res = detectLinuxLandlockSupport({
      platform: 'darwin',
      helperPathOverride: '/usr/local/libexec/fluxsbx-linux-landlock',
      lsmTextOverride: 'capability,landlock,apparmor',
      probeRunner: () => {
        calls += 1
        return { status: 0, stdout: 'abi=4\n' }
      },
    })
    expect(res.available).toBe(false)
    expect(res.abiVersion).toBe(0)
    expect(res.supportsNetworkRestriction).toBe(false)
    expect(calls).toBe(0)
  })

  it('returns unavailable when Landlock is absent from /sys/kernel/security/lsm', () => {
    const res = detectLinuxLandlockSupport({
      platform: 'linux',
      helperPathOverride: '/usr/local/libexec/fluxsbx-linux-landlock',
      lsmTextOverride: 'capability,yama,apparmor',
      probeRunner: () => ({ status: 0, stdout: 'abi=4\n' }),
    })
    expect(res.available).toBe(false)
    expect(res.lsmEnabled).toBe(false)
    expect(res.reason).toContain('/sys/kernel/security/lsm')
  })

  it('reports ABI capability accurately across ABI v1..v3 (FS only) and ABI v4 (FS + TCP net)', () => {
    const abi3 = detectLinuxLandlockSupport({
      platform: 'linux',
      helperPathOverride: '/usr/local/libexec/fluxsbx-linux-landlock',
      lsmTextOverride: 'capability,landlock,apparmor',
      probeRunner: () => ({ status: 0, stdout: 'abi=3\n' }),
    })
    expect(abi3).toEqual({
      available: true,
      abiVersion: 3,
      helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
      supportsNetworkRestriction: false,
      lsmEnabled: true,
    })

    const abi4 = detectLinuxLandlockSupport({
      platform: 'linux',
      helperPathOverride: '/usr/local/libexec/fluxsbx-linux-landlock',
      lsmTextOverride: 'capability,landlock,apparmor',
      probeRunner: () => ({ status: 0, stdout: 'abi=4\n' }),
    })
    expect(abi4).toEqual({
      available: true,
      abiVersion: 4,
      helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
      supportsNetworkRestriction: true,
      lsmEnabled: true,
    })
  })

  it('fails closed when helper --probe exits non-zero or returns malformed output', () => {
    const failed = detectLinuxLandlockSupport({
      platform: 'linux',
      helperPathOverride: '/usr/local/libexec/fluxsbx-linux-landlock',
      lsmTextOverride: 'capability,landlock',
      probeRunner: () => ({ status: 1, stderr: 'Landlock unsupported (Function not implemented)\n' }),
    })
    expect(failed.available).toBe(false)
    expect(failed.reason).toContain('Function not implemented')

    const badOut = detectLinuxLandlockSupport({
      platform: 'linux',
      helperPathOverride: '/usr/local/libexec/fluxsbx-linux-landlock',
      lsmTextOverride: 'capability,landlock',
      probeRunner: () => ({ status: 0, stdout: 'unexpected\n' }),
    })
    expect(badOut.available).toBe(false)
    expect(badOut.reason).toContain('unrecognized output')
  })
})

describe('Linux Landlock sandbox preparation & CLI argument generation', () => {
  it('builds explicit RO system roots, RW workspace/scratch, isolated cache env vars, and proxy TCP port allowlist', () => {
    const workspace = makeTempDir('fluxsbx-ll-ws-')
    const scratch = makeTempDir('fluxsbx-ll-scratch-')
    const fakeHome = makeTempDir('fluxsbx-ll-home-')
    writeFileSync(join(workspace, 'package.json'), '{}')
    mkdirSync(join(fakeHome, '.npm'), { recursive: true })

    const compiled = prepareLinuxLandlockSandbox({
      helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
      abiVersion: 4,
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      homeDir: fakeHome,
      config: makeSandboxConfig({
        network: {
          mode: 'allowlist',
          allowedDomains: ['registry.npmjs.org'],
          deniedDomains: [],
          allowLocalBinding: false,
          allowUnixSockets: [],
        },
      }),
      proxyPorts: { httpPort: 43128, socksPort: 41080 },
    })

    expect(compiled.executable).toBe('/usr/local/libexec/fluxsbx-linux-landlock')
    expect(compiled.supportsNetworkRestriction).toBe(true)
    expect(compiled.writableRoots).toContain(workspace)
    expect(compiled.writableRoots).toContain(scratch)

    // Detected host toolchain cache (~/.npm) is mounted READ-ONLY, never RW
    expect(compiled.readOnlyRoots.some(p => p.endsWith('.npm'))).toBe(true)
    expect(compiled.writableRoots.some(p => p.endsWith('.npm'))).toBe(false)

    // Blanket $HOME is never granted read access
    expect(compiled.readOnlyRoots).not.toContain(homedir())
    expect(compiled.readOnlyRoots).not.toContain(fakeHome)
    for (const sysRoot of DEFAULT_LANDLOCK_READ_ONLY_SYSTEM_ROOTS) {
      expect(compiled.readOnlyRoots).toContain(sysRoot)
    }

    // Isolated cache env vars point into scratchDir (never poisoning host ~/.npm / ~/.cache)
    expect(compiled.extraEnv.NPM_CONFIG_CACHE).toContain(scratch)
    expect(compiled.extraEnv.PNPM_STORE_DIR).toContain(scratch)
    expect(compiled.extraEnv.PIP_CACHE_DIR).toContain(scratch)
    expect(compiled.extraEnv.UV_CACHE_DIR).toContain(scratch)
    expect(compiled.extraEnv.GOMODCACHE).toContain(scratch)

    const args = compiled.buildCommandArgs('/usr/bin/node', ['-e', 'console.log(1)'])
    expect(args).toContain('--deny-net')
    expect(args).not.toContain('--allow-local-bind')
    expect(args.slice(-4)).toEqual(['--', '/usr/bin/node', '-e', 'console.log(1)'])

    // Verify --allow-tcp-port flags for HTTP & SOCKS proxy ports
    expect(compiled.allowedTcpPorts).toEqual([43128, 41080])
    const portPairs: string[] = []
    for (let i = 0; i < args.length - 1; i += 1) {
      if (args[i] === '--allow-tcp-port') portPairs.push(args[i + 1]!)
    }
    expect(portPairs).toEqual(['43128', '41080'])

    // Verify safe char devices are writable (e.g. /dev/null)
    const rwValues: string[] = []
    for (let i = 0; i < args.length - 1; i += 1) {
      if (args[i] === '--rw') rwValues.push(args[i + 1]!)
    }
    for (const devPath of DEFAULT_LANDLOCK_WRITABLE_DEVICE_PATHS) {
      expect(rwValues).toContain(devPath)
    }

    // Default resource caps are emitted
    expect(args).toContain('--max-procs')
    expect(args).toContain('--max-fsize')
  })

  it('mounts workspace read-only in read-only profile and handles allowLocalBinding / open network / custom resource limits', () => {
    const workspace = makeTempDir('fluxsbx-ll-ro-ws-')
    const scratch = makeTempDir('fluxsbx-ll-ro-scratch-')

    const roCompiled = prepareLinuxLandlockSandbox({
      helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
      abiVersion: 4,
      profile: 'read-only',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: makeSandboxConfig({
        network: {
          mode: 'isolated',
          allowedDomains: [],
          deniedDomains: [],
          allowLocalBinding: true,
          allowUnixSockets: [],
        },
      }),
      resourceLimits: { maxProcesses: 128, maxFileSizeBytes: 64 * 1024 * 1024 },
    })

    expect(roCompiled.readOnlyRoots).toContain(workspace)
    expect(roCompiled.writableRoots).toEqual([scratch])
    const roArgs = roCompiled.buildCommandArgs('/bin/ls', ['-la'])
    expect(roArgs).toContain('--deny-net')
    expect(roArgs).toContain('--allow-local-bind')
    expect(roArgs).not.toContain('--allow-tcp-port')
    expect(roArgs).toContain('128')
    expect(roArgs).toContain(String(64 * 1024 * 1024))

    // Open network omits --deny-net; resourceLimits: false omits --max-procs / --max-fsize
    const openCompiled = prepareLinuxLandlockSandbox({
      helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
      abiVersion: 4,
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: makeSandboxConfig({
        network: {
          mode: 'open',
          allowedDomains: [],
          deniedDomains: [],
          allowLocalBinding: false,
          allowUnixSockets: [],
        },
      }),
      resourceLimits: false,
    })
    const openArgs = openCompiled.buildCommandArgs('/bin/true', [])
    expect(openArgs).not.toContain('--deny-net')
    expect(openArgs).not.toContain('--max-procs')
    expect(openArgs).not.toContain('--max-fsize')
  })

  it('rejects symlinked writable root components', () => {
    const workspace = makeTempDir('fluxsbx-ll-sym-ws-')
    const outside = makeTempDir('fluxsbx-ll-sym-out-')
    const scratch = makeTempDir('fluxsbx-ll-sym-scratch-')
    const symRoot = join(workspace, 'symlinked')
    symlinkSync(outside, symRoot)

    expect(() =>
      prepareLinuxLandlockSandbox({
        helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
        abiVersion: 4,
        profile: 'workspace-write',
        workspaceRoot: symRoot,
        cwd: symRoot,
        scratchDir: scratch,
        config: makeSandboxConfig(),
      }),
    ).toThrow(/symlinked writable sandbox root/i)
  })
})
