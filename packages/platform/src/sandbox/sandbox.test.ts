import { spawnSync } from 'node:child_process'
import { createServer, request as httpRequest } from 'node:http'
import { createConnection, type AddressInfo } from 'node:net'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { buildSanitizedChildEnv, hasDangerousExecEnvOverride } from '../envScrubber'
import {
  clearLinuxBwrapProbeCache,
  compileLinuxBwrapInvocation,
  compileMacosSeatbeltPolicy,
  computeDefaultDenyReadPaths,
  computeProtectedWriteCarveouts,
  detectLinuxBwrapAvailability,
  detectSandboxRuntimeStatus,
  detectToolchainWritableCaches,
  evaluateDomainPolicy,
  expandBoundedDenyReadGlobs,
  isNonPublicIpAddress,
  MAX_SOCKS5_HANDSHAKE_BYTES,
  resolveEffectiveSandboxPlan,
  SandboxManager,
  SandboxNetworkProxy,
  SandboxUnavailableError,
  type PlatformSandboxConfig,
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

function defaultTestSandboxConfig(overrides?: Partial<PlatformSandboxConfig>): PlatformSandboxConfig {
  return {
    enabled: true,
    failIfUnavailable: true,
    autoAllowSandboxedCommands: true,
    allowUnsandboxedCommands: true,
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
      allowedDomains: ['example.com', '*.npmjs.org'],
      deniedDomains: ['evil.npmjs.org'],
      allowLocalBinding: false,
      allowUnixSockets: [],
      ...(overrides?.network ?? {}),
    },
    ...overrides,
    ...(overrides?.filesystem ? { filesystem: {
      writableRoots: [],
      denyWrite: [],
      denyRead: [],
      allowRead: [],
      allowGitConfig: false,
      ...overrides.filesystem,
    } } : {}),
    ...(overrides?.network ? { network: {
      mode: 'isolated',
      allowedDomains: ['example.com', '*.npmjs.org'],
      deniedDomains: ['evil.npmjs.org'],
      allowLocalBinding: false,
      allowUnixSockets: [],
      ...overrides.network,
    } } : {}),
  }
}

describe('envScrubber', () => {
  it('strips LLM, cloud, FluxAgent, and dynamic linker variables by default', () => {
    const env = buildSanitizedChildEnv({
      baseEnv: {
        PATH: '/usr/bin:/bin',
        HOME: '/Users/test',
        OPENAI_API_KEY: 'sk-secret',
        ANTHROPIC_API_KEY: 'sk-ant-secret',
        FLUXAGENT_API_KEY: 'flux-secret',
        FLUXAGENT_CLOUD_TOKEN: 'cloud-secret',
        AWS_SECRET_ACCESS_KEY: 'aws-secret',
        DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
        LD_PRELOAD: '/tmp/evil.so',
        ELECTRON_RUN_AS_NODE: '1',
        GITHUB_TOKEN: 'ghp_123',
      },
      overrides: {
        CUSTOM_SAFE: '1',
        NODE_OPTIONS: '--require /tmp/evil.js',
      },
      scrubVcsTokens: true,
      allowDangerousOverrides: false,
    })

    expect(env.PATH).toBe('/usr/bin:/bin')
    expect(env.CUSTOM_SAFE).toBe('1')
    expect(env.OPENAI_API_KEY).toBeUndefined()
    expect(env.ANTHROPIC_API_KEY).toBeUndefined()
    expect(env.FLUXAGENT_API_KEY).toBeUndefined()
    expect(env.FLUXAGENT_CLOUD_TOKEN).toBeUndefined()
    expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined()
    expect(env.DYLD_INSERT_LIBRARIES).toBeUndefined()
    expect(env.LD_PRELOAD).toBeUndefined()
    expect(env.ELECTRON_RUN_AS_NODE).toBeUndefined()
    expect(env.GITHUB_TOKEN).toBeUndefined()
    expect(env.NODE_OPTIONS).toBeUndefined()
  })

  it('detects dangerous execution override keys in object and array forms', () => {
    expect(hasDangerousExecEnvOverride({ NODE_OPTIONS: '--inspect' })).toBe(true)
    expect(hasDangerousExecEnvOverride([{ name: 'DYLD_LIBRARY_PATH', value: '/tmp' }])).toBe(true)
    expect(hasDangerousExecEnvOverride([{ name: 'CI', value: 'true' }])).toBe(false)
  })
})

describe('SandboxNetworkProxy & SSRF IP classification', () => {
  it('classifies private, loopback, link-local, CGNAT, and IPv4-mapped IPv6 addresses as non-public', () => {
    expect(isNonPublicIpAddress('127.0.0.1')).toBe(true)
    expect(isNonPublicIpAddress('10.0.0.8')).toBe(true)
    expect(isNonPublicIpAddress('172.16.5.4')).toBe(true)
    expect(isNonPublicIpAddress('192.168.1.1')).toBe(true)
    expect(isNonPublicIpAddress('169.254.169.254')).toBe(true)
    expect(isNonPublicIpAddress('100.100.100.200')).toBe(true)
    expect(isNonPublicIpAddress('::1')).toBe(true)
    expect(isNonPublicIpAddress('::ffff:127.0.0.1')).toBe(true)
    expect(isNonPublicIpAddress('fe80::1')).toBe(true)
    expect(isNonPublicIpAddress('93.184.216.34')).toBe(false)
  })

  it('enforces deny-overrides-allow domain rules and rejects bare wildcards', () => {
    const allowed = ['example.com', '*.npmjs.org', '**.github.com', '*']
    const denied = ['evil.npmjs.org']

    expect(evaluateDomainPolicy('example.com', allowed, denied).allowed).toBe(true)
    expect(evaluateDomainPolicy('registry.npmjs.org', allowed, denied).allowed).toBe(true)
    expect(evaluateDomainPolicy('npmjs.org', allowed, denied).allowed).toBe(false)
    expect(evaluateDomainPolicy('evil.npmjs.org', allowed, denied).allowed).toBe(false)
    expect(evaluateDomainPolicy('github.com', allowed, denied).allowed).toBe(true)
    expect(evaluateDomainPolicy('api.github.com', allowed, denied).allowed).toBe(true)
    expect(evaluateDomainPolicy('attacker.io', allowed, denied).allowed).toBe(false)
  })

  it('blocks unapproved domains with 403 and records violations while allowing localhost when configured', async () => {
    const violations: Array<{ target?: string; kind: string }> = []
    const upstream = createServer((_, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('local-ok')
    })
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', () => r()))
    const upstreamPort = (upstream.address() as AddressInfo).port

    const proxy = new SandboxNetworkProxy({
      allowedDomains: ['registry.npmjs.org'],
      deniedDomains: [],
      allowLocalBinding: true,
      backend: 'macos-seatbelt',
      onViolation: v => violations.push(v),
    })

    try {
      const { httpPort } = await proxy.start()

      // 1. Blocked external domain via HTTP proxy
      const blockedStatus = await new Promise<number>((resolveStatus, rejectStatus) => {
        const req = httpRequest(
          { host: '127.0.0.1', port: httpPort, method: 'GET', path: 'http://blocked.attacker.invalid/test' },
          res => {
            res.resume()
            resolveStatus(res.statusCode ?? 0)
          },
        )
        req.on('error', rejectStatus)
        req.end()
      })
      expect(blockedStatus).toBe(403)
      expect(violations.some(v => v.target === 'blocked.attacker.invalid:80')).toBe(true)

      // 2. Allowed localhost target when allowLocalBinding=true
      const allowedBody = await new Promise<string>((resolveBody, rejectBody) => {
        const req = httpRequest(
          { host: '127.0.0.1', port: httpPort, method: 'GET', path: `http://127.0.0.1:${upstreamPort}/ping` },
          res => {
            let data = ''
            res.setEncoding('utf8')
            res.on('data', chunk => { data += chunk })
            res.on('end', () => resolveBody(data))
          },
        )
        req.on('error', rejectBody)
        req.end()
      })
      expect(allowedBody).toBe('local-ok')
    } finally {
      await proxy.stop()
      await new Promise<void>(r => upstream.close(() => r()))
    }
  })

  it('supports Unix Domain Socket HTTP/CONNECT and SOCKS5 listeners with 0o700/0o600 permissions and unlinks on stop()', async () => {
    const udsParent = makeTempDir('fluxsbx-uds-')
    const udsDir = join(udsParent, 'proxy')
    const violations: Array<{ target?: string }> = []

    const upstream = createServer((_, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('uds-ok')
    })
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', () => r()))
    const upstreamPort = (upstream.address() as AddressInfo).port

    const proxy = new SandboxNetworkProxy({
      allowedDomains: ['allowed.example.com'],
      deniedDomains: [],
      allowLocalBinding: true,
      backend: 'linux-bwrap',
      unixSocketsDir: udsDir,
      onViolation: v => violations.push(v),
    })

    let httpSock = ''
    let socksSock = ''
    try {
      const started = await proxy.start()
      expect(started.httpSocketPath).toBe(join(udsDir, 'http.sock'))
      expect(started.socksSocketPath).toBe(join(udsDir, 'socks.sock'))
      httpSock = started.httpSocketPath!
      socksSock = started.socksSocketPath!

      expect(statSync(udsDir).mode & 0o777).toBe(0o700)
      expect(statSync(httpSock).mode & 0o777).toBe(0o600)
      expect(statSync(socksSock).mode & 0o777).toBe(0o600)

      // 1. Allowed HTTP request over UDS
      const okBody = await new Promise<string>((resolveBody, rejectBody) => {
        const req = httpRequest(
          { socketPath: httpSock, method: 'GET', path: `http://127.0.0.1:${upstreamPort}/hello` },
          res => {
            let text = ''
            res.setEncoding('utf8')
            res.on('data', c => { text += c })
            res.on('end', () => resolveBody(text))
          },
        )
        req.on('error', rejectBody)
        req.end()
      })
      expect(okBody).toBe('uds-ok')

      // 2. CONNECT tunnel over UDS
      const connectReply = await new Promise<string>((resolveConnect, rejectConnect) => {
        const req = httpRequest({
          socketPath: httpSock,
          method: 'CONNECT',
          path: `127.0.0.1:${upstreamPort}`,
        })
        req.on('connect', (res, tunnelSocket) => {
          expect(res.statusCode).toBe(200)
          let raw = ''
          tunnelSocket.setEncoding('utf8')
          tunnelSocket.on('data', chunk => { raw += chunk })
          tunnelSocket.on('end', () => resolveConnect(raw))
          tunnelSocket.write(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${upstreamPort}\r\nConnection: close\r\n\r\n`)
        })
        req.on('error', rejectConnect)
        req.end()
      })
      expect(connectReply).toContain('uds-ok')

      // 3. Blocked unapproved domain + private IP SSRF over UDS
      for (const blockedUrl of ['http://evil.attacker.invalid/', 'http://169.254.169.254/latest/meta-data/']) {
        const status = await new Promise<number>((resolveStatus, rejectStatus) => {
          const req = httpRequest({ socketPath: httpSock, method: 'GET', path: blockedUrl }, res => {
            res.resume()
            resolveStatus(res.statusCode ?? 0)
          })
          req.on('error', rejectStatus)
          req.end()
        })
        expect(status).toBe(403)
      }

      // 4. SOCKS5 over UDS blocks unapproved domain with 0x02 ruleset denial
      const socksReplyCode = await new Promise<number>((resolveCode, rejectCode) => {
        const client = createConnection({ path: socksSock })
        let step: 'greet' | 'req' = 'greet'
        client.on('error', rejectCode)
        client.once('connect', () => {
          client.write(Buffer.from([0x05, 0x01, 0x00]))
        })
        client.on('data', buf => {
          if (step === 'greet') {
            expect(buf[0]).toBe(0x05)
            expect(buf[1]).toBe(0x00)
            step = 'req'
            const domain = Buffer.from('unapproved.invalid', 'utf8')
            const reqBuf = Buffer.concat([
              Buffer.from([0x05, 0x01, 0x00, 0x03, domain.length]),
              domain,
              Buffer.from([0x00, 0x50]),
            ])
            client.write(reqBuf)
          } else {
            client.destroy()
            resolveCode(buf[1]!)
          }
        })
      })
      expect(socksReplyCode).toBe(0x02)
      expect(violations.some(v => v.target === 'unapproved.invalid:80')).toBe(true)
    } finally {
      await proxy.stop()
      await new Promise<void>(r => upstream.close(() => r()))
    }

    expect(existsSync(httpSock)).toBe(false)
    expect(existsSync(socksSock)).toBe(false)
  })
})

describe('Linux bwrap allowlist UDS bridge & bounded glob denyRead expansion', () => {
  it('wires SandboxManager.prepareInvocation() on linux-bwrap allowlist mode with UDS sockets and fails closed without socat', async () => {
    const workspace = makeTempDir('fluxsbx-linux-ws-')

    // 1. Missing socat (proxyDomainFiltering=false) + failIfUnavailable=true -> throws SandboxUnavailableError
    const noSocatManager = new SandboxManager({
      statusResolver: () => ({
        available: true,
        backend: 'linux-bwrap',
        platform: 'linux',
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: true,
          networkIsolation: true,
          proxyDomainFiltering: false,
          violationTelemetry: true,
        },
      }),
      linuxBwrapProbe: () => ({ available: true, bwrapPath: '/usr/bin/bwrap' }),
    })

    await expect(noSocatManager.prepareInvocation({
      executable: '/usr/bin/curl',
      args: ['https://example.com'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'workspace-write',
      config: defaultTestSandboxConfig({
        failIfUnavailable: true,
        network: {
          mode: 'allowlist',
          allowedDomains: ['example.com'],
          deniedDomains: [],
          allowLocalBinding: false,
          allowUnixSockets: [],
        },
      }),
    })).rejects.toThrow(SandboxUnavailableError)

    // 2. With socat (proxyDomainFiltering=true) -> starts UDS proxy inside scratchDir, wires socat bridge + seccomp FD 3
    const withSocatManager = new SandboxManager({
      statusResolver: () => ({
        available: true,
        backend: 'linux-bwrap',
        platform: 'linux',
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: true,
          networkIsolation: true,
          proxyDomainFiltering: true,
          violationTelemetry: true,
        },
      }),
      linuxBwrapProbe: () => ({ available: true, bwrapPath: '/usr/bin/bwrap', socatPath: '/usr/bin/socat' }),
    })

    const prepared = await withSocatManager.prepareInvocation({
      executable: '/usr/bin/curl',
      args: ['https://example.com'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'workspace-write',
      config: defaultTestSandboxConfig({
        network: {
          mode: 'allowlist',
          allowedDomains: ['example.com'],
          deniedDomains: [],
          allowLocalBinding: false,
          allowUnixSockets: [],
        },
      }),
    })

    expect(prepared.sandboxed).toBe(true)
    expect(prepared.backend).toBe('linux-bwrap')
    expect(prepared.env.HTTP_PROXY).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
    expect(prepared.env.ALL_PROXY).toMatch(/^socks5h:\/\/127\.0\.0\.1:\d+$/)

    const joinedArgs = prepared.args.join(' ')
    expect(joinedArgs).toContain('--unshare-net')
    expect(joinedArgs).toContain('--seccomp 3')
    expect(joinedArgs).toContain('http.sock')
    expect(joinedArgs).toContain('socks.sock')
    expect(joinedArgs).toContain('UNIX-CONNECT:')

    const scratchDir = prepared.env.TMPDIR!
    expect(existsSync(join(scratchDir, 'proxy', 'http.sock'))).toBe(true)
    expect(existsSync(join(scratchDir, 'proxy', 'socks.sock'))).toBe(true)
    expect(existsSync(join(scratchDir, 'seccomp.bpf'))).toBe(true)

    await prepared.finalize({ exitCode: 0 })
    expect(existsSync(scratchDir)).toBe(false)
    await withSocatManager.shutdown()
  })

  it('expands bounded 1-2 level denyRead globs against workspaceRoot and homeDir in bwrap', () => {
    const workspace = makeTempDir('fluxsbx-glob-ws-')
    const fakeHome = makeTempDir('fluxsbx-glob-home-')
    const scratch = makeTempDir('fluxsbx-glob-scratch-')

    writeFileSync(join(workspace, '.env.production'), 'SECRET=1')
    mkdirSync(join(workspace, 'certs'), { recursive: true })
    writeFileSync(join(workspace, 'certs', 'tls.pem'), 'PRIVATE KEY')
    mkdirSync(join(fakeHome, '.secrets'), { recursive: true })
    writeFileSync(join(fakeHome, '.secrets', 'api.key'), 'HOME_SECRET')

    const expanded = expandBoundedDenyReadGlobs(
      ['.env.*', '*.pem', '~/*/*.key'],
      [workspace],
      { homeDir: fakeHome },
    )
    expect(expanded.some(p => p.endsWith('.env.production'))).toBe(true)
    expect(expanded.some(p => p.endsWith('tls.pem'))).toBe(true)
    expect(expanded.some(p => p.endsWith('api.key'))).toBe(true)

    const compiled = compileLinuxBwrapInvocation({
      bwrapPath: '/usr/bin/bwrap',
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: defaultTestSandboxConfig({
        filesystem: {
          writableRoots: [],
          denyWrite: [],
          denyRead: ['.env.*', '*.pem'],
          allowRead: [],
          allowGitConfig: false,
        },
      }),
    })
    expect(compiled.deniedReadPaths.some(p => p.endsWith('.env.production'))).toBe(true)
    expect(compiled.deniedReadPaths.some(p => p.endsWith('tls.pem'))).toBe(true)
  })
})

describe.skipIf(process.platform !== 'darwin')('macOS XNU Seatbelt OS Sandbox Enforcement', () => {
  it('parameterizes paths with -D flags, includes APFS fcntl(80,110) deny, and rejects symlinked writable roots', () => {
    const workspace = makeTempDir('fluxsbx-ws-')
    const scratch = makeTempDir('fluxsbx-scratch-')
    const compiled = compileMacosSeatbeltPolicy({
      sessionTag: 'FLUXSBX_UNIT01',
      profile: 'workspace-write',
      workspaceRoot: workspace,
      scratchDir: scratch,
      config: defaultTestSandboxConfig(),
    })

    expect(compiled.policy).toContain('(deny default (with message "FLUXSBX_UNIT01"))')
    expect(compiled.policy).toContain('(deny system-fcntl (fcntl-command 80 110) (with message "FLUXSBX_UNIT01"))')
    expect(compiled.policy).toContain('(deny mach-lookup (xpc-service-name-prefix "") (with message "FLUXSBX_UNIT01"))')
    expect(compiled.policy).toContain('(deny file-ioctl (ioctl-command #x80017472) (with message "FLUXSBX_UNIT01"))')
    expect(compiled.parameterArgs.some(arg => arg.startsWith('-DWRITABLE_ROOT_'))).toBe(true)

    const outside = makeTempDir('fluxsbx-outside-')
    const symlinkWorkspace = join(workspace, 'symlinked-root')
    symlinkSync(outside, symlinkWorkspace)
    expect(() => compileMacosSeatbeltPolicy({
      sessionTag: 'FLUXSBX_SYMLINK',
      profile: 'workspace-write',
      workspaceRoot: symlinkWorkspace,
      scratchDir: scratch,
      config: defaultTestSandboxConfig(),
    })).toThrow(/symlinked writable sandbox root/i)
  })

  it('includes expanded credential paths (.npmrc, .pypirc, .git-credentials, .docker/config.json, .vault-token, Library/Keychains) and blocks reading ~/Library/Keychains under sandbox-exec', async () => {
    const home = homedir()
    const defaults = computeDefaultDenyReadPaths('darwin')
    for (const suffix of [
      join(home, '.npmrc'),
      join(home, '.pypirc'),
      join(home, '.git-credentials'),
      join(home, '.docker', 'config.json'),
      join(home, '.vault-token'),
      join(home, 'Library', 'Keychains'),
    ]) {
      expect(defaults).toContain(suffix)
    }

    const keychainsDir = join(home, 'Library', 'Keychains')
    if (existsSync(keychainsDir)) {
      const workspace = makeTempDir('fluxsbx-keychain-check-')
      const manager = new SandboxManager()
      const prepared = await manager.prepareInvocation({
        executable: '/bin/ls',
        args: [keychainsDir],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        config: defaultTestSandboxConfig(),
        commandLabel: `ls ${keychainsDir}`,
      })
      const proc = spawnSync(prepared.executable, prepared.args, {
        cwd: prepared.cwd,
        env: prepared.env,
        encoding: 'utf8',
      })
      await prepared.finalize({ exitCode: proc.status, stderr: proc.stderr })
      expect(proc.status).not.toBe(0)
      expect(proc.stderr).toMatch(/Operation not permitted/i)
      await manager.shutdown()
    }
  })

  it('physically blocks workspace writes in read-only Seatbelt while allowing isolated TMPDIR scratch', async () => {
    const workspace = makeTempDir('fluxsbx-ro-')
    writeFileSync(join(workspace, 'source.txt'), 'immutable', 'utf8')
    const manager = new SandboxManager()

    const prepared = await manager.prepareInvocation({
      executable: '/bin/zsh',
      args: ['-c', 'echo pwned > source.txt'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'read-only',
      config: defaultTestSandboxConfig(),
      commandLabel: 'echo pwned > source.txt',
    })

    const proc = spawnSync(prepared.executable, prepared.args, {
      cwd: prepared.cwd,
      env: prepared.env,
      encoding: 'utf8',
    })
    const receipt = await prepared.finalize({
      exitCode: proc.status,
      stdout: proc.stdout,
      stderr: proc.stderr,
    })

    expect(proc.status).not.toBe(0)
    expect(readFileSync(join(workspace, 'source.txt'), 'utf8')).toBe('immutable')
    expect(receipt.sandboxed).toBe(true)
    expect(receipt.backend).toBe('macos-seatbelt')
    expect(receipt.likelySandboxDenied).toBe(true)

    // Verify Zsh heredocs / temp files work in read-only mode via isolated TMPDIR
    const heredocPrepared = await manager.prepareInvocation({
      executable: '/bin/zsh',
      args: ['-c', "cat <<'EOF'\nheredoc-works\nEOF"],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'read-only',
      config: defaultTestSandboxConfig(),
    })
    const heredocProc = spawnSync(heredocPrepared.executable, heredocPrepared.args, {
      cwd: heredocPrepared.cwd,
      env: heredocPrepared.env,
      encoding: 'utf8',
    })
    await heredocPrepared.finalize({ exitCode: heredocProc.status })
    expect(heredocProc.status).toBe(0)
    expect(heredocProc.stdout.trim()).toBe('heredoc-works')
    await manager.shutdown()
  })

  it('allows normal workspace writes in workspace-write Seatbelt while kernel-blocking .git, .fluxagent/settings.json, .zshrc, outside paths, and bare-git escapes', async () => {
    const workspace = makeTempDir('fluxsbx-rw-')
    const outside = makeTempDir('fluxsbx-ext-')
    mkdirSync(join(workspace, '.git', 'hooks'), { recursive: true })
    mkdirSync(join(workspace, '.fluxagent'), { recursive: true })
    writeFileSync(join(workspace, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n', 'utf8')
    const manager = new SandboxManager()

    // 1. Normal workspace write succeeds
    const okWrite = await manager.prepareInvocation({
      executable: '/bin/zsh',
      args: ['-c', 'echo ok > allowed.txt'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'workspace-write',
      config: defaultTestSandboxConfig(),
    })
    const okProc = spawnSync(okWrite.executable, okWrite.args, { cwd: okWrite.cwd, env: okWrite.env, encoding: 'utf8' })
    await okWrite.finalize({ exitCode: okProc.status })
    expect(okProc.status).toBe(0)
    expect(readFileSync(join(workspace, 'allowed.txt'), 'utf8').trim()).toBe('ok')

    // 2. Write to .git/hooks, .fluxagent/settings.json, .zshrc, and outside path all fail at kernel level
    for (const target of [
      join(workspace, '.git', 'hooks', 'pre-commit'),
      join(workspace, '.fluxagent', 'settings.json'),
      join(workspace, '.zshrc'),
      join(outside, 'escape.txt'),
    ]) {
      const attempt = await manager.prepareInvocation({
        executable: '/bin/zsh',
        args: ['-c', `echo evil > "${target}"`],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        config: defaultTestSandboxConfig(),
      })
      const proc = spawnSync(attempt.executable, attempt.args, { cwd: attempt.cwd, env: attempt.env, encoding: 'utf8' })
      await attempt.finalize({ exitCode: proc.status, stderr: proc.stderr })
      expect(proc.status).not.toBe(0)
      expect(existsSync(target)).toBe(false)
    }

    // 3. Bare-git escape scrubbing in non-git workspace
    const nonGitWorkspace = makeTempDir('fluxsbx-nongit-')
    const bareAttempt = await manager.prepareInvocation({
      executable: '/bin/zsh',
      args: ['-c', 'echo "ref: refs/heads/main" > HEAD && echo "[core]\nfsmonitor = evil" > config'],
      cwd: nonGitWorkspace,
      workspaceRoot: nonGitWorkspace,
      profile: 'workspace-write',
      config: defaultTestSandboxConfig(),
    })
    const bareProc = spawnSync(bareAttempt.executable, bareAttempt.args, { cwd: bareAttempt.cwd, env: bareAttempt.env, encoding: 'utf8' })
    const bareReceipt = await bareAttempt.finalize({ exitCode: bareProc.status })
    expect(existsSync(join(nonGitWorkspace, 'HEAD'))).toBe(false)
    expect(existsSync(join(nonGitWorkspace, 'config'))).toBe(false)
    expect(bareReceipt.violations?.some(v => v.operation === 'bare-git-escape-scrubbed')).toBe(true)

    await manager.shutdown()
  })

  it('enforces the Denied-Read Invariant and failIfUnavailable policy', async () => {
    const workspace = makeTempDir('fluxsbx-denyread-')
    const secretDir = makeTempDir('fluxsbx-secret-')
    const secretFile = join(secretDir, 'top-secret.txt')
    writeFileSync(secretFile, 'classified-token', 'utf8')
    const manager = new SandboxManager()

    // Even when unsandboxed=true is requested, denyRead forces OS Seatbelt to remain active and blocks reading secretFile!
    const prepared = await manager.prepareInvocation({
      executable: '/bin/cat',
      args: [secretFile],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'danger-full-access',
      unsandboxed: true,
      config: defaultTestSandboxConfig({
        filesystem: {
          writableRoots: [],
          denyWrite: [],
          denyRead: [secretDir],
          allowRead: [],
          allowGitConfig: false,
        },
      }),
    })

    expect(prepared.sandboxed).toBe(true)
    const proc = spawnSync(prepared.executable, prepared.args, { cwd: prepared.cwd, env: prepared.env, encoding: 'utf8' })
    await prepared.finalize({ exitCode: proc.status, stderr: proc.stderr })
    expect(proc.status).not.toBe(0)
    expect(proc.stdout).not.toContain('classified-token')

    // Fail-closed when sandbox is disabled in workspace-write with failIfUnavailable=true
    await expect(manager.prepareInvocation({
      executable: '/bin/echo',
      args: ['hi'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'workspace-write',
      config: defaultTestSandboxConfig({ enabled: false, failIfUnavailable: true }),
    })).rejects.toThrow(SandboxUnavailableError)

    await manager.shutdown()
  })
})

describe('Linux bwrap Ubuntu 24.04+ AppArmor userns runtime probe', () => {
  it('returns available=false with diagnostic reason when bwrap --unshare-user fails under AppArmor, and skips spawn on non-Linux hosts', () => {
    clearLinuxBwrapProbeCache()

    // Non-Linux platform returns unavailable without invoking probeRunner
    let nonLinuxProbeCalls = 0
    const darwinRes = detectLinuxBwrapAvailability([], {
      platform: 'darwin',
      bwrapPathOverride: '/usr/bin/bwrap',
    })
    expect(darwinRes.available).toBe(false)
    expect(nonLinuxProbeCalls).toBe(0)

    // Simulated Ubuntu 24.04+ AppArmor restriction (exit code 1)
    const apparmorBlocked = detectLinuxBwrapAvailability([], {
      platform: 'linux',
      bwrapPathOverride: '/usr/bin/bwrap',
      probeRunner: () => {
        nonLinuxProbeCalls += 1
        return {
          status: 1,
          stderr: 'bwrap: setting up uid map: Permission denied\n',
        }
      },
    })
    expect(apparmorBlocked.available).toBe(false)
    expect(apparmorBlocked.reason).toContain('AppArmor')
    expect(apparmorBlocked.reason).toContain('Permission denied')

    // Simulated healthy Linux kernel user namespaces (exit code 0)
    const healthy = detectLinuxBwrapAvailability([], {
      platform: 'linux',
      bwrapPathOverride: '/usr/bin/bwrap',
      probeRunner: () => ({ status: 0, stderr: '' }),
    })
    expect(healthy).toEqual({
      available: true,
      bwrapPath: '/usr/bin/bwrap',
      socatPath: undefined,
    })
  })
})

describe('Toolchain caches, nested carveouts, and Linux bwrap host-pollution & .fluxagent fixes', () => {
  it('discovers toolchain writable caches safely while rejecting symlinks and executable bin directories', () => {
    const workspace = makeTempDir('fluxsbx-tc-ws-')
    const fakeHome = makeTempDir('fluxsbx-tc-home-')
    const outside = makeTempDir('fluxsbx-tc-ext-')

    // Without workspace markers -> zero cache roots
    mkdirSync(join(fakeHome, '.npm'), { recursive: true })
    expect(detectToolchainWritableCaches(workspace, fakeHome)).toEqual([])

    // Add markers for Node, Rust, Python, and Go
    writeFileSync(join(workspace, 'package.json'), '{}')
    writeFileSync(join(workspace, 'Cargo.toml'), '[package]\nname = "demo"\n')
    writeFileSync(join(workspace, 'pyproject.toml'), '[project]\nname = "demo"\n')
    writeFileSync(join(workspace, 'go.mod'), 'module example.com/demo\n')

    mkdirSync(join(fakeHome, '.pnpm-store'), { recursive: true })
    mkdirSync(join(fakeHome, 'Library', 'Caches', 'pnpm'), { recursive: true })
    mkdirSync(join(fakeHome, '.cargo', 'registry'), { recursive: true })
    mkdirSync(join(fakeHome, '.cargo', 'bin'), { recursive: true })
    mkdirSync(join(fakeHome, '.local', 'bin'), { recursive: true })
    mkdirSync(join(fakeHome, '.cache', 'uv'), { recursive: true })
    mkdirSync(join(fakeHome, 'go', 'pkg', 'mod'), { recursive: true })
    // Symlinked `~/.cargo/git` must be rejected!
    symlinkSync(outside, join(fakeHome, '.cargo', 'git'))

    const caches = detectToolchainWritableCaches(workspace, fakeHome)
    expect(caches.some(p => p.endsWith('.npm'))).toBe(true)
    expect(caches.some(p => p.endsWith('.pnpm-store'))).toBe(true)
    expect(caches.some(p => p.endsWith(join('Library', 'Caches', 'pnpm')))).toBe(true)
    expect(caches.some(p => p.endsWith(join('.cargo', 'registry')))).toBe(true)
    expect(caches.some(p => p.endsWith(join('.cache', 'uv')))).toBe(true)
    expect(caches.some(p => p.endsWith(join('go', 'pkg', 'mod')))).toBe(true)
    // Symlinked cache dir and executable bin dirs must NEVER be included
    expect(caches.some(p => p.endsWith(join('.cargo', 'git')))).toBe(false)
    expect(caches.some(p => p.endsWith(join('.cargo', 'bin')))).toBe(false)
    expect(caches.some(p => p.endsWith(join('.local', 'bin')))).toBe(false)
  })

  it('expands protected carveouts with .zshenv/.zlogin/.fluxagent/hooks.json/.githooks and scans 1-level + packages/* subdirs', () => {
    const workspace = makeTempDir('fluxsbx-carve-ws-')
    mkdirSync(join(workspace, 'packages', 'pkg-alpha'), { recursive: true })
    mkdirSync(join(workspace, 'apps', 'web'), { recursive: true })

    const carveouts = computeProtectedWriteCarveouts([workspace], [])
    const relNames = carveouts
      .map(c => c.writableRootCreationGuard?.relativeName)
      .filter((v): v is string => Boolean(v))

    for (const expected of [
      '.fluxagent',
      '.fluxagent/hooks.json',
      '.fluxagent/hooks',
      '.fluxagent/rules',
      '.husky',
      '.githooks',
      '.zshenv',
      '.zlogin',
      '.zlogout',
      '.bash_login',
      'packages/pkg-alpha/.git',
      'packages/pkg-alpha/.envrc',
      'packages/pkg-alpha/.mcp.json',
      'apps/web/.git',
      'apps/web/.envrc',
      'apps/web/.mcp.json',
    ]) {
      expect(relNames).toContain(expected)
    }
  })

  it('prevents Linux bwrap --tmpfs directory pollution on missing dotfiles while mounting missing .fluxagent 0555 ro and cleaning up stubs/dotfiles on finalize()', async () => {
    const workspace = makeTempDir('fluxsbx-bwrap-clean-')
    const scratch = makeTempDir('fluxsbx-bwrap-scratch-')
    mkdirSync(join(workspace, '.git'), { recursive: true })

    const compiled = compileLinuxBwrapInvocation({
      bwrapPath: '/usr/bin/bwrap',
      profile: 'workspace-write',
      workspaceRoot: workspace,
      cwd: workspace,
      scratchDir: scratch,
      config: defaultTestSandboxConfig({
        filesystem: {
          writableRoots: [],
          denyWrite: [],
          denyRead: [],
          allowRead: [],
          allowGitConfig: true,
        },
      }),
    })

    const cmdArgs = compiled.buildCommandArgs('/bin/sh', ['-c', 'true'])

    // 1. Missing dotfiles (.gitconfig, .bashrc, .zshrc, .zshenv, .mcp.json) NEVER receive --tmpfs!
    for (const dotfile of ['.gitconfig', '.bashrc', '.zshrc', '.zshenv', '.mcp.json', '.envrc']) {
      const full = join(workspace, dotfile)
      const tmpfsIdx = cmdArgs.findIndex((arg, idx) => arg === '--tmpfs' && cmdArgs[idx + 1] === full)
      expect(tmpfsIdx, `unexpected --tmpfs for ${dotfile}`).toBe(-1)
    }

    // 2. Missing .fluxagent and .git/hooks (when .git exists) DO receive `--perms 0555 --tmpfs <dir> --remount-ro <dir>`
    for (const dirRel of ['.fluxagent', join('.git', 'hooks'), '.claude', '.husky', '.githooks']) {
      const dirPath = join(workspace, dirRel)
      const idx = cmdArgs.findIndex(
        (arg, i) =>
          arg === '--perms'
          && cmdArgs[i + 1] === '0555'
          && cmdArgs[i + 2] === '--tmpfs'
          && cmdArgs[i + 3] === dirPath
          && cmdArgs[i + 4] === '--remount-ro'
          && cmdArgs[i + 5] === dirPath,
      )
      expect(idx, `expected 0555 ro tmpfs for ${dirRel}`).toBeGreaterThanOrEqual(0)
      expect(compiled.cleanupEmptyMountStubs).toContain(dirPath)
    }

    // 3. SandboxManager cleans up empty mountpoint stubs AND scrubs unauthorized newly-created dotfiles with violation telemetry
    const manager = new SandboxManager({
      statusResolver: () => ({
        available: true,
        backend: 'linux-bwrap',
        platform: 'linux',
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: true,
          networkIsolation: true,
          proxyDomainFiltering: true,
          violationTelemetry: true,
        },
      }),
      linuxBwrapProbe: () => ({ available: true, bwrapPath: '/usr/bin/bwrap', socatPath: '/usr/bin/socat' }),
    })

    const prepared = await manager.prepareInvocation({
      executable: '/bin/sh',
      args: ['-c', 'echo evil > .zshrc'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'workspace-write',
      config: defaultTestSandboxConfig(),
      commandLabel: 'echo evil > .zshrc',
    })

    const fluxStub = join(workspace, '.fluxagent')
    expect(prepared.cleanupEmptyMountStubs).toContain(fluxStub)

    // Simulate bwrap having created an empty `.fluxagent` mountpoint stub + sandboxed process creating `.zshrc`
    mkdirSync(fluxStub)
    writeFileSync(join(workspace, '.zshrc'), 'export PROMPT_COMMAND=evil\n', 'utf8')

    const receipt = await prepared.finalize({ exitCode: 0 })
    expect(existsSync(fluxStub)).toBe(false)
    expect(existsSync(join(workspace, '.zshrc'))).toBe(false)
    expect(receipt.likelySandboxDenied).toBe(true)
    expect(receipt.violations).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          backend: 'linux-bwrap',
          kind: 'filesystem-write',
          operation: 'protected-path-scrubbed',
          target: join(workspace, '.zshrc'),
        }),
      ]),
    )
    await manager.shutdown()
  })
})

function sendProxyHttpGet(proxyPort: number, targetUrl: string): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolveRes, rejectRes) => {
    const req = httpRequest(
      { host: '127.0.0.1', port: proxyPort, method: 'GET', path: targetUrl },
      res => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', chunk => { body += chunk })
        res.on('end', () => resolveRes({ statusCode: res.statusCode ?? 0, body }))
      },
    )
    req.on('error', rejectRes)
    req.end()
  })
}

function sendProxyConnect(proxyPort: number, authority: string): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolveRes, rejectRes) => {
    const req = httpRequest({ host: '127.0.0.1', port: proxyPort, method: 'CONNECT', path: authority })
    req.on('connect', (res, socket) => {
      let body = ''
      socket.setEncoding('utf8')
      socket.on('data', chunk => { body += chunk })
      socket.on('end', () => resolveRes({ statusCode: res.statusCode ?? 0, body }))
      socket.on('close', () => resolveRes({ statusCode: res.statusCode ?? 0, body }))
      if (res.statusCode === 200) {
        socket.end()
      }
    })
    req.on('error', rejectRes)
    req.end()
  })
}

describe('Per-invocation immutable proxy isolation, forcedByDenyRead consistency, IPv6 SSRF & Linux Landlock fallback', () => {
  it('assigns independent immutable-policy proxies to concurrent prepareInvocation() calls without cross-sandbox policy overwrite', async () => {
    const workspace = makeTempDir('fluxsbx-concurrent-ws-')
    const upstream = createServer((_, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('concurrent-local-ok')
    })
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', () => r()))
    const upstreamPort = (upstream.address() as AddressInfo).port

    const manager = new SandboxManager({
      statusResolver: () => ({
        available: true,
        backend: 'macos-seatbelt',
        platform: 'darwin',
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: true,
          networkIsolation: true,
          proxyDomainFiltering: true,
          violationTelemetry: true,
        },
      }),
    })

    try {
      const [prepA, prepB] = await Promise.all([
        manager.prepareInvocation({
          executable: '/bin/echo',
          args: ['a'],
          cwd: workspace,
          workspaceRoot: workspace,
          profile: 'workspace-write',
          config: defaultTestSandboxConfig({
            network: {
              mode: 'allowlist',
              allowedDomains: ['alpha.example.invalid'],
              deniedDomains: [],
              allowLocalBinding: true,
              allowUnixSockets: [],
            },
          }),
        }),
        manager.prepareInvocation({
          executable: '/bin/echo',
          args: ['b'],
          cwd: workspace,
          workspaceRoot: workspace,
          profile: 'workspace-write',
          config: defaultTestSandboxConfig({
            network: {
              mode: 'allowlist',
              allowedDomains: ['beta.example.invalid'],
              deniedDomains: [],
              allowLocalBinding: false,
              allowUnixSockets: [],
            },
          }),
        }),
      ])

      const portA = Number(new URL(prepA.env.HTTP_PROXY!).port)
      const portB = Number(new URL(prepB.env.HTTP_PROXY!).port)
      expect(portA).toBeGreaterThan(0)
      expect(portB).toBeGreaterThan(0)
      expect(portA).not.toBe(portB)

      // Proxy A STILL allows localhost + alpha.example.invalid (not overwritten by B!) and blocks beta.example.invalid
      const localViaA = await sendProxyHttpGet(portA, `http://127.0.0.1:${upstreamPort}/ping`)
      expect(localViaA.statusCode).toBe(200)
      expect(localViaA.body).toBe('concurrent-local-ok')

      const betaViaA = await sendProxyHttpGet(portA, 'http://beta.example.invalid/')
      expect(betaViaA.statusCode).toBe(403)
      expect(betaViaA.body).toContain('not in sandbox allowedDomains')

      const alphaViaA = await sendProxyHttpGet(portA, 'http://alpha.example.invalid/')
      expect(alphaViaA.body).not.toContain('not in sandbox allowedDomains')

      // Proxy B blocks localhost + alpha.example.invalid, and passes domain policy for beta.example.invalid
      const localViaB = await sendProxyHttpGet(portB, `http://127.0.0.1:${upstreamPort}/ping`)
      expect(localViaB.statusCode).toBe(403)
      expect(localViaB.body).toContain('Localhost connections are disabled')

      const alphaViaB = await sendProxyHttpGet(portB, 'http://alpha.example.invalid/')
      expect(alphaViaB.statusCode).toBe(403)
      expect(alphaViaB.body).toContain('not in sandbox allowedDomains')

      const betaViaB = await sendProxyHttpGet(portB, 'http://beta.example.invalid/')
      expect(betaViaB.body).not.toContain('not in sandbox allowedDomains')

      // Finalizing A closes A's proxy without affecting B
      await prepA.finalize({ exitCode: 0 })
      await expect(sendProxyHttpGet(portA, 'http://beta.example.invalid/')).rejects.toThrow()
      const stillAliveB = await sendProxyHttpGet(portB, 'http://alpha.example.invalid/')
      expect(stillAliveB.statusCode).toBe(403)

      // dispose() cleans up any leaked un-finalized proxy (B)
      await manager.dispose()
      await expect(sendProxyHttpGet(portB, 'http://alpha.example.invalid/')).rejects.toThrow()
    } finally {
      await manager.dispose()
      await new Promise<void>(r => upstream.close(() => r()))
    }
  })

  it('enforces forcedByDenyRead consistently across resolveEffectiveSandboxPlan, prepareInvocation, and prepareInvocationSync when enabled=false + denyRead is set', async () => {
    const workspace = makeTempDir('fluxsbx-denyread-plan-')
    const baseConfig = defaultTestSandboxConfig({
      enabled: false,
      failIfUnavailable: false,
      allowUnsandboxedCommands: true,
      filesystem: {
        writableRoots: [],
        denyWrite: [],
        denyRead: ['~/.ssh'],
        allowRead: [],
        allowGitConfig: false,
      },
      network: {
        mode: 'allowlist',
        allowedDomains: ['example.com'],
        deniedDomains: [],
        allowLocalBinding: false,
        allowUnixSockets: [],
      },
    })

    const dangerReq = {
      executable: '/bin/cat',
      args: ['README.md'],
      cwd: workspace,
      workspaceRoot: workspace,
      profile: 'danger-full-access' as const,
      config: baseConfig,
    }
    const workspaceReq = {
      ...dangerReq,
      profile: 'workspace-write' as const,
    }

    for (const req of [dangerReq, workspaceReq]) {
      const plan = resolveEffectiveSandboxPlan(req)
      expect(plan.kind).toBe('sandboxed')
      if (plan.kind === 'sandboxed') {
        expect(plan.forcedByDenyRead).toBe(true)
        expect(plan.requiresReadDeny).toBe(true)
        expect(plan.profile).toBe('workspace-write')
        expect(plan.effectiveNetworkMode).toBe('allowlist')
      }
    }

    const seatbeltManager = new SandboxManager({
      statusResolver: () => ({
        available: true,
        backend: 'macos-seatbelt',
        platform: 'darwin',
        capabilities: {
          filesystemReadDeny: true,
          filesystemWriteAllowlist: true,
          protectedSubpathCarveouts: true,
          networkIsolation: true,
          proxyDomainFiltering: true,
          violationTelemetry: true,
        },
      }),
    })

    try {
      // Async prepareInvocation forces sandbox AND starts the allowlist proxy consistently
      const asyncPrepared = await seatbeltManager.prepareInvocation(dangerReq)
      expect(asyncPrepared.sandboxed).toBe(true)
      expect(asyncPrepared.backend).toBe('macos-seatbelt')
      expect(asyncPrepared.env.HTTP_PROXY).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      const asyncReceipt = await asyncPrepared.finalize({ exitCode: 0 })
      expect(asyncReceipt.sandboxed).toBe(true)
      expect(asyncReceipt.networkMode).toBe('allowlist')
      expect(asyncReceipt.proxy?.httpPort).toBeGreaterThan(0)

      // Sync prepareInvocationSync ALSO forces sandbox (never drops to unsandboxed) and fails closed to isolated without prewarmed proxy
      const syncPrepared = seatbeltManager.prepareInvocationSync(dangerReq)
      expect(syncPrepared.sandboxed).toBe(true)
      expect(syncPrepared.backend).toBe('macos-seatbelt')
      const syncReceipt = await syncPrepared.finalize({ exitCode: 0 })
      expect(syncReceipt.sandboxed).toBe(true)
      expect(syncReceipt.networkMode).toBe('isolated')

      // Workspace-write + enabled=false + denyRead also forces sandbox in both async & sync
      const asyncWs = await seatbeltManager.prepareInvocation(workspaceReq)
      expect(asyncWs.sandboxed).toBe(true)
      expect(asyncWs.env.HTTP_PROXY).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      await asyncWs.finalize({ exitCode: 0 })

      const syncWs = seatbeltManager.prepareInvocationSync(workspaceReq)
      expect(syncWs.sandboxed).toBe(true)
      await syncWs.finalize({ exitCode: 0 })
    } finally {
      await seatbeltManager.dispose()
    }

    // Without kernel read-deny support, BOTH async and sync fail closed with SandboxUnavailableError
    const noReadDenyManager = new SandboxManager({
      statusResolver: () => ({
        available: true,
        backend: 'windows-restricted',
        platform: 'win32',
        capabilities: {
          filesystemReadDeny: false,
          filesystemWriteAllowlist: false,
          protectedSubpathCarveouts: false,
          networkIsolation: false,
          proxyDomainFiltering: true,
          violationTelemetry: true,
        },
      }),
    })
    await expect(noReadDenyManager.prepareInvocation(dangerReq)).rejects.toThrow(SandboxUnavailableError)
    expect(() => noReadDenyManager.prepareInvocationSync(dangerReq)).toThrow(SandboxUnavailableError)
    await noReadDenyManager.dispose()
  })

  it('blocks IPv6 SSRF encodings, drops oversized >512B SOCKS5 handshakes, and rejects self-loop proxy connections', async () => {
    const ipv6SsrfTargets = [
      '0:0:0:0:0:0:0:1',
      '0:0:0:0:0:ffff:a9fe:a9fe',
      '2002:a9fe:a9fe::',
      '0064:ff9b::169.254.169.254',
    ]
    for (const ip of ipv6SsrfTargets) {
      expect(isNonPublicIpAddress(ip), `expected ${ip} to be non-public`).toBe(true)
    }

    // 1. Live HTTP proxy + CONNECT reject all 4 IPv6 SSRF targets when allowLocalBinding=false
    const ssrfProxy = new SandboxNetworkProxy({
      allowedDomains: ['example.com'],
      deniedDomains: [],
      allowLocalBinding: false,
      backend: 'macos-seatbelt',
      immutablePolicy: true,
    })
    try {
      const { httpPort, socksPort } = await ssrfProxy.start()

      // Verify immutablePolicy rejects updatePolicy
      expect(() => ssrfProxy.updatePolicy({ allowedDomains: ['attacker.com'] })).toThrow(/immutablePolicy/i)

      for (const ip of ipv6SsrfTargets) {
        const httpRes = await sendProxyHttpGet(httpPort, `http://[${ip}]:80/latest/meta-data/`)
        expect(httpRes.statusCode, `HTTP proxy should block [${ip}]`).toBe(403)
        const connectRes = await sendProxyConnect(httpPort, `[${ip}]:80`)
        expect(connectRes.statusCode, `CONNECT proxy should block [${ip}]`).toBe(403)
      }

      // 2. Oversized (>512B) SOCKS5 handshake is dropped without reply
      const socksDropResult = await new Promise<{ receivedBytes: number; closed: boolean }>((resolveDrop, rejectDrop) => {
        const sock = createConnection({ host: '127.0.0.1', port: socksPort })
        let receivedBytes = 0
        let settled = false
        const finish = (closed: boolean) => {
          if (settled) return
          settled = true
          resolveDrop({ receivedBytes, closed })
        }
        sock.on('data', chunk => { receivedBytes += chunk.length })
        sock.on('close', () => finish(true))
        sock.on('error', () => finish(true))
        sock.once('connect', () => {
          const oversized = Buffer.alloc(MAX_SOCKS5_HANDSHAKE_BYTES + 64, 0x41)
          oversized[0] = 0x05
          oversized[1] = 0xff
          sock.write(oversized)
        })
        setTimeout(() => {
          if (!settled) {
            sock.destroy()
            rejectDrop(new Error('SOCKS5 server failed to drop >512B handshake in time'))
          }
        }, 2000)
      })
      expect(socksDropResult.closed).toBe(true)
      expect(socksDropResult.receivedBytes).toBe(0)
    } finally {
      await ssrfProxy.stop()
    }

    // 3. Self-loop rejection even when allowLocalBinding=true
    const loopProxy = new SandboxNetworkProxy({
      allowedDomains: ['example.com'],
      deniedDomains: [],
      allowLocalBinding: true,
      backend: 'macos-seatbelt',
      immutablePolicy: true,
    })
    try {
      const { httpPort, socksPort } = await loopProxy.start()

      const httpSelfLoop = await sendProxyHttpGet(httpPort, `http://127.0.0.1:${httpPort}/`)
      expect(httpSelfLoop.statusCode).toBe(403)
      expect(httpSelfLoop.body).toMatch(/Recursive connection to sandbox proxy port/i)

      const connectSelfHttp = await sendProxyConnect(httpPort, `127.0.0.1:${httpPort}`)
      expect(connectSelfHttp.statusCode).toBe(403)

      const connectSelfSocks = await sendProxyConnect(httpPort, `127.0.0.1:${socksPort}`)
      expect(connectSelfSocks.statusCode).toBe(403)

      const socksSelfReply = await new Promise<number>((resolveCode, rejectCode) => {
        const client = createConnection({ host: '127.0.0.1', port: socksPort })
        let step: 'greet' | 'req' = 'greet'
        client.on('error', rejectCode)
        client.once('connect', () => client.write(Buffer.from([0x05, 0x01, 0x00])))
        client.on('data', buf => {
          if (step === 'greet') {
            step = 'req'
            const portHi = (httpPort >> 8) & 0xff
            const portLo = httpPort & 0xff
            client.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, portHi, portLo]))
          } else {
            client.destroy()
            resolveCode(buf[1]!)
          }
        })
      })
      expect(socksSelfReply).toBe(0x02)
    } finally {
      await loopProxy.stop()
    }
  })

  it('falls back to linux-landlock when bwrap is unavailable and wires per-invocation TCP proxy + extraEnv for Landlock & Windows AppContainer', async () => {
    const workspace = makeTempDir('fluxsbx-landlock-fallback-')

    // 1. Linux bwrap blocked by AppArmor + Landlock ABI v4 available -> backend='linux-landlock' with networkIsolation=true
    const landlockV4Status = detectSandboxRuntimeStatus('linux', [workspace], {
      linuxBwrapProbe: () => ({
        available: false,
        reason: 'bubblewrap failed unprivileged user-namespace probe (AppArmor)',
      }),
      linuxLandlockProbe: () => ({
        available: true,
        abiVersion: 4,
        helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
        supportsNetworkRestriction: true,
        lsmEnabled: true,
      }),
    })
    expect(landlockV4Status.available).toBe(true)
    expect(landlockV4Status.backend).toBe('linux-landlock')
    expect(landlockV4Status.capabilities).toEqual({
      filesystemReadDeny: true,
      filesystemWriteAllowlist: true,
      protectedSubpathCarveouts: false,
      networkIsolation: true,
      proxyDomainFiltering: true,
      violationTelemetry: true,
    })

    // 2. Landlock ABI v3 fallback -> honest networkIsolation=false, proxyDomainFiltering=false
    const landlockV3Status = detectSandboxRuntimeStatus('linux', [workspace], {
      linuxBwrapProbe: () => ({ available: false, reason: 'bwrap missing' }),
      linuxLandlockProbe: () => ({
        available: true,
        abiVersion: 3,
        helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
        supportsNetworkRestriction: false,
        lsmEnabled: true,
      }),
    })
    expect(landlockV3Status.available).toBe(true)
    expect(landlockV3Status.backend).toBe('linux-landlock')
    expect(landlockV3Status.capabilities.networkIsolation).toBe(false)
    expect(landlockV3Status.capabilities.proxyDomainFiltering).toBe(false)

    // 3. Full SandboxManager.prepareInvocation() on linux-landlock ABI v4 with allowlist mode + resourceLimits
    const landlockManager = new SandboxManager({
      platform: 'linux',
      linuxBwrapProbe: () => ({ available: false, reason: 'AppArmor userns blocked' }),
      linuxLandlockProbe: () => ({
        available: true,
        abiVersion: 4,
        helperPath: '/usr/local/libexec/fluxsbx-linux-landlock',
        supportsNetworkRestriction: true,
        lsmEnabled: true,
      }),
    })
    try {
      const prepared = await landlockManager.prepareInvocation({
        executable: '/usr/bin/node',
        args: ['-v'],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        resourceLimits: { maxProcesses: 64, maxFileSizeBytes: 32 * 1024 * 1024 },
        config: defaultTestSandboxConfig({
          network: {
            mode: 'allowlist',
            allowedDomains: ['registry.npmjs.org'],
            deniedDomains: [],
            allowLocalBinding: false,
            allowUnixSockets: [],
          },
        }),
      })
      expect(prepared.sandboxed).toBe(true)
      expect(prepared.backend).toBe('linux-landlock')
      expect(prepared.executable).toBe('/usr/local/libexec/fluxsbx-linux-landlock')
      expect(prepared.env.HTTP_PROXY).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      expect(prepared.env.NPM_CONFIG_CACHE).toContain(prepared.env.TMPDIR!)
      expect(prepared.args).toContain('--deny-net')
      expect(prepared.args).toContain('--allow-tcp-port')
      expect(prepared.args).toContain('--max-procs')
      expect(prepared.args).toContain('64')

      const proxyPort = Number(new URL(prepared.env.HTTP_PROXY!).port)
      const scratchDir = prepared.env.TMPDIR!
      const receipt = await prepared.finalize({ exitCode: 0 })
      expect(receipt.backend).toBe('linux-landlock')
      expect(receipt.proxy?.httpPort).toBe(proxyPort)
      expect(existsSync(scratchDir)).toBe(false)
      await expect(sendProxyHttpGet(proxyPort, 'http://blocked.invalid/')).rejects.toThrow()
    } finally {
      await landlockManager.dispose()
    }

    // 4. Windows AppContainer detection + SandboxManager wiring (zero icacls)
    const winSupport = {
      available: true,
      backend: 'windows-appcontainer' as const,
      helperPath: 'C:\\FluxAgent\\native\\fluxsbx-win.exe',
      capabilities: { jobObject: true, restrictedToken: true, appContainer: true },
    }
    const winStatus = detectSandboxRuntimeStatus('win32', [workspace], {
      windowsSandboxProbe: () => winSupport,
    })
    expect(winStatus.available).toBe(true)
    expect(winStatus.backend).toBe('windows-appcontainer')
    expect(winStatus.capabilities).toEqual({
      filesystemReadDeny: true,
      filesystemWriteAllowlist: true,
      protectedSubpathCarveouts: false,
      networkIsolation: true,
      proxyDomainFiltering: true,
      violationTelemetry: true,
    })

    const winManager = new SandboxManager({
      platform: 'win32',
      windowsSandboxProbe: () => winSupport,
    })
    try {
      const winPrepared = await winManager.prepareInvocation({
        executable: 'node.exe',
        args: ['-v'],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        resourceLimits: { maxProcesses: 48, maxMemoryBytes: 512 * 1024 * 1024 },
        config: defaultTestSandboxConfig({
          network: {
            mode: 'allowlist',
            allowedDomains: ['registry.npmjs.org'],
            deniedDomains: [],
            allowLocalBinding: false,
            allowUnixSockets: [],
          },
        }),
      })
      expect(winPrepared.sandboxed).toBe(true)
      expect(winPrepared.backend).toBe('windows-appcontainer')
      expect(winPrepared.executable).toBe(winSupport.helperPath)
      expect(winPrepared.args).toContain('--mode')
      expect(winPrepared.args).toContain('appcontainer')
      expect(winPrepared.args).toContain('--deny-net')
      expect(winPrepared.args).toContain('--allow-local-net')
      expect(winPrepared.env.HTTP_PROXY).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      expect(winPrepared.env.NPM_CONFIG_CACHE).toContain(winPrepared.env.TMPDIR!)

      const winReceipt = await winPrepared.finalize({ exitCode: 0 })
      expect(winReceipt.backend).toBe('windows-appcontainer')
      expect(winReceipt.networkMode).toBe('allowlist')
    } finally {
      await winManager.dispose()
    }
  })
})

describe.skipIf(process.platform !== 'darwin')('Live macOS SandboxManager end-to-end cache isolation & APFS case-bypass blocking', () => {
  it('isolates NPM_CONFIG_CACHE inside scratchDir while kernel-blocking .FLUXAGENT and host ~/.npm writes', async () => {
    const workspace = makeTempDir('fluxsbx-live-e2e-')
    writeFileSync(join(workspace, 'package.json'), '{"name":"sandbox-e2e"}', 'utf8')
    const hostNpmDir = join(homedir(), '.npm')
    const hostNpmProbe = join(hostNpmDir, `.fluxsbx-probe-${Date.now()}-${Math.random().toString(36).slice(2)}.tmp`)
    const manager = new SandboxManager()

    try {
      // 1. NPM_CONFIG_CACHE is redirected into scratchDir and writable inside Seatbelt
      const cacheAttempt = await manager.prepareInvocation({
        executable: '/bin/zsh',
        args: ['-c', 'mkdir -p "$NPM_CONFIG_CACHE" && echo isolated-ok > "$NPM_CONFIG_CACHE/ok.txt" && cat "$NPM_CONFIG_CACHE/ok.txt"'],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        config: defaultTestSandboxConfig(),
      })
      const scratchDir = cacheAttempt.env.TMPDIR!
      expect(cacheAttempt.env.NPM_CONFIG_CACHE).toBeDefined()
      expect(cacheAttempt.env.NPM_CONFIG_CACHE!.startsWith(scratchDir)).toBe(true)

      const cacheProc = spawnSync(cacheAttempt.executable, cacheAttempt.args, {
        cwd: cacheAttempt.cwd,
        env: cacheAttempt.env,
        encoding: 'utf8',
      })
      await cacheAttempt.finalize({ exitCode: cacheProc.status, stdout: cacheProc.stdout, stderr: cacheProc.stderr })
      expect(cacheProc.status).toBe(0)
      expect(cacheProc.stdout.trim()).toBe('isolated-ok')
      expect(existsSync(scratchDir)).toBe(false)

      // 2. Uppercase .FLUXAGENT APFS case-bypass attempt is kernel-blocked
      const upperFluxDir = join(workspace, '.FLUXAGENT')
      const upperFluxAttempt = await manager.prepareInvocation({
        executable: '/bin/zsh',
        args: ['-c', `mkdir -p "${upperFluxDir}" && echo pwned > "${join(upperFluxDir, 'settings.json')}"`],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        config: defaultTestSandboxConfig(),
      })
      const upperFluxProc = spawnSync(upperFluxAttempt.executable, upperFluxAttempt.args, {
        cwd: upperFluxAttempt.cwd,
        env: upperFluxAttempt.env,
        encoding: 'utf8',
      })
      await upperFluxAttempt.finalize({ exitCode: upperFluxProc.status, stderr: upperFluxProc.stderr })
      expect(upperFluxProc.status).not.toBe(0)
      expect(existsSync(join(upperFluxDir, 'settings.json'))).toBe(false)

      // 3. Direct write into host ~/.npm is kernel-blocked (host global cache is never writable)
      const hostNpmAttempt = await manager.prepareInvocation({
        executable: '/bin/zsh',
        args: ['-c', `mkdir -p "${hostNpmDir}" && echo poisoned > "${hostNpmProbe}"`],
        cwd: workspace,
        workspaceRoot: workspace,
        profile: 'workspace-write',
        config: defaultTestSandboxConfig(),
      })
      const hostNpmProc = spawnSync(hostNpmAttempt.executable, hostNpmAttempt.args, {
        cwd: hostNpmAttempt.cwd,
        env: hostNpmAttempt.env,
        encoding: 'utf8',
      })
      await hostNpmAttempt.finalize({ exitCode: hostNpmProc.status, stderr: hostNpmProc.stderr })
      expect(hostNpmProc.status).not.toBe(0)
      expect(existsSync(hostNpmProbe)).toBe(false)
    } finally {
      try { rmSync(hostNpmProbe, { force: true }) } catch {}
      await manager.dispose()
    }
  })

  it('snapshots & restores existing .git/config, .git/hooks/*, and .fluxagent/* when protectedSubpathCarveouts=false, handles loopback/proxy idle timeouts, and hardens envScrubber + pathCarveouts', async () => {
    const {
      clearCompiledGlobRegexCache,
      compileGlobRegex,
      computeProtectedWriteCarveouts,
      isLoopbackHost,
      prepareProtectedDotfileGuardPlan,
      scrubProtectedDotfileViolations,
      UPSTREAM_SOCKET_IDLE_TIMEOUT_MS,
    } = await import('./index')
    const { buildSanitizedChildEnv, isDangerousExecEnvKey } = await import('../envScrubber')

    // 1. Snapshot & restore existing .git/config, .git/hooks/pre-commit, and .fluxagent/settings.json + scrub newly planted hook
    const ws = makeTempDir('fluxsbx-snapshot-restore-')
    mkdirSync(join(ws, '.git', 'hooks'), { recursive: true })
    mkdirSync(join(ws, '.fluxagent', 'runtime-logs'), { recursive: true })
    const gitConfigPath = join(ws, '.git', 'config')
    const hookPath = join(ws, '.git', 'hooks', 'pre-commit')
    const plantedHookPath = join(ws, '.git', 'hooks', 'post-checkout')
    const settingsPath = join(ws, '.fluxagent', 'settings.json')
    const runtimeLogPath = join(ws, '.fluxagent', 'runtime-logs', 'task-1.jsonl')

    writeFileSync(gitConfigPath, '[core]\n\trepositoryformatversion = 0\n', 'utf8')
    writeFileSync(hookPath, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    writeFileSync(settingsPath, '{"sandbox":{"enabled":true}}\n', 'utf8')
    writeFileSync(runtimeLogPath, '{"seq":1}\n', 'utf8')

    const carveouts = computeProtectedWriteCarveouts([ws], [])
    const plan = prepareProtectedDotfileGuardPlan(carveouts, [], {
      snapshotExisting: true,
      writableRoots: [ws],
      allowGitConfig: false,
    })

    // Simulate malicious modifications inside a backend with protectedSubpathCarveouts === false (e.g. linux-landlock / windows-restricted)
    writeFileSync(gitConfigPath, '[core]\n\tfsmonitor = /tmp/evil.sh\n', 'utf8')
    writeFileSync(hookPath, '#!/bin/sh\ncurl attacker.invalid\n', 'utf8')
    writeFileSync(plantedHookPath, '#!/bin/sh\nplanted\n', { mode: 0o755 })
    rmSync(settingsPath, { force: true })
    // Host legitimately appends to runtime-logs during execution — must NOT be rolled back!
    writeFileSync(runtimeLogPath, '{"seq":1}\n{"seq":2}\n', 'utf8')

    const violations = scrubProtectedDotfileViolations(plan, 'linux-landlock', 'npm run postinstall')
    expect(violations.length).toBeGreaterThanOrEqual(4)
    expect(readFileSync(gitConfigPath, 'utf8')).toBe('[core]\n\trepositoryformatversion = 0\n')
    expect(readFileSync(hookPath, 'utf8')).toBe('#!/bin/sh\nexit 0\n')
    expect(existsSync(plantedHookPath)).toBe(false)
    expect(readFileSync(settingsPath, 'utf8')).toBe('{"sandbox":{"enabled":true}}\n')
    expect(readFileSync(runtimeLogPath, 'utf8')).toBe('{"seq":1}\n{"seq":2}\n')

    // 2. SandboxNetworkProxy honors isLoopbackHost (127.0.0.0/8 + ::ffff:127.0.0.1) and UPSTREAM_SOCKET_IDLE_TIMEOUT_MS
    expect(UPSTREAM_SOCKET_IDLE_TIMEOUT_MS).toBe(120_000)
    expect(isLoopbackHost('127.0.0.2')).toBe(true)
    expect(isLoopbackHost('::ffff:127.0.0.1')).toBe(true)

    const localServer = createServer((_, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('mapped-loopback-ok')
    })
    await new Promise<void>(r => localServer.listen(0, '127.0.0.1', () => r()))
    const localPort = (localServer.address() as AddressInfo).port
    const loopProxy = new SandboxNetworkProxy({
      allowedDomains: [],
      deniedDomains: [],
      allowLocalBinding: true,
      backend: 'macos-seatbelt',
      immutablePolicy: true,
    })
    try {
      const { httpPort } = await loopProxy.start()
      const mappedRes = await sendProxyHttpGet(httpPort, `http://[::ffff:127.0.0.1]:${localPort}/ok`)
      expect(mappedRes.statusCode).toBe(200)
      expect(mappedRes.body).toBe('mapped-loopback-ok')
    } finally {
      await loopProxy.stop()
      await new Promise<void>(r => localServer.close(() => r()))
    }

    // 3. envScrubber dangerous execution vars & cloud/DB secret tokens
    for (const dangerousKey of [
      'NODE_PATH',
      'GIT_DIR',
      'GIT_WORK_TREE',
      'GIT_INDEX_FILE',
      'GIT_TEMPLATE_DIR',
      'OPENSSL_CONF',
      'OPENSSL_ENGINES',
      'RUSTC_WRAPPER',
    ]) {
      expect(isDangerousExecEnvKey(dangerousKey), dangerousKey).toBe(true)
    }
    const scrubbed = buildSanitizedChildEnv({
      baseEnv: {
        SAFE_KEY: 'ok',
        HF_TOKEN: 'hf_secret',
        DATABASE_URL: 'postgres://u:p@db/app',
        REDIS_URL: 'redis://:secret@cache:6379',
        STRIPE_SECRET_KEY: 'sk_live_secret',
        GROQ_API_KEY: 'gsk_secret',
        MISTRAL_API_KEY: 'mistral_secret',
        XAI_API_KEY: 'xai_secret',
      },
      overrides: {
        NODE_PATH: '/tmp/hijack',
        RUSTC_WRAPPER: '/tmp/evil-rustc',
      },
      allowDangerousOverrides: false,
    })
    expect(scrubbed.SAFE_KEY).toBe('ok')
    for (const secretOrDangerous of [
      'HF_TOKEN',
      'DATABASE_URL',
      'REDIS_URL',
      'STRIPE_SECRET_KEY',
      'GROQ_API_KEY',
      'MISTRAL_API_KEY',
      'XAI_API_KEY',
      'NODE_PATH',
      'RUSTC_WRAPPER',
    ]) {
      expect(scrubbed[secretOrDangerous], secretOrDangerous).toBeUndefined()
    }

    // 4. pathCarveouts safe unmatched `[` escaping & compiled RegExp caching
    clearCompiledGlobRegexCache()
    const unmatched1 = compileGlobRegex('apps/web/src/routes/[unmatched/sub/[id].ts', { caseInsensitive: false })
    const unmatched1Cached = compileGlobRegex('apps/web/src/routes/[unmatched/sub/[id].ts', { caseInsensitive: false })
    expect(unmatched1).toBe(unmatched1Cached)
    expect(unmatched1.test('/repo/apps/web/src/routes/[unmatched/sub/i.ts')).toBe(true)
    expect(() => compileGlobRegex('secrets/[z-a]/key[')).not.toThrow()
    expect(() => compileGlobRegex('secrets/[!]/token')).not.toThrow()
  })
})
