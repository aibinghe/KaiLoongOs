import { lookup } from 'node:dns/promises'
import { chmodSync, existsSync, mkdirSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage, type Server as HttpServer, type ServerResponse } from 'node:http'
import { createConnection, createServer as createNetServer, isIPv4, isIPv6, type AddressInfo, type Server as NetServer, type Socket } from 'node:net'
import { join } from 'node:path'
import type { Duplex } from 'node:stream'
import type { PlatformSandboxBackendId, PlatformSandboxViolation } from './types'

export const DEFAULT_INNER_HTTP_PROXY_PORT = 43128
export const DEFAULT_INNER_SOCKS_PROXY_PORT = 41080
export const MAX_SOCKS5_HANDSHAKE_BYTES = 512
export const SOCKS5_HANDSHAKE_TIMEOUT_MS = 5_000
export const MAX_ACTIVE_PROXY_SOCKETS = 256
export const UPSTREAM_SOCKET_IDLE_TIMEOUT_MS = 120_000

function stripBracketsAndZone(raw: string): string {
  let clean = raw.trim().toLowerCase()
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1)
  }
  const zoneIdx = clean.indexOf('%')
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx)
  }
  return clean
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`
}

function parseIpv4Octets(addr: string): [number, number, number, number] | null {
  if (!isIPv4(addr)) return null
  const parts = addr.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const value = Number.parseInt(part, 10)
    if (!Number.isInteger(value) || value < 0 || value > 255) return null
    octets.push(value)
  }
  return octets as [number, number, number, number]
}

/**
 * Parses any valid RFC 4291 / RFC 5952 IPv6 address (full, compressed, mixed IPv4 tail,
 * bracketed, or zone-scoped) into an 8-element array of 16-bit unsigned integers.
 */
export function parseIpv6ToHextets(rawIp: string): number[] | null {
  const addr = stripBracketsAndZone(rawIp)
  if (!addr || !addr.includes(':')) return null

  const doubleColonParts = addr.split('::')
  if (doubleColonParts.length > 2) return null

  const hasCompression = doubleColonParts.length === 2
  const leftRaw = doubleColonParts[0] ? doubleColonParts[0].split(':') : []
  const rightRaw = hasCompression && doubleColonParts[1] ? doubleColonParts[1].split(':') : []

  const parseGroupList = (groups: string[], allowIpv4Tail: boolean): number[] | null => {
    const out: number[] = []
    for (let i = 0; i < groups.length; i += 1) {
      const token = groups[i]!
      if (!token) return null
      if (allowIpv4Tail && i === groups.length - 1 && token.includes('.')) {
        const octets = parseIpv4Octets(token)
        if (!octets) return null
        out.push(((octets[0] << 8) | octets[1]) >>> 0)
        out.push(((octets[2] << 8) | octets[3]) >>> 0)
        continue
      }
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null
      out.push(Number.parseInt(token, 16))
    }
    return out
  }

  const left = parseGroupList(leftRaw, !hasCompression)
  if (!left) return null
  const right = parseGroupList(rightRaw, hasCompression)
  if (!right) return null

  if (hasCompression) {
    const missing = 8 - (left.length + right.length)
    if (missing < 1) return null
    return [...left, ...new Array<number>(missing).fill(0), ...right]
  }

  return left.length === 8 ? left : null
}

function isIpv6LoopbackHextets(h: readonly number[]): boolean {
  return (
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0
    && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1
  )
}

export function isLoopbackHost(rawHost: string): boolean {
  const clean = stripBracketsAndZone(rawHost)
  if (clean === 'localhost' || clean === '127.0.0.1' || clean === '::1') return true
  const ipv4 = parseIpv4Octets(clean)
  if (ipv4) return ipv4[0] === 127
  const h = parseIpv6ToHextets(clean)
  if (!h) return false
  if (isIpv6LoopbackHextets(h)) return true
  // ::ffff:127.0.0.0/104 (IPv4-mapped loopback)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    return ((h[6]! >> 8) & 0xff) === 127
  }
  return false
}

export function isNonPublicIpAddress(ip: string): boolean {
  const clean = stripBracketsAndZone(ip)
  if (!clean) return true

  const ipv4 = parseIpv4Octets(clean)
  if (ipv4) {
    const [a, b, c] = ipv4
    if (a === 0) return true // 0.0.0.0/8 current network
    if (a === 10) return true // 10.0.0.0/8 RFC1918
    if (a === 127) return true // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local & cloud IMDS
    if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true // 192.168.0.0/16 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT / Alibaba IMDS
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true // IETF / TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return true // benchmarking
    if (a === 198 && b === 51 && c === 100) return true // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true // TEST-NET-3
    if (a >= 224) return true // multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
    return false
  }

  const h = parseIpv6ToHextets(clean)
  if (h) {
    const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [number, number, number, number, number, number, number, number]

    // ::/128 (unspecified) & ::1/128 (loopback)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) {
      return true
    }

    // Embedded IPv4 prefixes — extract embedded IPv4 and recursively check
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
      return isNonPublicIpAddress(hextetsToIpv4(h6, h7))
    }
    // ::ffff:0:0:0/96 (IPv4-translated, RFC 2765)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) {
      return isNonPublicIpAddress(hextetsToIpv4(h6, h7))
    }
    // ::/96 (IPv4-compatible, deprecated)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
      return isNonPublicIpAddress(hextetsToIpv4(h6, h7))
    }
    // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052)
    if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
      return isNonPublicIpAddress(hextetsToIpv4(h6, h7))
    }
    // 64:ff9b:1::/48 (NAT64 local-use prefix, RFC 8215 — non-globally-routable)
    if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) {
      return isNonPublicIpAddress(hextetsToIpv4(h6, h7)) || true
    }
    // 2002::/16 (6to4, RFC 3056 — embeds IPv4 in h1:h2)
    if (h0 === 0x2002) {
      return isNonPublicIpAddress(hextetsToIpv4(h1, h2))
    }

    // RFC 6890 special-use IPv6 ranges
    if ((h0 & 0xfe00) === 0xfc00) return true // fc00::/7 Unique Local Address (ULA)
    if ((h0 & 0xffc0) === 0xfe80) return true // fe80::/10 Link-Local
    if ((h0 & 0xffc0) === 0xfec0) return true // fec0::/10 Deprecated Site-Local
    if ((h0 & 0xff00) === 0xff00) return true // ff00::/8 Multicast
    if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true // 100::/64 Discard-Only (RFC 6666)
    if (h0 === 0x2001 && h1 === 0x0db8) return true // 2001:db8::/32 Documentation (RFC 3849)
    if (h0 === 0x2001 && (h1 & 0xfff0) === 0x0010) return true // 2001:10::/28 ORCHID (RFC 4843)
    if (h0 === 0x2001 && (h1 & 0xfff0) === 0x0020) return true // 2001:20::/28 ORCHIDv2 (RFC 7343)
    if (h0 === 0x2001 && h1 === 0x0000) return true // 2001::/32 Teredo (RFC 4380)
    if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0x0000) return true // 2001:2::/48 Benchmarking (RFC 5180)
    return false
  }

  return true
}

export function matchesDomainPattern(hostname: string, pattern: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '')
  const pat = pattern.trim().toLowerCase().replace(/\.$/, '')
  if (!host || !pat || pat === '*' || pat === '**') return false
  if (pat.startsWith('**.')) {
    const suffix = pat.slice(3)
    return host === suffix || host.endsWith(`.${suffix}`)
  }
  if (pat.startsWith('*.')) {
    const suffix = pat.slice(2)
    return host.endsWith(`.${suffix}`) && host.length > suffix.length + 1
  }
  return host === pat
}

export function evaluateDomainPolicy(
  hostname: string,
  allowedDomains: readonly string[],
  deniedDomains: readonly string[],
): { allowed: boolean; reason: string } {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
  if (!normalized) {
    return { allowed: false, reason: 'Empty target hostname' }
  }
  for (const denied of deniedDomains) {
    if (matchesDomainPattern(normalized, denied)) {
      return { allowed: false, reason: `Blocked by sandbox network denylist (${denied})` }
    }
  }
  for (const allowed of allowedDomains) {
    if (matchesDomainPattern(normalized, allowed)) {
      return { allowed: true, reason: `Allowed by sandbox domain rule (${allowed})` }
    }
  }
  return { allowed: false, reason: `Domain "${normalized}" is not in sandbox allowedDomains` }
}

export interface SandboxNetworkProxyOptions {
  allowedDomains: readonly string[]
  deniedDomains: readonly string[]
  allowLocalBinding: boolean
  backend: PlatformSandboxBackendId
  /** Optional directory (`0o700`) where `http.sock` and `socks.sock` (`0o600`) will be created for Linux UDS bridging. */
  unixSocketsDir?: string
  /** Whether to also open `127.0.0.1` loopback TCP listeners. Defaults to `!unixSocketsDir`. */
  listenTcp?: boolean
  /** Maximum concurrent tracked sockets (client + upstream). Defaults to `MAX_ACTIVE_PROXY_SOCKETS` (256). */
  maxActiveSockets?: number
  /** When true, policy is frozen at construction time and `updatePolicy()` throws. */
  immutablePolicy?: boolean
  onViolation?: (violation: PlatformSandboxViolation) => void
}

export interface SandboxNetworkProxyStartResult {
  httpPort: number
  socksPort: number
  httpSocketPath?: string
  socksSocketPath?: string
}

async function resolveAndValidateTargetIp(
  host: string,
  allowLocalBinding: boolean,
): Promise<{ ok: true; ip: string } | { ok: false; reason: string }> {
  const cleanHost = stripBracketsAndZone(host)
  if (!cleanHost) {
    return { ok: false, reason: 'Empty target host' }
  }
  const ipv6Hextets = parseIpv6ToHextets(cleanHost)
  if (isLoopbackHost(cleanHost)) {
    if (!allowLocalBinding) {
      return { ok: false, reason: 'Loopback target blocked when allowLocalBinding is false' }
    }
    if (cleanHost === 'localhost') {
      return { ok: true, ip: '127.0.0.1' }
    }
    if (parseIpv4Octets(cleanHost)) {
      return { ok: true, ip: cleanHost }
    }
    if (ipv6Hextets !== null) {
      if (isIpv6LoopbackHextets(ipv6Hextets)) {
        return { ok: true, ip: '::1' }
      }
      // IPv4-mapped loopback ::ffff:127.x.y.z -> dial the mapped 127.x.y.z IPv4 loopback address
      return { ok: true, ip: hextetsToIpv4(ipv6Hextets[6]!, ipv6Hextets[7]!) }
    }
    return { ok: true, ip: '127.0.0.1' }
  }
  if (isIPv4(cleanHost) || isIPv6(cleanHost) || ipv6Hextets !== null) {
    if (isNonPublicIpAddress(cleanHost)) {
      return { ok: false, reason: `Non-public IP target blocked (${cleanHost})` }
    }
    return { ok: true, ip: cleanHost }
  }

  const records = await lookup(cleanHost, { all: true, verbatim: true })
  if (!records.length) {
    return { ok: false, reason: `DNS resolution returned no records for ${cleanHost}` }
  }
  for (const record of records) {
    if (isNonPublicIpAddress(record.address)) {
      return {
        ok: false,
        reason: `DNS rebinding / SSRF blocked: ${cleanHost} resolved to non-public IP ${record.address}`,
      }
    }
  }
  return { ok: true, ip: records[0]!.address }
}

function parseConnectAuthority(authority: string): { host: string; port: number } | null {
  const trimmed = authority.trim()
  if (!trimmed) return null

  let host: string
  let portStr: string
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']')
    if (closeIdx <= 1) return null
    host = trimmed.slice(1, closeIdx)
    const rest = trimmed.slice(closeIdx + 1)
    if (!rest) {
      portStr = '443'
    } else if (rest.startsWith(':')) {
      portStr = rest.slice(1)
    } else {
      return null
    }
  } else {
    const colonIdx = trimmed.lastIndexOf(':')
    if (colonIdx > 0) {
      host = trimmed.slice(0, colonIdx)
      portStr = trimmed.slice(colonIdx + 1)
    } else {
      host = trimmed
      portStr = '443'
    }
  }

  if (!host || !/^\d+$/.test(portStr)) return null
  const port = Number(portStr)
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return null
  return { host, port }
}

export interface BlockedProxyRequestRecord {
  seq: number
  timestamp: number
  host: string
  port: number
  operation: string
  reason: string
}

const MAX_BLOCKED_PROXY_RING_BUFFER = 256

export class SandboxNetworkProxy {
  private httpServer: HttpServer | null = null
  private socksServer: NetServer | null = null
  private unixHttpServer: HttpServer | null = null
  private unixSocksServer: NetServer | null = null
  private httpPortNumber = 0
  private socksPortNumber = 0
  private httpSocketFilePath: string | null = null
  private socksSocketFilePath: string | null = null
  private options: SandboxNetworkProxyOptions
  private readonly activeSockets = new Set<Socket>()
  private readonly blockedRequests: BlockedProxyRequestRecord[] = []
  private readonly maxActiveSockets: number
  private readonly immutablePolicy: boolean
  private nextBlockedSeq = 1

  constructor(options: SandboxNetworkProxyOptions) {
    this.immutablePolicy = options.immutablePolicy === true
    this.maxActiveSockets =
      typeof options.maxActiveSockets === 'number' && options.maxActiveSockets > 0
        ? Math.floor(options.maxActiveSockets)
        : MAX_ACTIVE_PROXY_SOCKETS
    this.options = Object.freeze({
      ...options,
      allowedDomains: Object.freeze([...options.allowedDomains]),
      deniedDomains: Object.freeze([...options.deniedDomains]),
    })
  }

  /** @deprecated Prefer constructing an immutable per-invocation proxy instead of mutating policy in place. */
  updatePolicy(options: Partial<SandboxNetworkProxyOptions>): void {
    if (this.immutablePolicy) {
      throw new Error('Cannot mutate SandboxNetworkProxy policy when immutablePolicy is enabled')
    }
    this.options = Object.freeze({
      ...this.options,
      ...options,
      allowedDomains: Object.freeze([...(options.allowedDomains ?? this.options.allowedDomains)]),
      deniedDomains: Object.freeze([...(options.deniedDomains ?? this.options.deniedDomains)]),
    })
  }

  get httpPort(): number {
    return this.httpPortNumber
  }

  get socksPort(): number {
    return this.socksPortNumber
  }

  get httpSocketPath(): string | null {
    return this.httpSocketFilePath
  }

  get socksSocketPath(): string | null {
    return this.socksSocketFilePath
  }

  getBlockedRequestCursor(): number {
    return this.nextBlockedSeq
  }

  getBlockedRequests(sinceSeq = 0): BlockedProxyRequestRecord[] {
    if (sinceSeq <= 0) return [...this.blockedRequests]
    return this.blockedRequests.filter(entry => entry.seq >= sinceSeq)
  }

  drainBlockedRequests(): BlockedProxyRequestRecord[] {
    return this.blockedRequests.splice(0)
  }

  private recordBlockedDomain(host: string, port: number, operation: string, reason: string): void {
    const cleanHost = host.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '') || host.trim()
    const timestamp = Date.now()
    this.blockedRequests.push({
      seq: this.nextBlockedSeq++,
      timestamp,
      host: cleanHost,
      port,
      operation,
      reason,
    })
    if (this.blockedRequests.length > MAX_BLOCKED_PROXY_RING_BUFFER) {
      this.blockedRequests.shift()
    }
    this.options.onViolation?.({
      timestamp,
      backend: this.options.backend,
      kind: 'network',
      operation,
      target: `${cleanHost}:${port}`,
      raw: reason,
    })
  }

  private isOwnProxyPort(port: number): boolean {
    return (this.httpPortNumber > 0 && port === this.httpPortNumber)
      || (this.socksPortNumber > 0 && port === this.socksPortNumber)
  }

  private async authorizeAndDial(
    host: string,
    port: number,
    operation: string,
  ): Promise<{ ok: true; socket: Socket } | { ok: false; reason: string }> {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      const reason = `Invalid target port: ${port}`
      this.recordBlockedDomain(host, port, operation, reason)
      return { ok: false, reason }
    }

    if (this.activeSockets.size >= this.maxActiveSockets) {
      const reason = `Sandbox proxy concurrent socket limit (${this.maxActiveSockets}) exceeded`
      this.recordBlockedDomain(host, port, operation, reason)
      return { ok: false, reason }
    }

    const cleanHost = stripBracketsAndZone(host)
    const isLoopback = isLoopbackHost(cleanHost)

    // Never allow connecting back to the proxy's own listening ports (prevents recursive self-proxy DoS)
    if (isLoopbackHost(cleanHost) && this.isOwnProxyPort(port)) {
      const reason = `Recursive connection to sandbox proxy port (${port}) is blocked`
      this.recordBlockedDomain(cleanHost, port, operation, reason)
      return { ok: false, reason }
    }

    if (!isLoopback) {
      const policyCheck = evaluateDomainPolicy(
        cleanHost,
        this.options.allowedDomains,
        this.options.deniedDomains,
      )
      if (!policyCheck.allowed) {
        this.recordBlockedDomain(cleanHost, port, operation, policyCheck.reason)
        return { ok: false, reason: policyCheck.reason }
      }
    } else if (!this.options.allowLocalBinding) {
      const reason = 'Localhost connections are disabled by sandbox network policy'
      this.recordBlockedDomain(cleanHost, port, operation, reason)
      return { ok: false, reason }
    }

    let resolved: { ok: true; ip: string } | { ok: false; reason: string }
    try {
      resolved = await resolveAndValidateTargetIp(cleanHost, this.options.allowLocalBinding)
    } catch (error) {
      const reason = `DNS lookup failed for ${cleanHost}: ${error instanceof Error ? error.message : String(error)}`
      this.recordBlockedDomain(cleanHost, port, operation, reason)
      return { ok: false, reason }
    }
    if (!resolved.ok) {
      this.recordBlockedDomain(cleanHost, port, operation, resolved.reason)
      return { ok: false, reason: resolved.reason }
    }

    if (isLoopbackHost(resolved.ip) && this.isOwnProxyPort(port)) {
      const reason = `Recursive connection to sandbox proxy port (${port}) is blocked`
      this.recordBlockedDomain(cleanHost, port, operation, reason)
      return { ok: false, reason }
    }

    return new Promise(resolveDial => {
      // Connect directly to the DNS-validated IP to prevent DNS rebinding TOCTOU
      const upstream = createConnection({ host: resolved.ip, port, timeout: 15_000 })
      if (!this.trackSocket(upstream)) {
        resolveDial({ ok: false, reason: `Sandbox proxy concurrent socket limit (${this.maxActiveSockets}) exceeded` })
        return
      }
      const onError = (err: Error) => {
        upstream.destroy()
        resolveDial({ ok: false, reason: err.message })
      }
      const onConnectTimeout = () => {
        upstream.destroy()
        resolveDial({ ok: false, reason: 'Upstream connection timed out' })
      }
      upstream.once('error', onError)
      upstream.once('timeout', onConnectTimeout)
      upstream.once('connect', () => {
        upstream.removeListener('error', onError)
        upstream.removeListener('timeout', onConnectTimeout)
        upstream.setTimeout(UPSTREAM_SOCKET_IDLE_TIMEOUT_MS, () => {
          upstream.destroy()
        })
        resolveDial({ ok: true, socket: upstream })
      })
    })
  }

  private trackSocket(socket: Socket): boolean {
    if (this.activeSockets.has(socket)) return true
    if (this.activeSockets.size >= this.maxActiveSockets) {
      socket.destroy()
      return false
    }
    this.activeSockets.add(socket)
    socket.once('close', () => this.activeSockets.delete(socket))
    return true
  }

  private createHttpProxyServerInstance(): HttpServer {
    const server = createHttpServer(async (req: IncomingMessage, res: ServerResponse) => {
      try {
        const rawUrl = req.url || ''
        if (!rawUrl.startsWith('http://')) {
          res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
          res.end('KaiLoongOs Sandbox Proxy: only absolute http:// proxy requests or CONNECT tunnels are supported.\n')
          return
        }
        const parsed = new URL(rawUrl)
        const port = parsed.port
          ? (/^\d+$/.test(parsed.port) ? Number(parsed.port) : Number.NaN)
          : 80
        const dialed = await this.authorizeAndDial(parsed.hostname, port, 'http-proxy')
        if (!dialed.ok) {
          res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
          res.end(`Connection blocked by KaiLoongOs OS sandbox network policy: ${dialed.reason}\n`)
          return
        }
        const headers: Record<string, string | string[] | undefined> = {
          ...req.headers,
          host: parsed.host,
          connection: 'close',
        }
        delete headers['proxy-connection']
        delete headers['proxy-authorization']
        // Note: `agent: undefined` (NOT `agent: false`) is required with `createConnection` in Node's
        // `node:http` so ClientRequest bypasses `globalAgent` AND actually uses our DNS-pinned socket
        // (`agent: false` constructs a default `http.Agent` that ignores `options.createConnection`).
        const proxyReq = httpRequest(
          {
            method: req.method,
            path: `${parsed.pathname}${parsed.search}`,
            headers,
            agent: undefined,
            createConnection: () => dialed.socket,
          },
          proxyRes => {
            res.writeHead(proxyRes.statusCode || 502, proxyRes.headers)
            proxyRes.once('end', () => dialed.socket.destroy())
            proxyRes.pipe(res)
          },
        )
        proxyReq.on('error', err => {
          dialed.socket.destroy()
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' })
          }
          res.end(`Upstream proxy error: ${err.message}\n`)
        })
        res.once('close', () => {
          if (!res.writableEnded) {
            proxyReq.destroy()
            dialed.socket.destroy()
          }
        })
        req.pipe(proxyReq)
      } catch (error) {
        if (!res.headersSent) res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
        res.end(`Invalid proxy request: ${error instanceof Error ? error.message : String(error)}\n`)
      }
    })

    server.on('connection', socket => {
      this.trackSocket(socket)
    })

    server.on('connect', async (req: IncomingMessage, clientSocket: Duplex, head: Buffer) => {
      const socket = clientSocket as Socket
      if (!this.trackSocket(socket)) return
      socket.on('error', () => socket.destroy())
      const parsedAuthority = parseConnectAuthority(req.url || '')
      if (!parsedAuthority) {
        const reason = `Invalid CONNECT authority: ${req.url || ''}`
        this.recordBlockedDomain(req.url || '', 0, 'https-connect', reason)
        socket.write(
          `HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n${reason}\n`,
        )
        socket.end()
        return
      }
      const dialed = await this.authorizeAndDial(parsedAuthority.host, parsedAuthority.port, 'https-connect')
      if (socket.destroyed) {
        if (dialed.ok) dialed.socket.destroy()
        return
      }
      if (!dialed.ok) {
        socket.write(
          `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nConnection blocked by KaiLoongOs OS sandbox network policy: ${dialed.reason}\n`,
        )
        socket.end()
        return
      }
      const upstream = dialed.socket
      upstream.on('error', () => socket.destroy())
      socket.once('close', () => upstream.destroy())
      upstream.once('close', () => socket.destroy())
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head && head.length > 0) upstream.write(head)
      upstream.pipe(socket)
      socket.pipe(upstream)
    })

    return server
  }

  private createSocksProxyServerInstance(): NetServer {
    return createNetServer(client => {
      if (!this.trackSocket(client)) return
      this.handleSocks5Connection(client)
    })
  }

  async start(): Promise<SandboxNetworkProxyStartResult> {
    const shouldListenTcp = this.options.listenTcp ?? !this.options.unixSocketsDir
    const wantsUds = Boolean(this.options.unixSocketsDir)

    const tcpReady = !shouldListenTcp || Boolean(this.httpServer && this.socksServer)
    const udsReady = !wantsUds || Boolean(this.unixHttpServer && this.unixSocksServer)
    if (tcpReady && udsReady) {
      return {
        httpPort: this.httpPortNumber,
        socksPort: this.socksPortNumber,
        ...(this.httpSocketFilePath ? { httpSocketPath: this.httpSocketFilePath } : {}),
        ...(this.socksSocketFilePath ? { socksSocketPath: this.socksSocketFilePath } : {}),
      }
    }

    if (shouldListenTcp && (!this.httpServer || !this.socksServer)) {
      const httpServer = this.createHttpProxyServerInstance()
      const socksServer = this.createSocksProxyServerInstance()

      await new Promise<void>((resolveHttp, rejectHttp) => {
        httpServer.once('error', rejectHttp)
        httpServer.listen(0, '127.0.0.1', () => {
          httpServer.removeListener('error', rejectHttp)
          resolveHttp()
        })
      })

      await new Promise<void>((resolveSocks, rejectSocks) => {
        socksServer.once('error', rejectSocks)
        socksServer.listen(0, '127.0.0.1', () => {
          socksServer.removeListener('error', rejectSocks)
          resolveSocks()
        })
      })

      this.httpServer = httpServer
      this.socksServer = socksServer
      this.httpPortNumber = (httpServer.address() as AddressInfo).port
      this.socksPortNumber = (socksServer.address() as AddressInfo).port
    }

    if (wantsUds && this.options.unixSocketsDir && (!this.unixHttpServer || !this.unixSocksServer)) {
      const sockDir = this.options.unixSocketsDir
      mkdirSync(sockDir, { recursive: true, mode: 0o700 })
      chmodSync(sockDir, 0o700)

      const httpSock = join(sockDir, 'http.sock')
      const socksSock = join(sockDir, 'socks.sock')
      rmSync(httpSock, { force: true })
      rmSync(socksSock, { force: true })

      const unixHttpServer = this.createHttpProxyServerInstance()
      const unixSocksServer = this.createSocksProxyServerInstance()

      try {
        await new Promise<void>((resolveHttp, rejectHttp) => {
          unixHttpServer.once('error', rejectHttp)
          unixHttpServer.listen(httpSock, () => {
            unixHttpServer.removeListener('error', rejectHttp)
            resolveHttp()
          })
        })
        chmodSync(httpSock, 0o600)

        await new Promise<void>((resolveSocks, rejectSocks) => {
          unixSocksServer.once('error', rejectSocks)
          unixSocksServer.listen(socksSock, () => {
            unixSocksServer.removeListener('error', rejectSocks)
            resolveSocks()
          })
        })
        chmodSync(socksSock, 0o600)
      } catch (error) {
        unixHttpServer.close()
        unixSocksServer.close()
        try { rmSync(httpSock, { force: true }) } catch {}
        try { rmSync(socksSock, { force: true }) } catch {}
        throw error
      }

      this.unixHttpServer = unixHttpServer
      this.unixSocksServer = unixSocksServer
      this.httpSocketFilePath = httpSock
      this.socksSocketFilePath = socksSock
    }

    return {
      httpPort: this.httpPortNumber,
      socksPort: this.socksPortNumber,
      ...(this.httpSocketFilePath ? { httpSocketPath: this.httpSocketFilePath } : {}),
      ...(this.socksSocketFilePath ? { socksSocketPath: this.socksSocketFilePath } : {}),
    }
  }

  private handleSocks5Connection(client: Socket): void {
    let stage: 'greeting' | 'request' | 'streaming' = 'greeting'
    let buffer = Buffer.alloc(0)
    let handshakeTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
      handshakeTimer = null
      if (stage !== 'streaming') {
        client.destroy()
      }
    }, SOCKS5_HANDSHAKE_TIMEOUT_MS)
    handshakeTimer.unref?.()

    const clearHandshakeTimer = () => {
      if (handshakeTimer) {
        clearTimeout(handshakeTimer)
        handshakeTimer = null
      }
    }

    client.once('close', clearHandshakeTimer)
    client.on('error', () => {
      clearHandshakeTimer()
      client.destroy()
    })

    const onData = async (chunk: Buffer) => {
      if (stage === 'streaming') return
      if (buffer.length + chunk.length > MAX_SOCKS5_HANDSHAKE_BYTES) {
        clearHandshakeTimer()
        client.destroy()
        return
      }
      buffer = Buffer.concat([buffer, chunk])

      if (stage === 'greeting') {
        if (buffer.length < 2) return
        const version = buffer[0]!
        const nmethods = buffer[1]!
        if (version !== 0x05) {
          clearHandshakeTimer()
          client.destroy()
          return
        }
        if (buffer.length < 2 + nmethods) return
        const methods = buffer.subarray(2, 2 + nmethods)
        buffer = buffer.subarray(2 + nmethods)
        if (!methods.includes(0x00)) {
          clearHandshakeTimer()
          client.write(Buffer.from([0x05, 0xff]))
          client.end()
          return
        }
        client.write(Buffer.from([0x05, 0x00]))
        stage = 'request'
      }

      if (stage === 'request') {
        if (buffer.length < 4) return
        const version = buffer[0]!
        const cmd = buffer[1]!
        const atyp = buffer[3]!
        if (version !== 0x05 || cmd !== 0x01) {
          // Command not supported (only CONNECT 0x01 is permitted)
          clearHandshakeTimer()
          client.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          client.end()
          return
        }

        let targetHost = ''
        let offset = 4
        if (atyp === 0x01) {
          if (buffer.length < 4 + 4 + 2) return
          targetHost = `${buffer[4]}.${buffer[5]}.${buffer[6]}.${buffer[7]}`
          offset = 8
        } else if (atyp === 0x03) {
          if (buffer.length < 5) return
          const domainLen = buffer[4]!
          if (buffer.length < 5 + domainLen + 2) return
          targetHost = buffer.subarray(5, 5 + domainLen).toString('utf8')
          offset = 5 + domainLen
        } else if (atyp === 0x04) {
          if (buffer.length < 4 + 16 + 2) return
          const groups: string[] = []
          for (let i = 0; i < 16; i += 2) {
            groups.push(buffer.readUInt16BE(4 + i).toString(16))
          }
          targetHost = groups.join(':')
          offset = 20
        } else {
          clearHandshakeTimer()
          client.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          client.end()
          return
        }

        const targetPort = buffer.readUInt16BE(offset)
        const remaining = buffer.subarray(offset + 2)
        stage = 'streaming'
        client.removeListener('data', onData)

        const dialed = await this.authorizeAndDial(targetHost, targetPort, 'socks5-connect')
        clearHandshakeTimer()
        if (client.destroyed) {
          if (dialed.ok) dialed.socket.destroy()
          return
        }
        if (!dialed.ok) {
          // 0x02 = connection not allowed by ruleset
          client.write(Buffer.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          client.end()
          return
        }

        const upstream = dialed.socket
        upstream.on('error', () => client.destroy())
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
        if (remaining.length > 0) upstream.write(remaining)
        upstream.pipe(client)
        client.pipe(upstream)
      }
    }

    client.on('data', onData)
  }

  buildProxyEnvironment(overridePorts?: {
    httpPort?: number
    socksPort?: number
    platform?: NodeJS.Platform
    ncPath?: string | null
    existingGitSshCommand?: string
  }): Record<string, string> {
    const effectiveHttpPort = overridePorts?.httpPort ?? (this.httpPortNumber || DEFAULT_INNER_HTTP_PROXY_PORT)
    const effectiveSocksPort = overridePorts?.socksPort ?? (this.socksPortNumber || DEFAULT_INNER_SOCKS_PROXY_PORT)
    const effectivePlatform = overridePorts?.platform ?? (this.options.backend === 'windows-restricted' ? 'win32' : process.platform)
    const httpUrl = `http://127.0.0.1:${effectiveHttpPort}`
    const socksUrl = `socks5h://127.0.0.1:${effectiveSocksPort}`
    const env: Record<string, string> = {
      HTTP_PROXY: httpUrl,
      HTTPS_PROXY: httpUrl,
      http_proxy: httpUrl,
      https_proxy: httpUrl,
      ALL_PROXY: socksUrl,
      all_proxy: socksUrl,
      WS_PROXY: httpUrl,
      WSS_PROXY: httpUrl,
      NODE_USE_ENV_PROXY: '1',
      NODE_NO_WARNINGS: '1',
      NPM_CONFIG_PROXY: httpUrl,
      NPM_CONFIG_HTTPS_PROXY: httpUrl,
      YARN_HTTP_PROXY: httpUrl,
      YARN_HTTPS_PROXY: httpUrl,
      PIP_PROXY: httpUrl,
      NO_PROXY: this.options.allowLocalBinding ? 'localhost,127.0.0.1,::1' : '',
      no_proxy: this.options.allowLocalBinding ? 'localhost,127.0.0.1,::1' : '',
    }

    if (effectivePlatform !== 'win32' && effectiveSocksPort > 0 && !overridePorts?.existingGitSshCommand) {
      const ncBinary = overridePorts?.ncPath !== undefined
        ? overridePorts.ncPath
        : (existsSync('/usr/bin/nc') ? '/usr/bin/nc' : null)
      if (ncBinary) {
        env.GIT_SSH_COMMAND = `ssh -o ProxyCommand='${ncBinary} -X 5 -x 127.0.0.1:${effectiveSocksPort} %h %p'`
      }
    }

    return env
  }

  async stop(): Promise<void> {
    for (const socket of this.activeSockets) {
      socket.destroy()
    }
    this.activeSockets.clear()
    const closers: Promise<void>[] = []
    if (this.httpServer) {
      const srv = this.httpServer
      this.httpServer = null
      closers.push(new Promise(resolveClose => srv.close(() => resolveClose())))
    }
    if (this.socksServer) {
      const srv = this.socksServer
      this.socksServer = null
      closers.push(new Promise(resolveClose => srv.close(() => resolveClose())))
    }
    if (this.unixHttpServer) {
      const srv = this.unixHttpServer
      this.unixHttpServer = null
      closers.push(new Promise(resolveClose => srv.close(() => resolveClose())))
    }
    if (this.unixSocksServer) {
      const srv = this.unixSocksServer
      this.unixSocksServer = null
      closers.push(new Promise(resolveClose => srv.close(() => resolveClose())))
    }
    await Promise.allSettled(closers)
    if (this.httpSocketFilePath) {
      try { rmSync(this.httpSocketFilePath, { force: true }) } catch {}
      this.httpSocketFilePath = null
    }
    if (this.socksSocketFilePath) {
      try { rmSync(this.socksSocketFilePath, { force: true }) } catch {}
      this.socksSocketFilePath = null
    }
    this.httpPortNumber = 0
    this.socksPortNumber = 0
  }
}
