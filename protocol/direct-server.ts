// Direct connections to a host (its local network, Tailscale): a minimal WebSocket server
// (RFC 6455, text frames only) on Node's own http, feeding RelayHost.openLocal. What arrives
// is the same handshake and sealed records as through the relay, so it adds no trust: an
// unknown device gets the host's decoy, and pairing isn't offered here. Node only (the host).

import { createHash } from 'node:crypto'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import { networkInterfaces } from 'node:os'
import type { Duplex } from 'node:stream'
import type { RelayHost } from './session.ts'

/** The largest frame accepted (a sealed record is far smaller). */
const MAX_FRAME = 4 << 20
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
/** Send an RFC 6455 Ping frame this often on each direct socket. */
const DIRECT_PING_EVERY_MS = 20_000
/** Drop a direct socket if nothing (not even a Pong) arrives for this long. */
const DIRECT_SILENCE_LIMIT_MS = 45_000

export interface DirectServer {
  /** The port it listens on. */
  port: number
  /** Where devices can reach it: `ws://addr:port` for each address that may be reachable. */
  urls(): string[]
  close(): void
}

/**
 * Listen for direct connections on `port` (0: any free one), handing each to the host.
 * Resolves once listening.
 */
export function startDirectServer(
  host: () => RelayHost | null,
  port = 0,
  listenOn = '0.0.0.0',
  keepalive?: { pingEveryMs?: number; silenceLimitMs?: number }
): Promise<DirectServer> {
  const pingEvery = keepalive?.pingEveryMs ?? DIRECT_PING_EVERY_MS
  const silenceLimit = keepalive?.silenceLimitMs ?? DIRECT_SILENCE_LIMIT_MS
  const stepMs = Math.max(25, Math.min(pingEvery, Math.floor(silenceLimit / 3)))
  const sockets = new Set<Duplex>()
  const server: Server = createServer((_req, res) => {
    res.writeHead(426, { 'content-type': 'text/plain' })
    res.end('A Convoke host: WebSocket only.\n')
  })
  server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
    const key = req.headers['sec-websocket-key']
    const h = host()
    if (!h || typeof key !== 'string' || !(req.url ?? '').startsWith('/v1/client') || (req.headers.upgrade ?? '').toLowerCase() !== 'websocket') {
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
      return
    }
    const accept = createHash('sha1').update(key + GUID).digest('base64')
    let open = true
    const send = (text: string): void => {
      if (open && !socket.destroyed) socket.write(encode(0x1, Buffer.from(text, 'utf8')))
    }
    const close = (): void => {
      if (!open) return
      open = false
      if (!socket.destroyed) socket.end(encode(0x8, Buffer.alloc(0)))
    }
    const local = h.openLocal(send, close)
    if (!local) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\n\r\n')
      return
    }
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)
    sockets.add(socket)
    let lastHeard = Date.now()
    let lastPing = lastHeard
    let heartbeat: ReturnType<typeof setTimeout> | null = null
    const tick = (): void => {
      if (!open || socket.destroyed) return
      const now = Date.now()
      if (now - lastHeard >= silenceLimit) {
        socket.destroy()
        return
      }
      if (now - lastPing >= pingEvery) {
        lastPing = now
        socket.write(encode(0x9, Buffer.alloc(0)))
      }
      heartbeat = setTimeout(tick, stepMs)
    }
    heartbeat = setTimeout(tick, stepMs)
    let buf = Buffer.alloc(0)
    let message: Buffer[] = []
    socket.on('data', (chunk: Buffer) => {
      lastHeard = Date.now()
      buf = Buffer.concat([buf, chunk])
      for (;;) {
        const f = decode(buf)
        if (f === 'more') return
        if (f === 'bad') return socket.destroy()
        buf = buf.subarray(f.length)
        if (f.op === 0x8) return close()
        if (f.op === 0x9) {
          if (!socket.destroyed) socket.write(encode(0xa, f.payload))
          continue
        }
        if (f.op === 0xa) continue
        if (f.op === 0x1 || f.op === 0x0) {
          message.push(f.payload)
          if (message.reduce((n, b) => n + b.length, 0) > MAX_FRAME) return socket.destroy()
          if (f.fin) {
            local.data(Buffer.concat(message).toString('utf8'))
            message = []
          }
        }
        // Binary and anything else: not part of this protocol; ignored.
      }
    })
    const gone = (): void => {
      open = false
      if (heartbeat) {
        clearTimeout(heartbeat)
        heartbeat = null
      }
      sockets.delete(socket)
      local.closed()
    }
    socket.on('close', gone)
    socket.on('error', () => socket.destroy())
  })
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, listenOn, () => {
      server.off('error', reject)
      const addr = server.address()
      const bound = typeof addr === 'object' && addr ? addr.port : port
      resolve({
        port: bound,
        urls: () => directUrls(bound),
        close: () => {
          for (const s of sockets) s.destroy()
          server.close()
        }
      })
    })
  })
}

/**
 * This machine's addresses a device might reach: private IPv4 (the local network) and
 * Tailscale's (100.64.0.0/10), not loopback, link-local or public ones.
 */
export function directUrls(port: number, ifaces = networkInterfaces()): string[] {
  const out: string[] = []
  for (const list of Object.values(ifaces))
    for (const a of list ?? []) {
      if (a.family !== 'IPv4' || a.internal) continue
      const [x, y] = a.address.split('.').map(Number)
      const lan = x === 10 || (x === 172 && y >= 16 && y < 32) || (x === 192 && y === 168)
      const tailscale = x === 100 && y >= 64 && y < 128
      if (lan || tailscale) out.push(`ws://${a.address}:${port}`)
    }
  return [...new Set(out)]
}

function encode(op: number, payload: Buffer): Buffer {
  const n = payload.length
  const head = n < 126 ? Buffer.from([0x80 | op, n]) : n < 65536 ? Buffer.from([0x80 | op, 126, n >> 8, n & 0xff]) : Buffer.concat([Buffer.from([0x80 | op, 127]), u64(n)])
  return Buffer.concat([head, payload])
}

function u64(n: number): Buffer {
  const b = Buffer.alloc(8)
  b.writeBigUInt64BE(BigInt(n))
  return b
}

/** One frame from the front of `buf` (client frames are masked), or 'more' / 'bad'. */
function decode(buf: Buffer): { op: number; fin: boolean; payload: Buffer; length: number } | 'more' | 'bad' {
  if (buf.length < 2) return 'more'
  const fin = (buf[0] & 0x80) !== 0
  const op = buf[0] & 0x0f
  const masked = (buf[1] & 0x80) !== 0
  if (!masked) return 'bad'
  let n = buf[1] & 0x7f
  let at = 2
  if (n === 126) {
    if (buf.length < 4) return 'more'
    n = buf.readUInt16BE(2)
    at = 4
  } else if (n === 127) {
    if (buf.length < 10) return 'more'
    const big = buf.readBigUInt64BE(2)
    if (big > BigInt(MAX_FRAME)) return 'bad'
    n = Number(big)
    at = 10
  }
  if (n > MAX_FRAME) return 'bad'
  if (buf.length < at + 4 + n) return 'more'
  const mask = buf.subarray(at, at + 4)
  const payload = Buffer.from(buf.subarray(at + 4, at + 4 + n))
  for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3]
  return { op, fin, payload, length: at + 4 + n }
}
