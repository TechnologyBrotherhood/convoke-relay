// Relay sessions for both ends, over the platform WebSocket (browsers, Electron, Node ≥22).
//
// A client connection carries, in order:
//   pairing (first time only)   c→h {t:'pair', ce, box}      h→c {t:'pair-ok', box}
//   handshake                   c→h {t:'hello', cid, ce}     h→c {t:'hello-ok', he, box}
//   records                     both ways {t:'rec', r: <sealed message>}
//   errors (plaintext, then the host kicks the connection)    h→c {t:'error', code}

import {
  b64u,
  type Bytes,
  Channel,
  type ClientHello,
  type KeyPair,
  generateKeyPair,
  helloClientId,
  hostIdMatchesKey,
  isKeyBoundHostId,
  keyId,
  mlkemEncapsulate,
  pairClientStart,
  pairHostAccept,
  randomBytes,
  relayAuthProof,
  sessionClientStart,
  sessionHostAccept,
  unb64u
} from './crypto.ts'
import { PROTOCOL_VERSION, type ClientMessage, type DeviceRole, type HostMessage, type PairingInfo } from './messages.ts'

export interface PairedClient {
  cid: string
  pub: string // b64u
  name: string
  pairedAt: number
  /** 32-byte post-quantum pre-shared key derived at pairing time (b64u; absent for older pairings). */
  psk?: string
  /** Paired with a code that needs approval: no sessions until someone approves it. */
  pending?: boolean
  /** What the device may do (absent = full control). Enforced by the host app. */
  role?: DeviceRole
}

function wsUrl(relay: string, path: string): string {
  return relay.replace(/^http/, 'ws').replace(/\/$/, '') + path
}

// ---------------------------------------------------------------------------------------
// Host (the Mac)

export interface HostOptions {
  relay: string
  hostId: string
  hostSecret: string
  hostName: string
  key: KeyPair
  /** Known clients, by cid. */
  clients: () => PairedClient[]
  /** A device just paired: persist it. */
  onPaired: (c: PairedClient) => void
  onMessage: (conn: number, client: PairedClient, msg: ClientMessage) => void
  onSession: (conn: number, client: PairedClient | null) => void // null = session ended
  /** The client proved it holds its key (its first record decrypted): only now is it a live device. */
  onVerified?: (conn: number, client: PairedClient) => void
  onStatus: (s: 'connecting' | 'online' | 'offline', detail?: string) => void
  /** Override keepalive intervals (ms); primarily for tests. */
  keepalive?: { pingEveryMs?: number; silenceLimitMs?: number }
}

interface PendingCode {
  code: Bytes
  expires: number
  /** A device paired with this code is pending until approved (see PairedClient.pending). */
  approval?: boolean
}

/**
 * A connection whose device hasn't proved its key (its first record decrypted) this soon
 * after opening is dropped: until then it only holds one of the host's relay slots, and
 * a hello alone proves nothing (the key id it names isn't secret).
 */
const HANDSHAKE_TIMEOUT_MS = 10_000

interface ConnState {
  channel?: Channel
  client?: PairedClient
  /** Set once a record from the client decrypts: the hello alone only names a key id, which isn't secret. */
  verified?: boolean
  /** A hello is being answered: a second one (even a concurrent one) is refused. */
  hello?: boolean
  /** A pairing request is being checked: one per connection. */
  pairing?: boolean
  /** Answered with a decoy (an unknown device): nothing it sends can open. */
  decoy?: boolean
  timer?: ReturnType<typeof setTimeout>
  /** A direct connection (the local network, Tailscale), not through the relay: its own socket. */
  local?: { send: (text: string) => void; close: () => void }
}

/** Local (direct) connections are numbered from here, apart from the relay's. */
const LOCAL_CONN_BASE = 2 ** 30
/** The most direct connections at once (each paired device needs one; unknown ones get a decoy). */
const MAX_LOCAL_CONNS = 16

/** The host side: one socket to the relay, many client connections multiplexed over it. */
export class RelayHost {
  private ws: WebSocket | null = null
  private conns = new Map<number, ConnState>()
  private codes: PendingCode[] = []
  private stopped = false
  private retry = 0
  private opts: HostOptions
  private nextLocal = LOCAL_CONN_BASE
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private keepaliveTimer: ReturnType<typeof setTimeout> | null = null
  private lastHeard = 0
  private lastPing = 0
  private heartbeatEnforced = false

  constructor(opts: HostOptions) {
    this.opts = opts
  }

  /**
   * A direct connection from a device (the local network, Tailscale): the same handshake and
   * records as through the relay, on a socket of its own. `send` writes a frame to it, `close`
   * drops it. Returns where its frames go, and what to call when it closes; null when there
   * are too many already (close it). Pairing isn't offered here: only devices already paired.
   */
  openLocal(send: (text: string) => void, close: () => void): { data: (text: string) => void; closed: () => void } | null {
    if ([...this.conns.values()].filter((s) => s.local).length >= MAX_LOCAL_CONNS) return null
    const conn = this.nextLocal++
    const st: ConnState = { local: { send, close } }
    st.timer = setTimeout(() => {
      if (this.conns.get(conn) === st && !st.verified) this.kick(conn, 'timeout')
    }, HANDSHAKE_TIMEOUT_MS)
    this.conns.set(conn, st)
    // One frame at a time, in order (handling awaits crypto), as for the relay's.
    let frames: Promise<void> = Promise.resolve()
    return {
      data: (text) => {
        frames = frames.then(() => this.onClientData(conn, text)).catch(() => {})
      },
      closed: () => {
        if (this.conns.get(conn) === st) this.end(conn)
      }
    }
  }

  /** Whether a session is direct (not through the relay). */
  isDirect(conn: number): boolean {
    return !!this.conns.get(conn)?.local
  }

  start(): void {
    this.stopped = false
    this.connect()
  }

  stop(): void {
    this.stopped = true
    this.clearTimers()
    const ws = this.ws
    this.ws = null
    try {
      ws?.close()
    } catch {}
  }

  /** Reconnect to the relay right away (e.g. after wake from sleep); leaves direct sessions up. */
  reconnect(): void {
    if (this.stopped) return
    this.clearTimers()
    this.retry = 0
    const old = this.ws
    this.ws = null
    for (const [conn, st] of [...this.conns]) if (!st.local) this.end(conn)
    try {
      old?.close()
    } catch {}
    this.connect()
  }

  private clearTimers(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
    if (this.keepaliveTimer) {
      clearTimeout(this.keepaliveTimer)
      this.keepaliveTimer = null
    }
  }

  private startKeepalive(ws: WebSocket): void {
    if (this.keepaliveTimer) {
      clearTimeout(this.keepaliveTimer)
      this.keepaliveTimer = null
    }
    const pingEvery = this.opts.keepalive?.pingEveryMs ?? PING_EVERY_MS
    const silenceLimit = this.opts.keepalive?.silenceLimitMs ?? SILENCE_LIMIT_MS
    const stepMs = Math.max(25, Math.min(pingEvery, Math.floor(silenceLimit / 3)))
    const now = Date.now()
    this.lastHeard = now
    this.lastPing = now
    const tick = (): void => {
      if (this.stopped || this.ws !== ws) return
      const t = Date.now()
      if (this.heartbeatEnforced && t - this.lastHeard >= silenceLimit) {
        try {
          ws.close()
        } catch {}
        return
      }
      if (t - this.lastPing >= pingEvery && ws.readyState === WebSocket.OPEN) {
        this.lastPing = t
        try {
          ws.send(JSON.stringify({ t: 'ping' }))
        } catch {
          try {
            ws.close()
          } catch {}
          return
        }
      }
      this.keepaliveTimer = setTimeout(tick, stepMs)
    }
    this.keepaliveTimer = setTimeout(tick, stepMs)
  }

  get connected(): boolean {
    return this.ws?.readyState === WebSocket.OPEN
  }

  /** Clients with an established session right now. */
  sessions(): { conn: number; client: PairedClient }[] {
    return [...this.conns].filter(([, s]) => s.channel && s.client && s.verified).map(([conn, s]) => ({ conn, client: s.client! }))
  }

  /** A fresh one-time pairing code (32 bytes / 256 bits, valid for `ttlMs`) and the link/QR payload for it. */
  newPairing(ttlMs = 5 * 60_000, opts: { approval?: boolean } = {}): PairingInfo {
    const code = globalThis.crypto.getRandomValues(new Uint8Array(32))
    this.codes = this.codes.filter((c) => c.expires > Date.now())
    this.codes.push({ code, expires: Date.now() + ttlMs, approval: opts.approval })
    return { relay: this.opts.relay, host: this.opts.hostId, hostPub: b64u(this.opts.key.publicKey), code: b64u(code), name: this.opts.hostName }
  }

  cancelPairing(): void {
    this.codes = []
  }

  /** Send to one client, or to every live session (only ever to a device that has proved its key). */
  async send(conn: number | 'all', msg: HostMessage): Promise<void> {
    const targets = conn === 'all' ? [...this.conns.keys()] : [conn]
    for (const c of targets) {
      const st = this.conns.get(c)
      if (!st?.channel || !st.verified) continue
      this.raw(c, { t: 'rec', r: await st.channel.seal(msg) })
    }
  }

  /** Drop every session of a client after revoking it, telling it why. */
  disconnectClient(cid: string): void {
    for (const [conn, st] of this.conns) if (st.client?.cid === cid) this.kick(conn, 'revoked')
  }

  private raw(conn: number, data: unknown): void {
    const local = this.conns.get(conn)?.local
    if (local) return local.send(JSON.stringify(data))
    this.ws?.send(JSON.stringify({ t: 'msg', conn, data: JSON.stringify(data) }))
  }

  private kick(conn: number, code?: string): void {
    if (code) this.raw(conn, { t: 'error', code })
    const local = this.conns.get(conn)?.local
    if (local) local.close()
    else this.ws?.send(JSON.stringify({ t: 'kick', conn }))
    this.end(conn)
  }

  private end(conn: number): void {
    const st = this.conns.get(conn)
    this.conns.delete(conn)
    if (st?.timer) clearTimeout(st.timer)
    if (st?.client && st.verified) this.opts.onSession(conn, null)
  }

  private connect(): void {
    if (this.stopped) return
    this.clearTimers()
    this.heartbeatEnforced = false
    this.opts.onStatus('connecting')
    const ws = new WebSocket(wsUrl(this.opts.relay, `/v1/host?id=${encodeURIComponent(this.opts.hostId)}`))
    this.ws = ws
    let ready = false
    const deadline = setTimeout(() => {
      if (!ready && this.ws === ws) {
        try {
          ws.close()
        } catch {}
      }
    }, CLIENT_HANDSHAKE_TIMEOUT_MS)
    // A key-bound id answers the relay's challenge with a proof of the key; any other id
    // presents its secret straight away.
    const keyBound = isKeyBoundHostId(this.opts.hostId)
    ws.onopen = () => {
      if (this.ws !== ws) return
      if (!keyBound) ws.send(JSON.stringify({ t: 'auth', secret: this.opts.hostSecret }))
    }
    // Frames are handled one at a time, in arrival order: handling awaits crypto, and a
    // later frame must never overtake an earlier one.
    let frames: Promise<void> = Promise.resolve()
    ws.onmessage = (ev) => {
      if (this.ws !== ws) return
      this.lastHeard = Date.now()
      return (frames = frames
        .then(() => {
          if (this.ws !== ws) return
          return this.onFrame(String(ev.data), () => {
            ready = true
            clearTimeout(deadline)
          })
        })
        .catch(() => {}))
    }
    ws.onclose = (ev) => {
      clearTimeout(deadline)
      if (this.ws !== ws) return
      this.clearTimers()
      // The relay's connections end with it; direct ones don't need it.
      for (const [conn, st] of [...this.conns]) if (!st.local) this.end(conn)
      this.ws = null
      this.opts.onStatus('offline', ev.code === 4403 ? 'host id claimed by another key' : ev.reason || `closed (${ev.code})`)
      if (this.stopped || ev.code === 4403) return
      const delay = Math.min(30_000, 1000 * 2 ** this.retry++) * (0.75 + Math.random() / 2)
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null
        this.connect()
      }, delay)
    }
    ws.onerror = () => {}
  }

  private async onFrame(text: string, onReady?: () => void): Promise<void> {
    let f: { t: string; conn?: number; data?: string; e?: string; n?: string; heartbeat?: boolean }
    try {
      f = JSON.parse(text)
    } catch {
      return
    }
    if (f.t === 'challenge') {
      if (isKeyBoundHostId(this.opts.hostId) && typeof f.e === 'string' && typeof f.n === 'string') {
        const proof = await relayAuthProof(this.opts.key, this.opts.hostId, f.e, f.n)
        this.ws?.send(JSON.stringify({ t: 'auth', pub: b64u(this.opts.key.publicKey), proof }))
      }
      return
    }
    if (f.t === 'ready') {
      onReady?.()
      this.retry = 0
      this.heartbeatEnforced = f.heartbeat === true
      if (this.ws) this.startKeepalive(this.ws)
      this.opts.onStatus('online')
      return
    }
    if (f.t === 'pong') {
      this.heartbeatEnforced = true
      return
    }
    if (f.conn === undefined) return
    if (f.t === 'open') {
      const conn = f.conn
      const st: ConnState = {}
      st.timer = setTimeout(() => {
        if (this.conns.get(conn) === st && !st.verified) this.kick(conn, 'timeout')
      }, HANDSHAKE_TIMEOUT_MS)
      this.conns.set(conn, st)
    }
    else if (f.t === 'close') this.end(f.conn)
    else if (f.t === 'msg' && f.data !== undefined) await this.onClientData(f.conn, f.data)
  }

  private async onClientData(conn: number, data: string): Promise<void> {
    const st = this.conns.get(conn)
    if (!st) return
    let m: { t: string; [k: string]: unknown }
    try {
      m = JSON.parse(data)
    } catch {
      return this.kick(conn, 'malformed')
    }
    try {
      // One pairing attempt per connection, and never on one that has started a session.
      if (m.t === 'pair' && !st.hello && !st.pairing && !st.local) return await this.onPair(conn, st, m as unknown as { ce: string; box: string })
      if (m.t === 'hello' && !st.hello && !st.pairing) return await this.onHello(conn, st, m as unknown as ClientHello)
      if (m.t === 'rec' && st.channel && st.client && typeof m.r === 'string') {
        const client = st.client
        const msg = await st.channel.open<ClientMessage>(m.r)
        // Revoked (or the connection ended) while this record was being decrypted: drop it.
        if (!this.current(conn, st)) return
        if (!st.verified) {
          // It proved its key: only now may it learn it's pending, or count as a session.
          const now = this.opts.clients().find((c) => c.cid === client.cid && c.pub === client.pub)
          if (now?.pending) return this.kick(conn, 'pending-approval')
          if (!this.authorized(client)) return this.kick(conn, 'revoked')
          st.verified = true
          if (st.timer) clearTimeout(st.timer)
          // The relay keeps verified connections when the host's slots are full.
          if (!st.local) this.ws?.send(JSON.stringify({ t: 'verified', conn }))
          this.opts.onVerified?.(conn, client)
          this.opts.onSession(conn, client)
        }
        if (!this.authorized(client)) return this.kick(conn, 'revoked')
        return this.opts.onMessage(conn, client, msg)
      }
      // A decoy session (unknown device): its records can't open; drop it like any other bad record.
      if (m.t === 'rec' && st.decoy) return this.kick(conn, 'crypto')
      this.kick(conn, 'unexpected')
    } catch {
      this.kick(conn, 'crypto')
    }
  }

  /** Whether `st` is still the live state of `conn` (it may have ended during an await). */
  private current(conn: number, st: ConnState): boolean {
    return this.conns.get(conn) === st
  }

  /** Whether a device is still paired and approved (it may have been revoked during an await). */
  private authorized(client: PairedClient): boolean {
    return this.opts.clients().some((c) => c.cid === client.cid && c.pub === client.pub && !c.pending)
  }

  private async onPair(conn: number, st: ConnState, m: { ce: string; box: string }): Promise<void> {
    st.pairing = true
    for (const pending of this.codes.filter((c) => c.expires > Date.now())) {
      let r: Awaited<ReturnType<typeof pairHostAccept>>
      let cid: string
      try {
        r = await pairHostAccept(this.opts.key, pending.code, m, this.opts.hostName)
        cid = await keyId(r.clientPub)
      } catch {
        continue // not this code; try the next (a wrong guess doesn't use up a code)
      }
      if (!this.current(conn, st)) return
      // Claim the code with no await in between: of concurrent requests with one code,
      // only the first to get here pairs. Cancelled or expired meanwhile counts as gone.
      if (!this.codes.includes(pending) || pending.expires <= Date.now()) break
      this.codes = this.codes.filter((c) => c !== pending)
      this.opts.onPaired({ cid, pub: b64u(r.clientPub), name: r.name || 'Device', pairedAt: Date.now(), ...(r.psk && { psk: b64u(r.psk) }), ...(pending.approval && { pending: true }) })
      this.raw(conn, r.reply)
      return
    }
    this.kick(conn, 'bad-code')
  }

  /**
   * Answer a hello. Nothing about the device is revealed until it proves its key with a
   * record: an unknown device gets a decoy reply shaped like a real one (same fields, real
   * ML-KEM ciphertext, same box size — its welcome just won't open), and a pending or
   * revoked one is told so only after proving its key. So a hello can't be used to learn
   * which device ids exist.
   */
  private async onHello(conn: number, st: ConnState, hello: ClientHello): Promise<void> {
    st.hello = true
    const cid = await helloClientId(this.opts.key, hello)
    if (!this.current(conn, st)) return
    const welcome = { v: PROTOCOL_VERSION, host: this.opts.hostName }
    const client = this.opts.clients().find((c) => c.cid === cid)
    if (!client) {
      const decoy = await Channel.create(randomBytes(32), randomBytes(32))
      const he = await generateKeyPair()
      const { ciphertext: pqct } = mlkemEncapsulate(unb64u(hello.pqe))
      if (!this.current(conn, st)) return
      st.decoy = true
      this.raw(conn, { t: 'hello-ok', he: b64u(he.publicKey), pqct: b64u(pqct), box: await decoy.seal(welcome) })
      return // the handshake timeout drops it
    }
    const psk = client.psk ? unb64u(client.psk) : undefined
    const { channel, reply } = await sessionHostAccept(this.opts.key, unb64u(client.pub), hello, welcome, psk)
    // The connection ended while the handshake was being computed.
    if (!this.current(conn, st)) return
    st.channel = channel
    st.client = client
    this.raw(conn, reply)
  }
}

// ---------------------------------------------------------------------------------------
// Client (phone / Mac)

export interface ClientIdentity {
  key: KeyPair
  relay: string
  host: string
  hostPub: string
  hostName: string
  /** 32-byte post-quantum pre-shared key derived at pairing time (b64u; absent for older pairings). */
  psk?: string
  /** Remembered direct addresses (`ws://host:port`), most recently working first. */
  direct?: string[]
}

export interface ClientOptions {
  identity: ClientIdentity
  onMessage: (msg: HostMessage) => void
  onStatus: (s: 'connecting' | 'online' | 'offline' | 'host-offline' | 'unpaired', detail?: string) => void
  /** How the session goes now: through the relay, or directly to one of the host's addresses. */
  onTransport?: (via: 'relay' | 'direct', url?: string) => void
  /** Updated direct addresses for this host (persist on `identity.direct` so the next connect goes direct first). */
  onDirectUrls?: (urls: string[]) => void
  /** Override keepalive intervals (ms); primarily for tests. */
  keepalive?: { pingEveryMs?: number; silenceLimitMs?: number }
}

/** A direct address that failed isn't tried again for this long. */
const DIRECT_RETRY_MS = 15_000
/** A direct handshake must finish this soon (a LAN answers in milliseconds). */
const DIRECT_HANDSHAKE_MS = 4_000
/** Headstart given to remembered direct addresses before starting the relay in parallel. */
const DIRECT_HEADSTART_MS = 600
/** Send an encrypted keepalive ping this often on an idle connection. */
const PING_EVERY_MS = 20_000
/** Close and reconnect if nothing at all arrives from the peer for this long. */
const SILENCE_LIMIT_MS = 45_000

const DIRECT_URL_RE = /^wss?:\/\/[^/]+$/

function dedupeDirect(urls?: readonly string[]): string[] {
  if (!urls?.length) return []
  const out: string[] = []
  for (const u of urls) {
    if (DIRECT_URL_RE.test(u) && !out.includes(u)) out.push(u)
  }
  return out
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i])
}

/** Pair once with a scanned/linked code; returns what the client should store. */
export async function pairWithHost(key: KeyPair, info: PairingInfo, deviceName: string): Promise<ClientIdentity> {
  // The host id must be the one its key derives: a link with someone else's key and the
  // Mac's id (or the other way round) is forged.
  if (!(await hostIdMatchesKey(info.host, unb64u(info.hostPub)))) throw new Error("This pairing link doesn't match its Mac's key")
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl(info.relay, `/v1/client?host=${encodeURIComponent(info.host)}`))
    let finish: ((reply: { box: string }) => Promise<{ hostName: string; psk?: Bytes }>) | null = null
    ws.onopen = async () => {
      const start = await pairClientStart(key, unb64u(info.hostPub), unb64u(info.code), deviceName)
      finish = start.finish
      ws.send(JSON.stringify(start.message))
    }
    ws.onmessage = async (ev) => {
      const m = JSON.parse(String(ev.data))
      if (m.t === 'pair-ok' && finish) {
        try {
          const { hostName, psk } = await finish(m)
          ws.close()
          resolve({ key, relay: info.relay, host: info.host, hostPub: info.hostPub, hostName: hostName || info.name, ...(psk && { psk: b64u(psk) }) })
        } catch {
          reject(new Error('The Mac answered with the wrong key'))
        }
      } else if (m.t === 'error') {
        reject(new Error(m.code === 'bad-code' ? 'This pairing code has expired or was already used' : `Pairing failed (${m.code})`))
      }
    }
    ws.onclose = (ev) => {
      if (ev.code === 4404) reject(new Error('Your Mac is offline (Convoke not running, or remote access off)'))
      else reject(new Error(`Connection closed (${ev.code})`))
    }
  })
}

/** A client session that reconnects (with backoff) until stopped. */
/** A client whose handshake hasn't finished this soon after connecting starts over. */
const CLIENT_HANDSHAKE_TIMEOUT_MS = 15_000
/** How often a device told it was removed checks again (the message isn't authenticated). */
const UNPAIRED_RETRY_MS = 60_000
/** How often a device waiting for approval checks again. */
const PENDING_RETRY_MS = 5_000

export class RelayClient {
  private ws: WebSocket | null = null
  private channel: Channel | null = null
  private stopped = false
  private retry = 0
  private opts: ClientOptions
  /** The direct address the session is on now, if it is. */
  private directUrl: string | null = null
  /** Remembered direct addresses for this host, most recently working first. */
  private knownDirect: string[]
  /** Direct addresses that failed, and when. */
  private directFailed = new Map<string, number>()
  private trying = false
  /** Monotonic counter invalidating stale connect races or trial upgrades. */
  private connectGen = 0
  private pendingCleanup: (() => void) | null = null
  private trialSockets = new Set<WebSocket>()
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private keepaliveTimer: ReturnType<typeof setTimeout> | null = null
  private lastHeard = 0
  private lastPing = 0

  constructor(opts: ClientOptions) {
    this.opts = opts
    this.knownDirect = dedupeDirect(opts.identity.direct)
  }

  start(): void {
    this.stopped = false
    this.directFailed.clear()
    this.connect()
  }

  stop(): void {
    this.stopped = true
    this.connectGen++
    this.clearReconnectTimer()
    this.clearKeepalive()
    this.abortPending()
    const ws = this.ws
    this.ws = null
    this.channel = null
    try {
      ws?.close()
    } catch {}
  }

  /** Whether the session is direct now (and to where). */
  get direct(): string | null {
    return this.directUrl
  }

  /** Known direct addresses for this host, most recently working first. */
  get directUrls(): string[] {
    return [...this.knownDirect]
  }

  /**
   * Check whether the current connection is still alive (e.g. after wake from sleep); if idle
   * past the silence limit, drop and reconnect, otherwise nudge with a ping. If waiting in
   * reconnect backoff, retry immediately with fresh direct candidates.
   */
  checkAlive(): void {
    if (this.stopped) return
    if (this.ws && this.channel) {
      const limit = this.opts.keepalive?.silenceLimitMs ?? SILENCE_LIMIT_MS
      if (Date.now() - this.lastHeard > limit) {
        try {
          this.ws.close()
        } catch {}
      } else {
        this.lastPing = Date.now()
        void this.send({ t: 'ping' })
      }
      return
    }
    if (this.reconnectTimer) {
      this.directFailed.clear()
      this.retry = 0
      this.connect()
    }
  }

  /**
   * The host's direct addresses (`ws://host:port`, from its state: only a paired device hears
   * them): remember them for direct-first reconnects, and while on the relay, try them in
   * turn and move the session to the first that answers the handshake.
   */
  setDirect(urls: string[]): void {
    const valid = dedupeDirect(urls)
    if (valid.length) {
      const preferred = this.directUrl && valid.includes(this.directUrl)
        ? this.directUrl
        : this.knownDirect[0] && valid.includes(this.knownDirect[0])
          ? this.knownDirect[0]
          : undefined
      const next = preferred ? [preferred, ...valid.filter((u) => u !== preferred)] : valid
      this.updateKnownDirect(next)
    }
    if (this.stopped || this.directUrl || this.trying || !this.channel) return
    const now = Date.now()
    const todo = valid.filter((u) => now - (this.directFailed.get(u) ?? 0) >= DIRECT_RETRY_MS)
    if (!todo.length) return
    const gen = this.connectGen
    this.trying = true
    void (async () => {
      try {
        for (const url of todo) {
          if (this.stopped || this.directUrl || gen !== this.connectGen) return
          if (await this.tryUpgrade(url, gen)) return
        }
      } finally {
        this.trying = false
      }
    })()
  }

  /** Send a message; resolves false if it couldn't leave this device (not connected). */
  async send(msg: ClientMessage): Promise<boolean> {
    if (!this.channel || this.ws?.readyState !== WebSocket.OPEN) return false
    const ws = this.ws
    const record = await this.channel.seal(msg)
    if (ws.readyState !== WebSocket.OPEN) return false
    ws.send(JSON.stringify({ t: 'rec', r: record }))
    return true
  }

  private updateKnownDirect(next: string[]): void {
    if (sameList(this.knownDirect, next)) return
    this.knownDirect = next
    this.opts.onDirectUrls?.([...next])
  }

  private promoteDirect(url: string): void {
    const next = [url, ...this.knownDirect.filter((u) => u !== url)]
    this.updateKnownDirect(next)
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
  }

  private scheduleReconnect(delayMs: number): void {
    this.clearReconnectTimer()
    if (this.stopped) return
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      this.connect()
    }, delayMs)
  }

  private clearKeepalive(): void {
    if (this.keepaliveTimer) {
      clearTimeout(this.keepaliveTimer)
      this.keepaliveTimer = null
    }
  }

  private startKeepalive(ws: WebSocket): void {
    this.clearKeepalive()
    const pingEvery = this.opts.keepalive?.pingEveryMs ?? PING_EVERY_MS
    const silenceLimit = this.opts.keepalive?.silenceLimitMs ?? SILENCE_LIMIT_MS
    const stepMs = Math.max(25, Math.min(pingEvery, Math.floor(silenceLimit / 3)))
    const now = Date.now()
    this.lastHeard = now
    this.lastPing = now
    const tick = (): void => {
      if (this.stopped || this.ws !== ws || !this.channel) return
      const t = Date.now()
      if (t - this.lastHeard >= silenceLimit) {
        try {
          ws.close()
        } catch {}
        return
      }
      if (t - this.lastPing >= pingEvery) {
        this.lastPing = t
        void this.send({ t: 'ping' })
      }
      this.keepaliveTimer = setTimeout(tick, stepMs)
    }
    this.keepaliveTimer = setTimeout(tick, stepMs)
  }

  private abortPending(): void {
    const cleanup = this.pendingCleanup
    this.pendingCleanup = null
    cleanup?.()
    for (const s of this.trialSockets) {
      try {
        s.close()
      } catch {}
    }
    this.trialSockets.clear()
  }

  private onActiveClose(ws: WebSocket, ev: { code: number; reason: string }, unpaired: boolean, pendingApproval: boolean): void {
    if (this.ws !== ws) return
    this.ws = null
    this.channel = null
    this.clearKeepalive()
    // The direct session ended (left the network, say): back through the relay (or another
    // direct address), leaving this one out for a short cooldown.
    if (this.directUrl) {
      this.directFailed.set(this.directUrl, Date.now())
      this.directUrl = null
      this.opts.onTransport?.('relay')
    }
    if (unpaired) this.opts.onStatus('unpaired', "This device was removed on the Mac (or something else is answering for it)")
    else if (pendingApproval) this.opts.onStatus('offline', 'Waiting for approval on your Mac')
    else this.opts.onStatus(ev.code === 4404 ? 'host-offline' : 'offline', ev.reason)
    if (this.stopped) return
    const delay = unpaired ? UNPAIRED_RETRY_MS : pendingApproval ? PENDING_RETRY_MS : Math.min(15_000, 1000 * 2 ** this.retry++) * (0.75 + Math.random() / 2)
    this.scheduleReconnect(delay)
  }

  /**
   * Connect to the host: if we remember direct address(es) not in cooldown, try them first
   * in parallel and start the relay after a short headstart (or immediately if every direct
   * attempt fails). Whichever completes the E2EE handshake first wins and closes the rest.
   */
  private connect(): void {
    if (this.stopped) return
    this.clearReconnectTimer()
    this.clearKeepalive()
    this.abortPending()
    const gen = ++this.connectGen
    this.ws = null
    this.channel = null
    this.opts.onStatus('connecting')

    const now = Date.now()
    const directCandidates = this.knownDirect.filter((u) => now - (this.directFailed.get(u) ?? 0) >= DIRECT_RETRY_MS)
    const activeSockets = new Set<WebSocket>()
    let settled = false
    let relayStarted = false
    let fallbackTimer: ReturnType<typeof setTimeout> | null = null
    let unpaired = false
    let pendingApproval = false
    let relayCloseCode: number | undefined
    let lastReason: string | undefined

    const cleanupRace = (except?: WebSocket): void => {
      if (fallbackTimer) {
        clearTimeout(fallbackTimer)
        fallbackTimer = null
      }
      for (const s of activeSockets) {
        if (s !== except) {
          try {
            s.close()
          } catch {}
        }
      }
      activeSockets.clear()
      if (this.pendingCleanup === abort) this.pendingCleanup = null
    }

    const abort = (): void => {
      settled = true
      cleanupRace()
    }
    this.pendingCleanup = abort

    const maybeFinishAllFailed = (): void => {
      if (settled || this.stopped || gen !== this.connectGen) return
      if (activeSockets.size > 0) return
      if (!relayStarted) {
        startRelay()
        return
      }
      settled = true
      cleanupRace()
      if (unpaired) this.opts.onStatus('unpaired', "This device was removed on the Mac (or something else is answering for it)")
      else if (pendingApproval) this.opts.onStatus('offline', 'Waiting for approval on your Mac')
      else this.opts.onStatus(relayCloseCode === 4404 ? 'host-offline' : 'offline', lastReason)
      const delay = unpaired ? UNPAIRED_RETRY_MS : pendingApproval ? PENDING_RETRY_MS : Math.min(15_000, 1000 * 2 ** this.retry++) * (0.75 + Math.random() / 2)
      this.scheduleReconnect(delay)
    }

    const startAttempt = (direct?: string): void => {
      if (settled || this.stopped || gen !== this.connectGen) return
      const id = this.opts.identity
      let ws: WebSocket
      try {
        ws = new WebSocket(wsUrl(direct ?? id.relay, `/v1/client?host=${encodeURIComponent(id.host)}`))
      } catch {
        if (direct) this.directFailed.set(direct, Date.now())
        maybeFinishAllFailed()
        return
      }
      activeSockets.add(ws)
      // This connection's channel: records arriving on an older socket never reach a newer one.
      let channel: Channel | null = null
      let finish: ((r: { he: string; pqct?: string; box: string }) => Promise<{ channel: Channel; welcome: unknown }>) | null = null
      // Plaintext, so anyone in between (the relay) can send it: it's reported, never acted
      // on beyond retrying slowly. Only the user forgets a Mac.
      let sockUnpaired = false
      let sockPending = false
      // A handshake that doesn't finish in time (a lost or withheld reply) starts over.
      const deadline = setTimeout(
        () => {
          if (!channel) {
            try {
              ws.close()
            } catch {}
          }
        },
        direct ? DIRECT_HANDSHAKE_MS : CLIENT_HANDSHAKE_TIMEOUT_MS
      )
      ws.onopen = async () => {
        if (this.stopped || gen !== this.connectGen || (settled && this.ws !== ws)) {
          try {
            ws.close()
          } catch {}
          return
        }
        const psk = id.psk ? unb64u(id.psk) : undefined
        const start = await sessionClientStart(id.key, unb64u(id.hostPub), psk)
        if (this.stopped || gen !== this.connectGen || (settled && this.ws !== ws)) {
          try {
            ws.close()
          } catch {}
          return
        }
        finish = start.finish
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(start.message))
      }
      // One frame at a time, in order: finishing the handshake awaits crypto, and the host's
      // first record may arrive meanwhile; it must wait for the channel, not be dropped.
      let frames: Promise<void> = Promise.resolve()
      ws.onmessage = (ev) => {
        if (this.ws === ws) this.lastHeard = Date.now()
        return (frames = frames.then(() => onFrame(ev)).catch(() => {}))
      }
      const onFrame = async (ev: { data: unknown }): Promise<void> => {
        if (this.stopped || gen !== this.connectGen) return
        if (settled && this.ws !== ws) return
        let m: { t?: string; code?: string; r?: unknown; he?: string; pqct?: string; box?: string }
        try {
          m = JSON.parse(String(ev.data))
        } catch {
          return ws.close()
        }
        if (m.t === 'hello-ok' && finish) {
          // Single use: a replayed hello-ok must not rebuild the channel (counters back at 0 would reuse nonces).
          const complete = finish
          finish = null
          try {
            channel = (await complete(m as { he: string; pqct?: string; box: string })).channel
            if (settled || this.stopped || gen !== this.connectGen) return ws.close()
            settled = true
            clearTimeout(deadline)
            cleanupRace(ws)
            this.ws = ws
            this.channel = channel
            this.retry = 0
            this.startKeepalive(ws)
            if (direct) {
              this.directUrl = direct
              this.directFailed.delete(direct)
              this.promoteDirect(direct)
              this.opts.onTransport?.('direct', direct)
            } else {
              this.directUrl = null
            }
            this.opts.onStatus('online')
            // Proves to the host that we hold our key, so it counts this device as live.
            void this.send({ t: 'ping' })
          } catch {
            // The welcome didn't open: on the relay that means removed/impostor; on a stale
            // direct IP it could just be another Mac on the same DHCP address, so let the
            // relay decide.
            if (!direct) sockUnpaired = true
            ws.close()
          }
        } else if (m.t === 'rec' && channel && this.ws === ws && typeof m.r === 'string') {
          try {
            this.opts.onMessage(await channel.open<HostMessage>(m.r))
          } catch {
            ws.close()
          }
        } else if (m.t === 'error' && (m.code === 'unknown-client' || m.code === 'revoked')) {
          if (!direct || this.ws === ws) sockUnpaired = true
        } else if (m.t === 'error' && m.code === 'pending-approval') {
          // Told after the handshake (once this device proved its key).
          if (!direct || this.ws === ws) sockPending = true
        }
      }
      ws.onclose = (ev) => {
        clearTimeout(deadline)
        activeSockets.delete(ws)
        if (this.ws === ws) {
          this.onActiveClose(ws, ev, sockUnpaired, sockPending)
          return
        }
        if (!settled) {
          if (direct) {
            this.directFailed.set(direct, Date.now())
          } else {
            relayCloseCode = ev.code
            if (sockUnpaired) unpaired = true
            if (sockPending) pendingApproval = true
          }
          if (ev.reason) lastReason = ev.reason
          maybeFinishAllFailed()
        }
      }
      ws.onerror = () => {}
    }

    const startRelay = (): void => {
      if (relayStarted || settled || this.stopped || gen !== this.connectGen) return
      relayStarted = true
      if (fallbackTimer) {
        clearTimeout(fallbackTimer)
        fallbackTimer = null
      }
      startAttempt(undefined)
    }

    if (directCandidates.length > 0) {
      for (const url of directCandidates) startAttempt(url)
      if (!settled && !relayStarted && activeSockets.size > 0) {
        fallbackTimer = setTimeout(startRelay, DIRECT_HEADSTART_MS)
      }
    } else {
      startRelay()
    }
  }

  /**
   * Try a direct address alongside an active relay session and resolve whether it took over
   * (a direct attempt that fails changes nothing).
   */
  private tryUpgrade(direct: string, gen: number): Promise<boolean> {
    if (this.stopped || gen !== this.connectGen || this.directUrl) return Promise.resolve(false)
    const id = this.opts.identity
    let ws: WebSocket
    try {
      ws = new WebSocket(wsUrl(direct, `/v1/client?host=${encodeURIComponent(id.host)}`))
    } catch {
      this.directFailed.set(direct, Date.now())
      return Promise.resolve(false)
    }
    this.trialSockets.add(ws)
    let settle: (ok: boolean) => void = () => {}
    const settled = new Promise<boolean>((resolve) => (settle = resolve))
    let channel: Channel | null = null
    let finish: ((r: { he: string; pqct?: string; box: string }) => Promise<{ channel: Channel; welcome: unknown }>) | null = null
    let sockUnpaired = false
    let sockPending = false
    const deadline = setTimeout(() => {
      if (!channel) {
        try {
          ws.close()
        } catch {}
      }
    }, DIRECT_HANDSHAKE_MS)

    ws.onopen = async () => {
      if (this.stopped || gen !== this.connectGen || this.directUrl) {
        try {
          ws.close()
        } catch {}
        return
      }
      const psk = id.psk ? unb64u(id.psk) : undefined
      const start = await sessionClientStart(id.key, unb64u(id.hostPub), psk)
      if (this.stopped || gen !== this.connectGen || this.directUrl) {
        try {
          ws.close()
        } catch {}
        return
      }
      finish = start.finish
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(start.message))
    }

    let frames: Promise<void> = Promise.resolve()
    ws.onmessage = (ev) => {
      if (this.ws === ws) this.lastHeard = Date.now()
      return (frames = frames.then(() => onFrame(ev)).catch(() => {}))
    }

    const onFrame = async (ev: { data: unknown }): Promise<void> => {
      if (this.ws !== ws && !(!channel && gen === this.connectGen && !this.stopped)) return
      let m: { t?: string; code?: string; r?: unknown; he?: string; pqct?: string; box?: string }
      try {
        m = JSON.parse(String(ev.data))
      } catch {
        return ws.close()
      }
      if (m.t === 'hello-ok' && finish) {
        const complete = finish
        finish = null
        try {
          channel = (await complete(m as { he: string; pqct?: string; box: string })).channel
          if (this.stopped || this.directUrl || gen !== this.connectGen) return ws.close()
          const old = this.ws
          this.trialSockets.delete(ws)
          this.ws = ws
          this.channel = channel
          this.directUrl = direct
          this.directFailed.delete(direct)
          this.retry = 0
          clearTimeout(deadline)
          this.startKeepalive(ws)
          this.promoteDirect(direct)
          try {
            old?.close()
          } catch {}
          settle(true)
          this.opts.onTransport?.('direct', direct)
          this.opts.onStatus('online')
          void this.send({ t: 'ping' })
        } catch {
          ws.close()
        }
      } else if (m.t === 'rec' && channel && this.ws === ws && typeof m.r === 'string') {
        try {
          this.opts.onMessage(await channel.open<HostMessage>(m.r))
        } catch {
          ws.close()
        }
      } else if (m.t === 'error' && (m.code === 'unknown-client' || m.code === 'revoked')) {
        if (this.ws === ws) sockUnpaired = true
      } else if (m.t === 'error' && m.code === 'pending-approval') {
        if (this.ws === ws) sockPending = true
      }
    }

    ws.onclose = (ev) => {
      clearTimeout(deadline)
      this.trialSockets.delete(ws)
      if (this.ws === ws) {
        this.onActiveClose(ws, ev, sockUnpaired, sockPending)
        return
      }
      if (!channel) {
        this.directFailed.set(direct, Date.now())
        settle(false)
      }
    }
    ws.onerror = () => {}
    return settled
  }
}
