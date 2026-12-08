// End to end through the real Go relay: pairing, encrypted session, revocation.
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, execFileSync, type ChildProcess } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { b64u, generateKeyPair, hostIdFor, sessionClientStart, unb64u } from '../protocol/crypto.ts'
import { pairWithHost, RelayClient, RelayHost, type PairedClient } from '../protocol/session.ts'
import { fetchPairingCode, postPairingCode } from '../protocol/paircode.ts'
import { UPLOAD_CHUNK_BYTES, type ClientMessage, type HostMessage } from '../protocol/messages.ts'

// RELAY_URL tests an already-running relay (e.g. the deployment, via port-forward);
// otherwise a fresh one is built and started.
const PORT = 18000 + Math.floor(Math.random() * 1000)
const RELAY = process.env.RELAY_URL ?? `http://127.0.0.1:${PORT}`
let relay: ChildProcess
let relayLog = ''

before(async () => {
  if (process.env.RELAY_URL) return
  const dir = mkdtempSync(join(tmpdir(), 'relay-'))
  execFileSync('go', ['build', '-o', join(dir, 'relay'), '.'], { cwd: join(import.meta.dirname, '..') })
  relay = spawn(join(dir, 'relay'), ['-addr', `127.0.0.1:${PORT}`, '-data', dir])
  relay.stderr!.on('data', (d) => (relayLog += d))
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(`${RELAY}/health`)).ok) return
    } catch {}
    await new Promise((r) => setTimeout(r, 100))
  }
  throw new Error('relay did not start')
})

after(() => relay?.kill())

const until = async <T>(fn: () => T | undefined, ms = 5000): Promise<T> => {
  const end = Date.now() + ms
  while (Date.now() < end) {
    const v = fn()
    if (v !== undefined && v !== false) return v
    await new Promise((r) => setTimeout(r, 25))
  }
  throw new Error('timed out')
}

async function startHost(opts: { keyBound?: boolean } = { keyBound: true }) {
  const clients: PairedClient[] = []
  const received: { client: string; msg: ClientMessage }[] = []
  let status = ''
  const key = await generateKeyPair()
  const host = new RelayHost({
    relay: RELAY,
    hostId: opts.keyBound ? await hostIdFor(key.publicKey) : 'test-host-' + Math.random().toString(36).slice(2, 12),
    hostSecret: 'secret-'.padEnd(40, 'x'),
    hostName: 'Test Mac',
    key,
    clients: () => clients,
    onPaired: (c) => clients.push(c),
    onMessage: (_conn, client, msg) => {
      if (msg.t !== 'ping') received.push({ client: client.name, msg }) // the client pings on connect
    },
    onSession: () => {},
    onStatus: (s) => (status = s)
  })
  host.start()
  await until(() => status === 'online')
  return { host, clients, received }
}

test('pair, then talk end to end through the relay', async () => {
  const { host, clients, received } = await startHost({ keyBound: true })
  const phoneKey = await generateKeyPair()
  const identity = await pairWithHost(phoneKey, host.newPairing(), 'Test iPhone')
  assert.equal(identity.hostName, 'Test Mac')
  assert.equal(clients.length, 1)
  assert.equal(clients[0].name, 'Test iPhone')
  assert.ok(identity.psk && unb64u(identity.psk).length === 32, 'pair PSK negotiated')
  assert.equal(clients[0].psk, identity.psk)

  const got: HostMessage[] = []
  let status = ''
  const phone = new RelayClient({ identity, onMessage: (m) => got.push(m), onStatus: (s) => (status = s) })
  phone.start()
  await until(() => status === 'online')
  await phone.send({ t: 'text', pane: 7, text: 'npm test', submit: true })
  const r = await until(() => received[0])
  assert.deepEqual(r, { client: 'Test iPhone', msg: { t: 'text', pane: 7, text: 'npm test', submit: true } })
  // A full upload chunk (incompressible bytes) still fits a client frame.
  const chunk = Buffer.from(Array.from({ length: UPLOAD_CHUNK_BYTES }, () => Math.floor(Math.random() * 256))).toString('base64')
  await phone.send({ t: 'upload', id: 'up1', name: 'photo.jpg', size: UPLOAD_CHUNK_BYTES, seq: 0, data: chunk, last: true })
  const up = await until(() => received[1])
  assert.equal(up.msg.t === 'upload' && up.msg.data, chunk)
  await host.send('all', { t: 'pong' })
  assert.deepEqual(await until(() => got[0]), { t: 'pong' })
  // The relay only ever logs routing, never content.
  if (!process.env.RELAY_URL) assert.ok(!relayLog.includes('npm test'))
  phone.stop()
  host.stop()
})

test('a device counts as live only once it proves its key', async () => {
  const { host, clients } = await startHost()
  const key = await generateKeyPair()
  const identity = await pairWithHost(key, host.newPairing(), 'Phone')
  // A raw hello names the key id (which isn't secret) but can't prove the key.
  const hostUrl = RELAY.replace(/^http/, 'ws') + `/v1/client?host=${encodeURIComponent(identity.host)}`
  const raw = new WebSocket(hostUrl)
  await new Promise((r) => (raw.onopen = r))
  const hello = await sessionClientStart(key, unb64u(identity.hostPub))
  raw.send(JSON.stringify(hello.message))
  await new Promise((r) => (raw.onmessage = r))
  await new Promise((r) => setTimeout(r, 200))
  assert.equal(host.sessions().length, 0, 'a hello alone must not count')
  raw.close()
  // A real client's first (ping) record does.
  let status = ''
  const phone = new RelayClient({ identity, onMessage: () => {}, onStatus: (s) => (status = s) })
  phone.start()
  await until(() => host.sessions().length === 1 || undefined)
  assert.equal(clients.length, 1)
  phone.stop()
  host.stop()
})

test('a pairing code works once', async () => {
  const { host } = await startHost()
  const info = host.newPairing()
  await pairWithHost(await generateKeyPair(), info, 'first')
  await assert.rejects(pairWithHost(await generateKeyPair(), info, 'second'), /expired or was already used/)
  host.stop()
})

test('a revoked device is told it was removed and stops retrying', async () => {
  const { host, clients } = await startHost()
  const identity = await pairWithHost(await generateKeyPair(), host.newPairing(), 'Old phone')
  let status = ''
  const phone = new RelayClient({ identity, onMessage: () => {}, onStatus: (s) => (status = s) })
  phone.start()
  await until(() => status === 'online')
  // Revoke on the Mac: forget the key and drop its live session.
  const cid = clients[0].cid
  clients.splice(0)
  host.disconnectClient(cid)
  // The phone reconnects, presents a key the Mac no longer knows, and is told so.
  await until(() => status === 'unpaired', 15000)
  phone.stop()
  host.stop()
})

test('an offline host is reported as such', async () => {
  const { host } = await startHost()
  const identity = await pairWithHost(await generateKeyPair(), host.newPairing(), 'p')
  host.stop()
  await new Promise((r) => setTimeout(r, 200))
  let status = ''
  const phone = new RelayClient({ identity, onMessage: () => {}, onStatus: (s) => (status = s) })
  phone.start()
  await until(() => status === 'host-offline')
  phone.stop()
})

test('a key-bound host id: only the key that derives it can be that host', async () => {
  const key = await generateKeyPair()
  const id = await hostIdFor(key.publicKey)
  const statuses: string[] = []
  const impostor = new RelayHost({
    relay: RELAY,
    hostId: id,
    hostSecret: 'secret-'.padEnd(40, 'y'),
    hostName: 'Impostor',
    key: await generateKeyPair(), // a different key
    clients: () => [],
    onPaired: () => {},
    onMessage: () => {},
    onSession: () => {},
    onStatus: (s, d) => statuses.push(`${s}:${d ?? ''}`)
  })
  impostor.start()
  await until(() => statuses.find((s) => s.startsWith('offline')))
  assert.equal(statuses.includes('online:'), false)
  impostor.stop()
})

test("a pairing link with someone else's key and the Mac's id is refused before connecting (CONVOKE-40)", async () => {
  const { host, clients } = await startHost()
  const info = host.newPairing()
  const attacker = await generateKeyPair()
  await assert.rejects(pairWithHost(await generateKeyPair(), { ...info, hostPub: b64u(attacker.publicKey) }, 'p'), /doesn't match its Mac's key/)
  assert.equal(clients.length, 0)
  host.stop()
})

test('direct: a paired client moves its session to the host directly, and back to the relay when that ends', async () => {
  const { startDirectServer } = await import('../protocol/direct-server.ts')
  const { host, received } = await startHost({ keyBound: true })
  const direct = await startDirectServer(() => host, 0, '127.0.0.1')
  const url = `ws://127.0.0.1:${direct.port}`
  const identity = await pairWithHost(await generateKeyPair(), host.newPairing(), 'Other Mac')
  const got: HostMessage[] = []
  const via: string[] = []
  let status = ''
  const client = new RelayClient({ identity, onMessage: (m) => got.push(m), onStatus: (s) => (status = s), onTransport: (t) => via.push(t) })
  client.start()
  await until(() => status === 'online')
  await until(() => host.sessions().length === 1)
  assert.equal(host.isDirect(host.sessions()[0].conn), false, 'first through the relay')

  // Told where the host is (its state does this): the session moves there; the relay one goes.
  client.setDirect(['ws://127.0.0.1:1', url])
  await until(() => client.direct === url)
  await until(() => host.sessions().length === 1 && host.isDirect(host.sessions()[0].conn))
  assert.deepEqual(via, ['direct'])
  await client.send({ t: 'text', pane: 7, text: 'over the LAN', submit: true })
  await until(() => received.some((r) => r.msg.t === 'text' && r.msg.text === 'over the LAN'))
  await host.send(host.sessions()[0].conn, { t: 'pong' })
  await until(() => got.some((m) => m.t === 'pong'))

  // The direct link goes (the Mac left the network): back through the relay, by itself.
  direct.close()
  await until(() => via.includes('relay'), 8000)
  await until(() => status === 'online' && host.sessions().length === 1 && !host.isDirect(host.sessions()[0].conn), 20000)
  assert.equal(client.direct, null)
  client.stop()
  host.stop()
})

test('direct: an unknown device gets nothing it can use, and pairing is not offered there', async () => {
  const { startDirectServer } = await import('../protocol/direct-server.ts')
  const { host, clients } = await startHost({ keyBound: true })
  const direct = await startDirectServer(() => host, 0, '127.0.0.1')
  const stranger = await generateKeyPair()
  const hostPub = unb64u(host.newPairing().hostPub)
  // A hello from a key the host doesn't know: a decoy answer, then dropped.
  const ws = new WebSocket(`ws://127.0.0.1:${direct.port}/v1/client?host=x`)
  const frames: string[] = []
  ws.onmessage = (ev) => frames.push(String(ev.data))
  await new Promise<void>((r) => (ws.onopen = () => r()))
  const start = await sessionClientStart(stranger, hostPub)
  ws.send(JSON.stringify(start.message))
  await until(() => frames.length > 0)
  await assert.rejects(start.finish(JSON.parse(frames[0])), 'the decoy opens nothing')
  // A pairing attempt on the direct port: refused, even with a valid code.
  const p = new WebSocket(`ws://127.0.0.1:${direct.port}/v1/client?host=x`)
  const closed = new Promise<void>((r) => (p.onclose = () => r()))
  await new Promise<void>((r) => (p.onopen = () => r()))
  p.send(JSON.stringify({ t: 'pair', ce: 'x', box: 'y' }))
  await closed
  assert.equal(clients.length, 0)
  ws.close()
  direct.close()
  host.stop()
})

test('direct-first: connects directly from remembered addresses even when the relay is unreachable', async () => {
  const { startDirectServer } = await import('../protocol/direct-server.ts')
  const { host, received } = await startHost({ keyBound: true })
  const direct = await startDirectServer(() => host, 0, '127.0.0.1')
  const url = `ws://127.0.0.1:${direct.port}`
  const identity = await pairWithHost(await generateKeyPair(), host.newPairing(), 'Other Mac')
  // Disconnect the host from the relay too: the direct link needs no relay at all.
  host.stop()

  const got: HostMessage[] = []
  const via: string[] = []
  const saved: string[][] = []
  let status = ''
  const client = new RelayClient({
    identity: { ...identity, relay: 'http://127.0.0.1:1', direct: ['ws://127.0.0.1:1', url] },
    onMessage: (m) => got.push(m),
    onStatus: (s) => (status = s),
    onTransport: (t) => via.push(t),
    onDirectUrls: (urls) => saved.push(urls)
  })
  client.start()
  await until(() => status === 'online' && client.direct === url, 5000)
  await until(() => host.sessions().length === 1 && host.isDirect(host.sessions()[0].conn))
  assert.deepEqual(via, ['direct'])
  // The working direct URL is promoted to the front for next time.
  assert.equal(saved.at(-1)?.[0], url)
  await client.send({ t: 'text', pane: 7, text: 'no relay needed', submit: true })
  await until(() => received.some((r) => r.msg.t === 'text' && r.msg.text === 'no relay needed'))
  await host.send(host.sessions()[0].conn, { t: 'pong' })
  await until(() => got.some((m) => m.t === 'pong'))

  client.stop()
  direct.close()
})

test('direct-first: falls back quickly to the relay when remembered direct addresses fail', async () => {
  const { host } = await startHost({ keyBound: true })
  const identity = await pairWithHost(await generateKeyPair(), host.newPairing(), 'Other Mac')
  let status = ''
  const client = new RelayClient({
    identity: { ...identity, direct: ['ws://127.0.0.1:1'] },
    onMessage: () => {},
    onStatus: (s) => (status = s)
  })
  const t0 = Date.now()
  client.start()
  await until(() => status === 'online', 5000)
  await until(() => host.sessions().length === 1)
  assert.equal(client.direct, null)
  assert.equal(host.isDirect(host.sessions()[0].conn), false)
  assert.ok(Date.now() - t0 < 3000, 'fallback to relay should not stall')
  client.stop()
  host.stop()
})

test('keepalive: drops a silent connection and reconnects', async () => {
  const { host } = await startHost({ keyBound: true })
  const identity = await pairWithHost(await generateKeyPair(), host.newPairing(), 'Other Mac')
  const statuses: string[] = []
  const client = new RelayClient({
    identity,
    onMessage: () => {},
    onStatus: (s) => statuses.push(s),
    // startHost does not reply to ping, so silenceLimitMs triggers cleanly.
    keepalive: { pingEveryMs: 80, silenceLimitMs: 220 }
  })
  client.start()
  await until(() => statuses.filter((s) => s === 'online').length >= 2, 6000)
  assert.ok(statuses.includes('offline'), 'silent socket was closed before reconnecting')
  client.stop()
  host.stop()
})

test('heartbeat: host stays online on relay ping/pong and direct server reaps silent sockets', async () => {
  const { startDirectServer } = await import('../protocol/direct-server.ts')
  const { createConnection } = await import('node:net')
  const key = await generateKeyPair()
  const hostId = await hostIdFor(key.publicKey)
  const statuses: string[] = []
  const host = new RelayHost({
    relay: RELAY,
    hostId,
    hostSecret: 'ignored',
    hostName: 'Heartbeat Mac',
    key,
    clients: () => [],
    onPaired: () => {},
    onMessage: () => {},
    onSession: () => {},
    onStatus: (s) => statuses.push(s),
    keepalive: { pingEveryMs: 80, silenceLimitMs: 250 }
  })
  host.start()
  await until(() => statuses.at(-1) === 'online', 5000)
  // Stays online well past silenceLimitMs because hub.go replies {t:'pong'} to {t:'ping'}.
  await new Promise((r) => setTimeout(r, 500))
  assert.equal(statuses.filter((s) => s === 'offline').length, 0, 'relay heartbeat keeps host online')

  // Direct server reaps a silent upgraded socket that ignores RFC 6455 pings.
  const direct = await startDirectServer(() => host, 0, '127.0.0.1', { pingEveryMs: 80, silenceLimitMs: 220 })
  const closed = new Promise<void>((resolve) => {
    const raw = createConnection({ host: '127.0.0.1', port: direct.port }, () => {
      raw.write(
        `GET /v1/client?host=${hostId} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`
      )
    })
    raw.on('data', () => {}) // drain without answering pings
    raw.on('close', () => resolve())
  })
  const t0 = Date.now()
  await Promise.race([
    closed,
    new Promise<never>((_, rej) => setTimeout(() => rej(new Error('silent direct socket was not reaped')), 3000))
  ])
  assert.ok(Date.now() - t0 < 2500)

  direct.close()
  host.stop()
})

test('pairing by code: the link sealed with six words, parked on the relay, fetched and opened', async () => {
  const info = { relay: RELAY, host: 'hostid-for-a-code-test', hostPub: b64u(new Uint8Array(32).fill(7)), code: b64u(new Uint8Array(16).fill(9)), name: 'Code Mac' }
  const posted = await postPairingCode(info, 60_000)
  assert.match(posted.code, /^http:\/\/127\.0\.0\.1:\d+ \d{2,4}(-[a-z]{3,8}){6}$/)
  assert.deepEqual(await fetchPairingCode(posted.code), info)
  // Mistyped: a word wrong, or the slot.
  const words = posted.code.split(' ')[1].split('-')
  const wrongWord = posted.code.replace(words[6], words[6] === 'zoo' ? 'abandon' : 'zoo')
  await assert.rejects(fetchPairingCode(wrongWord), /don't open/)
  // Taken back (paired, or stopped): gone.
  await posted.remove()
  await assert.rejects(fetchPairingCode(posted.code), /No such code/)
})
