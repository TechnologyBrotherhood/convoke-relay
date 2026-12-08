// Known-answer vectors from the TypeScript protocol, for other implementations (the
// iOS app's ConvokeKit, and convoke-cli in Go) to reproduce byte for byte:
// node test/vectors.ts > vectors.json
import { formatCode, openPairing, sealPairing, WORDS } from '../protocol/paircode.ts'
import { b64u, sha256, Channel, derivePairingPsk, hostFingerprint, hostIdFor, keyId, MLKEM768_CT_BYTES, MLKEM768_PUB_BYTES, openPush, sealPush, sessionKeysV3, unb64u } from '../protocol/crypto.ts'

const bytes = (n: number, seed: number): Uint8Array<ArrayBuffer> => Uint8Array.from({ length: n }, (_, i) => (i * 31 + seed) & 0xff)
const sendKey = bytes(32, 1)
const recvKey = bytes(32, 2)
const pub = bytes(32, 3)
const messages = [{ t: 'subscribe', pane: 12 }, { t: 'text', pane: 12, text: 'héllo ✓', submit: true }]

const sender = await Channel.create(sendKey, recvKey)
const records = []
for (const m of messages) records.push({ json: JSON.stringify(m), record: await sender.seal(m) })

// The other end decrypts with the keys swapped.
const receiver = await Channel.create(recvKey, sendKey)
for (const r of records) await receiver.open(r.record)

// A sealed push alert (fixed key and nonce), and that it opens.
const pushKey = bytes(32, 4)
const alert = { title: 'Wikipen: Blog post SEO', body: 'Claude needs your permission to use Bash ✓', pane: 271, host: 'h-1' }
const push = { key: b64u(pushKey), alert, sealed: await sealPush(pushKey, alert, bytes(12, 5)) }
if (JSON.stringify(await openPush(pushKey, push.sealed)) !== JSON.stringify(alert)) throw new Error('push vector does not open')

// Pair-time post-quantum PSK derivation vector.
const pskInputs = { shared: bytes(32, 10), code: bytes(32, 11), ce: bytes(32, 12), clientPub: bytes(32, 13), hostPub: bytes(32, 14) }
const derivedPsk = await derivePairingPsk(pskInputs.shared, pskInputs.code, pskInputs.ce, pskInputs.clientPub, pskInputs.hostPub)
const pairingPsk = {
  shared: b64u(pskInputs.shared),
  code: b64u(pskInputs.code),
  ce: b64u(pskInputs.ce),
  clientPub: b64u(pskInputs.clientPub),
  hostPub: b64u(pskInputs.hostPub),
  psk: b64u(derivedPsk)
}

// Hybrid X25519 + ML-KEM-768 session key derivation vectors (both without and with pair PSK).
const es = bytes(32, 20)
const ee = bytes(32, 21)
const se = bytes(32, 22)
const pqss = bytes(32, 23)
const cid = await keyId(pskInputs.clientPub)
const ce = bytes(32, 24)
const he = bytes(32, 25)
const hostPub = bytes(32, 26)
const pqe = bytes(MLKEM768_PUB_BYTES, 27)
const pqct = bytes(MLKEM768_CT_BYTES, 28)
const kV3 = await sessionKeysV3(es, ee, se, pqss, cid, ce, he, hostPub, pqe, pqct)
const kV3Psk = await sessionKeysV3(es, ee, se, pqss, cid, ce, he, hostPub, pqe, pqct, derivedPsk)
const sessionV3 = {
  es: b64u(es),
  ee: b64u(ee),
  se: b64u(se),
  pqss: b64u(pqss),
  cid,
  ce: b64u(ce),
  he: b64u(he),
  hostPub: b64u(hostPub),
  pqe: b64u(pqe),
  pqct: b64u(pqct),
  psk: b64u(derivedPsk),
  c2h: b64u(kV3.c2h),
  h2c: b64u(kV3.h2c),
  c2hPsk: b64u(kV3Psk.c2h),
  h2cPsk: b64u(kV3Psk.h2c)
}

// Pairing by code: a pairing link sealed with six words (fixed salt and nonce), and the
// word list itself (its SHA-256, lines joined by \n), which every port must have exactly.
const codeWords = ['maple', 'orbit', 'tiger', 'crisp', 'lunar', 'sword']
const codeInfo = { relay: 'https://relay.cnvk.si', host: 'hostid0123456789abcdef', hostPub: b64u(bytes(32, 30)), code: b64u(bytes(16, 31)), name: 'Roshan\'s Mac ✓' }
const codeBox = await sealPairing(codeInfo, codeWords, bytes(16, 32), bytes(12, 33))
if (JSON.stringify(await openPairing(codeBox, codeWords)) !== JSON.stringify(codeInfo)) throw new Error('pair code vector does not open')
const pairCode = {
  words: codeWords,
  code: formatCode(47, codeWords),
  info: codeInfo,
  box: codeBox,
  wordList: b64u(await sha256(new TextEncoder().encode(WORDS.join('\n')) as Uint8Array<ArrayBuffer>))
}

process.stdout.write(
  JSON.stringify(
    {
      sendKey: b64u(sendKey),
      recvKey: b64u(recvKey),
      pub: b64u(pub),
      keyId: await keyId(pub),
      hostId: await hostIdFor(pub),
      fingerprint: await hostFingerprint(pub),
      records,
      roundTrip: b64u(unb64u(b64u(pub))),
      push,
      pairCode,
      pairingPsk,
      sessionV3
    },
    null,
    2
  ) + '\n'
)
