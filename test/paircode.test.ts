import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { CODE_WORDS, formatCode, openPairing, parseCode, randomWords, sealPairing, WORDS } from '../protocol/paircode.ts'

const info = { relay: 'https://relay.cnvk.si', host: 'hostid0123456789abcdef', hostPub: 'Hj1ce5q52PcWNVRzkrHQ7w4tTGuKqcjnBiVEY4KhwN8', code: 'Hz5dfJu62fgXNlV0k7LR8A', name: 'A Mac' }

test('the word list is BIP-39 English, whose first four letters are unique', () => {
  assert.equal(WORDS.length, 2048)
  assert.equal(createHash('sha256').update(WORDS.join('\n') + '\n').digest('hex'), '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda')
  assert.equal(new Set(WORDS.map((w) => w.slice(0, 4))).size, 2048)
})

test('six random words, sealed and opened; wrong words or a changed box do not open', async () => {
  const words = randomWords()
  assert.equal(words.length, CODE_WORDS)
  assert.ok(words.every((w) => WORDS.includes(w)))
  const box = await sealPairing(info, words)
  assert.deepEqual(await openPairing(box, words), info)
  assert.equal(await openPairing(box, [...words.slice(0, 5), words[5] === 'zoo' ? 'abandon' : 'zoo']), null)
  const [v, salt, nonce, ct] = box.split('.')
  const changed = ct.slice(0, 10) + (ct[10] === 'A' ? 'B' : 'A') + ct.slice(11)
  assert.equal(await openPairing([v, salt, nonce, changed].join('.'), words), null)
  assert.equal(await openPairing('nonsense', words), null)
})

test('codes are read however they are typed', () => {
  const words = ['maple', 'orbit', 'tiger', 'crisp', 'lunar', 'sword']
  const want = { relay: 'https://relay.cnvk.si', slot: 47, words }
  assert.equal(formatCode(47, words), '47-maple-orbit-tiger-crisp-lunar-sword')
  assert.deepEqual(parseCode('47-maple-orbit-tiger-crisp-lunar-sword'), want)
  assert.deepEqual(parseCode('  47 Maple ORBIT tige cris luna swor '), want, 'four letters each, any case, spaces')
  assert.deepEqual(parseCode('47.mapl.orbi.tige.cris.luna.swor'), want)
  assert.equal(parseCode('47-maple-orbit-tiger-crisp-lunar'), null, 'five words')
  assert.equal(parseCode('47-maple-orbit-tiger-crisp-lunar-swxrd'), null, 'a word that is not one')
  assert.equal(parseCode('47-map-orbit-tiger-crisp-lunar-sword'), null, 'three letters of a longer word')
  assert.deepEqual(parseCode('47-act-add-age-aim-air-all')?.words, ['act', 'add', 'age', 'aim', 'air', 'all'], 'three-letter words')
  // Another relay: named first.
  assert.equal(formatCode(5123, words, 'https://relay.example.com'), 'relay.example.com 5123-maple-orbit-tiger-crisp-lunar-sword')
  assert.deepEqual(parseCode('relay.example.com 5123-maple-orbit-tiger-crisp-lunar-sword'), { ...want, relay: 'https://relay.example.com', slot: 5123 })
  assert.equal(parseCode('http://evil.example.com 47-maple-orbit-tiger-crisp-lunar-sword'), null, 'plain http only to this machine')
})
