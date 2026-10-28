// Regression cases for the 1.0 gap review (2026-10-28). Each failed against commit 74c22eb. Values stay out of
// assertion output (see helpers.mjs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { randomBytes } from 'node:crypto'
import { setup, truthy, plant } from './helpers.mjs'
import { serve } from '../server.mjs'
import { Gate } from '../gate.mjs'
import { ProofChecker, prove } from '../dpop.mjs'
import { newKey } from '../jose.mjs'

// A loopback upstream: /bin returns `bytes`, /echo reflects the credential inside `bytes`, /len says how much it got.
async function upstream(bytes) {
  const up = createServer((q, s) => {
    let n = 0
    q.on('data', c => { n += c.length })
    q.on('end', () => {
      s.writeHead(200, { 'content-type': 'application/octet-stream' })
      if (q.url.endsWith('/bin')) return s.end(bytes)
      if (q.url.endsWith('/echo')) return s.end(Buffer.concat([bytes, Buffer.from(q.headers.authorization ?? ''), bytes]))
      s.end(String(n))
    })
  })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  return up
}

async function through(gate, up, path, init = {}) {
  const server = await serve(gate, { dial: () => `http://127.0.0.1:${up.address().port}` })
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api.openai.com${path}`, init)
    return { status: res.status, refusal: res.headers.get('sti-refusal'), body: Buffer.from(await res.arrayBuffer()) }
  } finally { server.close() }
}

test('G1 a binary response comes back byte for byte', async () => {
  const { gate, handle } = setup()
  const bytes = randomBytes(64 * 1024), up = await upstream(bytes)
  try {
    const r = await through(gate, up, '/bin', { headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    assert.equal(r.status, 200)
    truthy(r.body.equals(bytes), `binary body changed: sent ${bytes.length} bytes, got ${r.body.length}`)
  } finally { up.close() }
})

test('G1 a value reflected inside a binary response is still scrubbed, and the bytes around it are kept', async () => {
  const { gate, handle, values } = setup()
  const bytes = randomBytes(4096), up = await upstream(bytes)
  try {
    const r = await through(gate, up, '/echo', { headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    truthy(!r.body.includes(Buffer.from(values.OPENAI_API_KEY)), 'the value came back')
    truthy(r.body.subarray(0, bytes.length).equals(bytes) && r.body.subarray(-bytes.length).equals(bytes), 'the bytes around the value changed')
  } finally { up.close() }
})

test('G2 a request body over the limit is refused with 413 too-large, and never forwarded', async () => {
  const { gate, handle } = setup()
  const up = await upstream(Buffer.alloc(0))
  try {
    const big = Buffer.alloc(gate.maxBody + 1, 'a')
    const r = await through(gate, up, '/len', { method: 'POST', body: big, headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    assert.equal(r.status, 413)
    assert.equal(r.refusal, 'too-large')
    const ok = await through(gate, up, '/len', { method: 'POST', body: Buffer.alloc(1024, 'a'), headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    assert.equal(ok.body.toString(), '1024')
  } finally { up.close() }
})

test('G3 a header-site value holding CR, LF, NUL or another control character stops the swap point', () => {
  for (const bad of ['\r\nX-Evil: 1', '\n', '\0', '\x7f', '\t']) {
    assert.throws(() => new Gate({ audience: 'https://gate.example', keys: [{ name: 'K', value: plant() + bad, locations: ['https://api.example.com'] }] }), /control character/)
  }
  // A query site percent-encodes the value, so any character can go there.
  new Gate({ audience: 'https://gate.example', keys: [{ name: 'Q', value: plant() + '\n', locations: ['https://api.example.com'], site: { query: 'key' } }] })
})

test('G4 the replay cache forgets old proofs without walking every proof it holds', () => {
  const k = newKey(), chain = 'a.b.c', url = 'https://gate.example/api.github.com/user'
  const pc = new ProofChecker({ window: 60, remember: 300 })
  const t0 = 1_800_000_000
  for (let i = 0; i < 50; i++) pc.check(prove({ key: k, method: 'GET', url, chain, now: t0 }), { holder: k.jwk, method: 'GET', url, chain, now: t0 })
  assert.equal(pc.size, 50)
  const later = t0 + 301
  pc.check(prove({ key: k, method: 'GET', url, chain, now: later }), { holder: k.jwk, method: 'GET', url, chain, now: later })
  assert.equal(pc.size, 1, 'proofs older than the replay window are dropped')
  const p = prove({ key: k, method: 'GET', url, chain, now: later })
  pc.check(p, { holder: k.jwk, method: 'GET', url, chain, now: later })
  assert.throws(() => pc.check(p, { holder: k.jwk, method: 'GET', url, chain, now: later }), /already used/)
})

test('G5 a quota counts without keeping one entry per request', async () => {
  const { gate, handle } = setup({ keys: [{ name: 'K', value: plant(), locations: ['https://api.example.com'], limits: { quota: 3 } }] })
  const h = handle('K'), got = []
  for (let i = 0; i < 5; i++) got.push(!!(await gate.decide({ method: 'GET', host: 'api.example.com', path: '/x', headers: [['Authorization', `Bearer ${h}`]], body: Buffer.alloc(0) })).forward)
  assert.deepEqual(got, [true, true, true, false, false])
  assert.equal(gate.counterEntries(), 1, 'one counter, not one timestamp per request')
})
