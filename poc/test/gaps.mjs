// Regression cases for the 1.0 gap review (2026-10-28). Each failed against commit 74c22eb. Values stay out of
// assertion output (see helpers.mjs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { randomBytes } from 'node:crypto'
import { setup, truthy, plant } from './helpers.mjs'
import { serve } from '../server.mjs'
import { StreamScrub } from '../scrub.mjs'
import { Gate } from '../gate.mjs'
import { ProofChecker, prove } from '../dpop.mjs'
import { issue, derive } from '../grant.mjs'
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

test('G6 counters for expired grants are dropped, so a long-running relay does not keep them', async () => {
  let t = Date.now()
  const { gate, custodian, handle } = setup({ clock: () => new Date(t) })
  const h = handle('GITHUB_TOKEN'), detail = { identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'], actions: ['GET'], paths: ['/user'], limits: { quota: 5, per_minute: 5 } }
  for (let i = 0; i < 20; i++) {
    const k = newKey(), chain = issue({ custodian, audience: gate.audience, holder: k.jwk, agent: `a${i}`, details: [detail], ttl: 60, now: t / 1000 })
    const proof = prove({ key: k, method: 'GET', url: 'https://gate.example/api.github.com/user', chain, now: t / 1000 })
    truthy((await gate.decide({ method: 'GET', host: 'api.github.com', path: '/user', headers: [['Authorization', `Bearer ${h}`]], body: Buffer.alloc(0), remote: { grant: chain, proof } })).forward, 'a granted request was refused')
  }
  const before = gate.counterEntries()
  truthy(before >= 40, 'each grant counts its own quota and minute')
  t += 3_600_000
  for (let i = 0; i < 1024; i++) await gate.decide({ method: 'GET', host: 'nowhere.example', path: '/', headers: [], body: Buffer.alloc(0) })
  assert.equal(gate.counterEntries(), 0)
})

test('G7 a relay lists keys only to a grant holder with a proof, and only the keys the grant names', async () => {
  const { gate, custodian } = setup()
  const server = await serve(gate, { relay: true, dial: () => 'http://127.0.0.1:9' })
  const url = `http://127.0.0.1:${server.address().port}/.well-known/stand-in`
  try {
    const bare = await fetch(url)
    assert.equal(bare.status, 401)
    assert.equal(bare.headers.get('sti-refusal'), 'consumer-proof')
    const k = newKey(), chain = issue({ custodian, audience: gate.audience, holder: k.jwk, agent: 'm', details: [{ identifier: 'OPENAI_API_KEY', locations: ['https://api.openai.com'] }] })
    const proof = () => prove({ key: k, method: 'GET', url: 'https://gate.example/.well-known/stand-in', chain })
    const ok = await fetch(url, { headers: { 'sti-grant': chain, dpop: proof() } })
    assert.equal(ok.status, 200)
    assert.deepEqual((await ok.json()).keys.map(x => x.name), ['OPENAI_API_KEY'])
    const p = proof()
    await fetch(url, { headers: { 'sti-grant': chain, dpop: p } })
    assert.equal((await fetch(url, { headers: { 'sti-grant': chain, dpop: p } })).status, 401, 'a proof is used once')
  } finally { server.close() }
})

test('G8 one approval card at a time per consumer and key, and a request not approved spends no budget', async () => {
  let release, cards = 0
  const approver = async () => { cards++; return new Promise(r => { release = r }) }
  const { gate, handle } = setup({ approver, keys: [
    { name: 'K', value: plant(), locations: ['https://api.example.com'], approval: 'each' },
    { name: 'L', value: plant(), locations: ['https://api.example.com'], approval: 'each', limits: { quota: 1, per_minute: 1 } }] })
  const r = n => gate.decide({ method: 'POST', host: 'api.example.com', path: '/pay', headers: [['Authorization', `Bearer ${handle(n)}`]], body: Buffer.from('{}') })
  const tick = () => new Promise(x => setImmediate(x))
  const first = r('K')
  await tick()
  const second = await r('K')
  assert.equal(second.refuse?.code, 'approval-timeout', 'a second card was opened while one waits')
  assert.equal(cards, 1)
  release({ decision: 'deny' })
  assert.equal((await first).refuse?.code, 'approval-denied')
  // L allows one request a minute and one in all: a denied and a timed-out request must leave both unspent.
  for (const decision of ['deny', 'timeout']) {
    const before = cards, p = r('L')
    await tick()
    assert.equal(cards, before + 1, `the ${decision === 'deny' ? 'first' : 'denied'} request used up L's quota or minute`)
    release({ decision })
    truthy((await p).refuse, 'a request that was not approved went out')
  }
})

test('G9 a value in a response header name never reaches the agent', async () => {
  const { gate, handle, values } = setup()
  const up = createServer((q, s) => { s.writeHead(200, { [`x-${(q.headers.authorization ?? '').slice(7)}`]: '1', 'x-kept': 'yes' }); s.end('ok') })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  const server = await serve(gate, { dial: () => `http://127.0.0.1:${up.address().port}` })
  try {
    const r = await fetch(`http://127.0.0.1:${server.address().port}/api.openai.com/v1/x`, { headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    truthy(![...r.headers.keys()].some(k => k.includes(values.OPENAI_API_KEY.toLowerCase())), 'the value came back as a header name')
    assert.equal(r.headers.get('x-kept'), 'yes')
  } finally { server.close(); up.close() }
})

test('G10 a body that is mostly NUL bytes streams through quickly and unchanged', async () => {
  const { gate, handle } = setup()
  const bytes = Buffer.alloc(8 << 20), up = await upstream(bytes)
  try {
    const t = performance.now()
    const r = await through(gate, up, '/bin', { headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    const ms = performance.now() - t
    truthy(r.body.equals(bytes), 'the body changed')
    truthy(ms < 5000, `8 MiB of NUL took ${Math.round(ms)} ms`)
  } finally { up.close() }
})

test('G11 a value spread over zero-padded entities longer than the stream window is cut, not released', async () => {
  const { gate, values } = setup()
  const v = values.OPENAI_API_KEY
  const pad = c => `&#${'0'.repeat(60000)}${c.codePointAt(0)};`
  const stream = new StreamScrub(gate.scrubber.forBytes())
  let out = '', cut = false
  try { for (const c of v) out += stream.push(pad(c)); out += stream.end() } catch { cut = true }
  const seen = out.replace(/&#0*(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
  truthy(cut && !seen.includes(v), 'the amplified value went out whole')
})

test('G12 an RFC 2231 multipart field name (name*=) that spells _method counts as an override', async () => {
  const { gate, handle } = setup({ keys: [{ name: 'K', value: plant(), locations: ['https://api.example.com'], actions: ['POST'] }] })
  for (const disp of [`name*=utf-8''%5Fmethod`, `name*=UTF-8''_method`, `name*0="_met"; name*1="hod"`, `name*0*=utf-8''%5Fmet; name*1=hod`]) {
    const body = Buffer.from(`--b\r\nContent-Disposition: form-data; ${disp}\r\n\r\nDELETE\r\n--b--\r\n`)
    const d = await gate.decide({ method: 'POST', host: 'api.example.com', path: '/x', headers: [['Authorization', `Bearer ${handle('K')}`], ['Content-Type', 'multipart/form-data; boundary=b']], body })
    assert.equal(d.refuse?.code, 'method-override', disp)
  }
})

test('G13 a child that copies a sibling\'s jti does not spend the sibling\'s budget', async () => {
  const { gate, custodian, handle } = setup()
  const a = newKey(), b = newKey(), c = newKey(), h = handle('GITHUB_TOKEN')
  const d = { identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'], actions: ['GET'], paths: ['/user'] }
  const root = issue({ custodian, audience: gate.audience, holder: a.jwk, agent: 'a', details: [d] })
  const sib = derive({ chain: root, holderKey: a.privateKey, child: b.jwk, agent: 'b', details: [{ ...d, limits: { quota: 1 } }], jti: 'same' })
  const thief = derive({ chain: root, holderKey: a.privateKey, child: c.jwk, agent: 'c', details: [{ ...d, limits: { quota: 5 } }], jti: 'same' })
  const call = (chain, key) => gate.decide({ method: 'GET', host: 'api.github.com', path: '/user', headers: [['Authorization', `Bearer ${h}`]], body: Buffer.alloc(0),
    remote: { grant: chain, proof: prove({ key, method: 'GET', url: 'https://gate.example/api.github.com/user', chain }) } })
  truthy((await call(thief, c)).forward, 'the thief was refused')
  truthy((await call(sib, b)).forward, 'the sibling\'s one request was spent by another chain')
})
