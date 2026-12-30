// Regression cases for the 1.0 gap review (2026-10-28). Each failed against commit 74c22eb. Values stay out of
// assertion output (see helpers.mjs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { randomBytes, randomInt } from 'node:crypto'
import { setup, truthy, plant } from './helpers.mjs'
import { serve } from '../server.mjs'
import { Scrubber, StreamScrub, WITHHELD, WITHHELD_KEY, decodedView } from '../scrub.mjs'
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

// Found by differential fuzzing against impl-go (S8). D1, D3 and D4 failed against commit 510def5; D2 pins a rule
// the Go implementation broke.
const rawTo = (port, text) => new Promise(resolve => {
  const s = connect(port, '127.0.0.1'), got = []
  s.on('data', d => got.push(d))
  const done = () => { const t = Buffer.concat(got).toString('latin1'); resolve({ status: Number(t.match(/^HTTP\/1\.1 (\d{3})/)?.[1] ?? 0), refusal: t.match(/\r\nsti-refusal: *([a-z-]+)/i)?.[1] }) }
  s.on('close', done); s.on('error', done)
  s.write(text)
})

test('D1 a default port is another origin (host-not-bound), not a target that is not exact', async () => {
  const { gate } = setup()
  const d = await gate.decide({ method: 'GET', host: 'api.github.com:443', path: '/user', headers: [], body: Buffer.alloc(0) })
  assert.equal(d.refuse?.code, 'host-not-bound')
})

test('D2 an empty query ("/user?") is not exact: HTTP clients drop the "?", so it would not go out as checked', async () => {
  const { gate, handle } = setup()
  const d = await gate.decide({ method: 'GET', host: 'api.openai.com', path: '/v1/models?', headers: [['Authorization', `Bearer ${handle('OPENAI_API_KEY')}`]], body: Buffer.alloc(0) })
  assert.equal(d.refuse?.code, 'path-not-plain')
})

test('D3 TRACE, CONNECT and a GET or HEAD with a body are refused (bad-request) and never sent', async () => {
  const { gate, handle } = setup()
  const h = [['Authorization', `Bearer ${handle('OPENAI_API_KEY')}`]]
  for (const [method, body] of [['TRACE', ''], ['CONNECT', ''], ['GET', '{"a":1}'], ['HEAD', 'x']]) {
    const d = await gate.decide({ method, host: 'api.openai.com', path: '/v1/models', headers: h, body: Buffer.from(body) })
    assert.equal(d.refuse?.code, 'bad-request', method)
  }
  truthy((await gate.decide({ method: 'GET', host: 'api.openai.com', path: '/v1/models', headers: h, body: Buffer.alloc(0) })).forward, 'a GET with no body was refused')
})

test('D4 the HTTP binding: "#" in the target is path-not-plain, and CONNECT gets a refusal, not a dropped connection', async () => {
  const { gate } = setup()
  const server = await serve(gate)
  try {
    const port = server.address().port
    const frag = await rawTo(port, `GET /api.openai.com/v1/models#x HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`)
    assert.deepEqual([frag.status, frag.refusal], [403, 'path-not-plain'])
    const conn = await rawTo(port, `CONNECT /api.openai.com/v1/models HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`)
    assert.deepEqual([conn.status, conn.refusal], [400, 'bad-request'])
    const empty = await rawTo(port, `CONNECT //v1/models HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`)
    assert.deepEqual([empty.status, empty.refusal], [404, undefined], 'an empty host is outside the route')
  } finally { server.close() }
})

// The longest run of `v` that reads in `text` after numeric entities, \u and percent escapes are undone.
function longestRun(text, v) {
  const dec = [1, 2].reduce(t => t.replace(/&#x0*([0-9a-f]+);?/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#0*([0-9]+);?/g, (_, d) => String.fromCodePoint(+d))
    .replace(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/&amp;/g, '&').replaceAll('\0', ''), text.replaceAll('\0', ''))
  let best = 0
  for (let i = 1; i <= v.length; i++) { let hit = false; for (let j = 0; j + i <= v.length && !hit; j++) hit = dec.includes(v.slice(j, j + i)); if (!hit) break; best = i }
  return best
}

test('D5 a value in an encoding only the decoded view reads does not stream out a character at a time before the cut', async () => {
  const { gate: g0, values } = setup()
  // The planted value, and one that let 8 characters out double-escaped (the tail counted what was left of `&amp;`
  // as text: 16.15).
  for (const [gate, v] of [[g0, values.OPENAI_API_KEY], [setup({ keys: [{ name: 'K', value: 'pv_6YC5ulacCekEqoxstaJonvd3yDJteaSE', locations: ['https://x.example'] }] }).gate, 'pv_6YC5ulacCekEqoxstaJonvd3yDJteaSE']]) {
  const encodings = {
    'padded 8': c => `&#${String(c.codePointAt(0)).padStart(8, '0')};`, 'padded 31': c => `&#x${'0'.repeat(29)}${c.codePointAt(0).toString(16)};`,
    'half entities': (c, i) => (i % 2 ? `&#${c.codePointAt(0)};` : c), 'half percent': (c, i) => (i % 2 ? '%' + c.codePointAt(0).toString(16) : c),
    'double-escaped': c => `&amp;#${c.codePointAt(0)};`, 'double percent': c => '%25' + c.codePointAt(0).toString(16),
  }
  for (const [what, enc] of Object.entries(encodings)) for (const piece of [1, 16, 64, 1 << 20]) {
    const text = '<p>' + [...v].map(enc).join('') + '</p>' + ' '.repeat(600)
    const stream = new StreamScrub(gate.scrubber.forBytes())
    let out = ''
    try { for (let i = 0; i < text.length; i += piece) out += stream.push(text.slice(i, i + piece)); out += stream.end() } catch { /* cut */ }
    assert.ok(longestRun(out, v) < 8, `${what} in pieces of ${piece}: ${longestRun(out, v)} characters of the value went out`)
  }
  }
})

test('D7 a value spread over runs of NUL, raw or escaped, does not stream out before the cut, past 1 MiB of runs too', async () => {
  const { gate, values } = setup()
  const v = values.OPENAI_API_KEY
  for (const [sep, gap, pieces] of [['\0', 64, [1, 7, 64]], ['\0', 4096, [1, 64, 1 << 16]], ['\0', 200000, [1 << 16]], ['\0', 1500000, [1 << 16]],
    ['%00', 30, [1, 7]], ['%2500', 64, [1, 7]], ['&#0;', 16, [1, 7]]]) for (const piece of pieces) {
    const text = '<p>' + [...v].join(sep.repeat(gap)) + '</p>' + ' '.repeat(600)
    const stream = new StreamScrub(gate.scrubber.forBytes())
    let out = '', cut = false
    try { for (let i = 0; i < text.length; i += piece) out += stream.push(text.slice(i, i + piece)); out += stream.end() } catch { cut = true }
    assert.ok(cut, `${JSON.stringify(sep)} x ${gap} in pieces of ${piece}: not cut`)
    assert.ok(longestRun(out, v) < 8, `${JSON.stringify(sep)} x ${gap} in pieces of ${piece}: ${longestRun(out, v)} characters of the value went out`)
  }
})

test('D17 text that decodes to nothing is not read again at every piece, plain text still flows, and a value after it is caught', () => {
  const { gate, values } = setup()
  const v = values.OPENAI_API_KEY, s = gate.scrubber.forBytes()
  // Every look at the text gives what it releases, so the pieces that give any count the looks. One per piece reads
  // the whole window again each time: four times the text then costs sixteen times as much.
  const looks = (st, text) => { let n = 0; for (let i = 0; i < text.length; i += 64) if (st.push(text.slice(i, i + 64))) n++; return n }
  for (const nothing of ['%00', '%2500', '&#0;', '\\u0000', '\\x00']) {
    const n = looks(new StreamScrub(s), nothing.repeat(65536 / nothing.length))
    assert.ok(n < 100, `64 KB of ${nothing} in 64-byte pieces was looked at ${n} times`)
    for (const size of [3000, 4090, 4200, 9000, 40000, 140000]) for (const enc of [c => c, (c, i) => (i % 2 ? `&#${c.codePointAt(0)};` : c), (c, i) => (i % 2 ? '%' + c.codePointAt(0).toString(16) : c)]) {
      const text = nothing.repeat(size / nothing.length) + [...v].map(enc).join('') + nothing.repeat(300), stream = new StreamScrub(s)
      let out = ''
      try { for (let i = 0; i < text.length; i += 64) out += stream.push(text.slice(i, i + 64)); out += stream.end() } catch { /* cut */ }
      assert.ok(longestRun(out, v) < 8 && longestRun(decodedView(out), v) < 8, `after ${size} characters of ${nothing}: ${longestRun(decodedView(out), v)} characters of the value went out`)
    }
  }
  // A long value holds more back and keeps a longer window, and that alone is no reason to wait.
  const long = new Scrubber([{ name: 'K', value: randomBytes(2400).toString('base64url') }]).forBytes(), st = new StreamScrub(long)
  st.push('a plain line of text\n'.repeat(12000))
  for (let i = 0; i < 1000; i++) { st.push('a plain line of text, 64 bytes of it, over and over in a stream\n'); assert.ok(st.pending.length <= st.keep * 9 / 8 + 64, `${st.pending.length} characters of plain text waited, ${st.keep} have to`) }
})

test('D6 a value readable before any of the body went out withholds the body with a notice, not a reset connection', async () => {
  const { gate, handle } = setup()
  const up = createServer((q, s) => { s.writeHead(200, { 'content-type': 'text/html' }); s.end([...String(q.headers.authorization)].map((c, i) => (i % 2 ? `&#${c.codePointAt(0)};` : c)).join('')) })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  try {
    const r = await through(gate, up, '/v1/x', { headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    assert.equal(r.status, 200)
    assert.equal(r.body.length, 0)
  } finally { up.close() }
})

test('D8 a relay syncs every receipt to disk before the request leaves; a local swap point does not wait', async t => {
  const { default: fs, mkdtempSync, writeFileSync } = await import('node:fs')
  const { syncBuiltinESMExports } = await import('node:module')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const { Receipts } = await import('../receipts.mjs')
  const d = mkdtempSync(join(tmpdir(), 'sti-sync-')), p = join(d, 'c.json')
  const localLog = new Receipts(join(d, 'local.jsonl'))
  const relayLog = new Receipts(join(d, 'relay.jsonl'), { sync: true })

  // /dev/null can be synced on macOS. Fail the sync itself while leaving the file writes real.
  const failure = new Error('test receipt sync failure')
  const syncFile = t.mock.method(fs, 'fdatasyncSync', () => { throw failure })
  t.after(() => {
    syncFile.mock.restore()
    syncBuiltinESMExports()
    for (const log of [localLog, relayLog]) if (log.fd !== undefined) fs.closeSync(log.fd)
    fs.rmSync(d, { recursive: true, force: true })
  })
  syncBuiltinESMExports()
  localLog.write({ decision: 'forward' })
  assert.throws(() => relayLog.write({ decision: 'forward' }), e => e === failure)
  assert.deepEqual(syncFile.mock.calls.map(call => call.arguments), [[relayLog.fd]])

  const { fromConfig } = await import('../config.mjs')
  for (const relay of [false, true]) {
    writeFileSync(p, JSON.stringify({ standin_harness: 1, audience: 'https://r.example', relay, receipts: { path: join(d, `r-${relay}.jsonl`), key_hex: 'ab'.repeat(32) }, keys: [] }))
    assert.equal(fromConfig(p, {}, []).receipts.sync, relay)   // no upstream: no TLS setting in the environment or flags (7.7)
  }
})

test('D9 a key quota counts the forward receipts already in the log; a log that does not verify stops the start', async () => {
  const { mkdtempSync, readFileSync, writeFileSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const { Receipts } = await import('../receipts.mjs')
  const path = join(mkdtempSync(join(tmpdir(), 'sti-quota-')), 'r.jsonl'), key = randomBytes(32)
  const v = plant(), keys = [{ name: 'Q', value: v, locations: ['https://q.example.com'], limits: { quota: 3 } }]
  const gate = new Gate({ audience: 'https://g.example', receipts: new Receipts(path, { key }), keys })
  const send = g => g.decide({ method: 'GET', host: 'q.example.com', path: '/x', headers: [['authorization', `Bearer ${g.manifest().keys[0].handle}`]], body: Buffer.alloc(0) })
  for (let i = 0; i < 2; i++) assert.equal((await send(gate)).forward !== undefined, true)
  const again = new Receipts(path, { key })
  const g2 = new Gate({ audience: 'https://g.example', receipts: again, keys })
  assert.ok((await send(g2)).forward, 'the third request was refused')
  assert.equal((await send(g2)).refuse?.code, 'quota', 'the fourth was not refused as quota')
  const head = again.head()
  const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean)
  writeFileSync(path, lines.slice(0, 2).join('\n') + '\n')
  assert.throws(() => new Receipts(path, { key, head }), /does not verify/)
  writeFileSync(path, lines.map((l, i) => (i ? l : l.replace('"forward"', '"refuse"'))).join('\n') + '\n')
  assert.throws(() => new Receipts(path, { key }), /does not verify/)
})

test('D10 tz needs hours, names a zone as the database spells it, and a child keeps the parent\'s', async () => {
  const { detail, narrower } = await import('../grant.mjs')
  const d = limits => ({ type: 'secret_use', identifier: 'K', locations: ['https://k.example.com'], limits })
  for (const bad of [{ tz: 'UTC' }, { hours: '09-17', tz: 'Local' }, { hours: '09-17', tz: 'Mars/Base' }, { hours: '09-17', tz: '+01:00' }, { hours: '09-17', tz: 'europe/belgrade' }, { hours: '9-17' }]) {
    assert.throws(() => detail(d(bad)), undefined, JSON.stringify(bad))
  }
  const p = detail(d({ hours: '09-17', tz: 'Europe/Belgrade' }))
  assert.ok(narrower(p, detail(d({ hours: '09-17', tz: 'Europe/Belgrade' }))))
  assert.ok(!narrower(p, detail(d({ hours: '09-17', tz: 'Pacific/Auckland' }))))
  assert.ok(!narrower(p, detail(d({ hours: '09-17' }))))
})

test('D11 a value whose punctuation is an HTML named reference (&lowbar;, &period;) and the rest entities is withheld, whole or streamed', async () => {
  // he.encode(v, { encodeEverything: true, useNamedReferences: true }). The decoded view knew ten names, so all of the
  // value but one character went out (16.15).
  const names = { _: 'lowbar', '.': 'period', ',': 'comma', '@': 'commat', '!': 'excl', '?': 'quest', $: 'dollar', '(': 'lpar', ')': 'rpar', '[': 'lsqb', ']': 'rsqb', '{': 'lcub', '}': 'rcub', '*': 'ast', ';': 'semi', '^': 'Hat', '`': 'grave', '|': 'vert', '%': 'percnt', '/': 'sol', ':': 'colon', '=': 'equals', '+': 'plus', '#': 'num' }
  const he = v => [...v].map(c => names[c] ? `&${names[c]};` : `&#x${c.charCodeAt(0).toString(16).toUpperCase()};`).join('')
  for (const v of [plant(), 'ya29.' + randomBytes(24).toString('base64url'), 'user@example' + randomBytes(9).toString('hex')]) {
    const { gate } = setup({ keys: [{ name: 'K', value: v, locations: ['https://x.example'] }] })
    const text = `<p>${he(v)}</p>`
    truthy(gate.scrubber.scrub(text) === WITHHELD, `${v.slice(0, 3)}...: sent whole`)
    for (const piece of [1, 16, 1 << 20]) {
      const stream = new StreamScrub(gate.scrubber.forBytes())
      let out = ''
      try { for (let i = 0; i < text.length; i += piece) out += stream.push(text.slice(i, i + piece)); out += stream.end() } catch { /* cut */ }
      assert.ok(longestRun(decodedView(out), v) < 8, `${v.slice(0, 3)}... in pieces of ${piece}: characters of the value went out`)
    }
  }
})

test('D12 a deny path covers its last segment with a format suffix (/v1/tokens.json), as Rails and older Spring route it', async () => {
  const { denied } = await import('../grant.mjs')
  const deny = ['/v1/tokens', '/accounts/*/keys']
  for (const p of ['/v1/tokens.json', '/V1/Tokens.JSON;a=b', '/v1/tokens.', '/accounts/abc/keys.xml', '/v1/tokens.json?x=1']) assert.ok(denied(p, deny), `${p} is not denied`)
  for (const p of ['/v1/models.json', '/v1/tokensjson', '/v1/.json', '/accounts/abc.keys', '/v1/tokens-list']) assert.ok(!denied(p, deny), `${p} is denied`)
})

test('D13 a deny path covers a segment with white space around it, and skips a segment of white space only (CVE-2016-5007)', async () => {
  const { denied } = await import('../grant.mjs')
  const deny = ['/v1/tokens']
  for (const p of ['/v1/tokens%20', '/v1/%20tokens', '/v1/tokens%09', '/v1%0D/tokens', '/v1/%20/tokens', '/v1/tokens%E3%80%80', '/v1/tokens%20.json']) assert.ok(denied(p, deny), `${p} is not denied`)
  for (const p of ['/v1/to%20kens', '/v1/tokens%C2%A0', '/v1/tokens-list']) assert.ok(!denied(p, deny), `${p} is denied`)
})

test('D14 a header that rewrites the path upstream (X-Original-URL, X-Rewrite-URL, CVE-2018-14773) is refused with a handle', async () => {
  const { rewritesPath } = await import('../gate.mjs')
  for (const n of ['X-Original-URL', 'x-rewrite-url', 'X_Original_URL', 'X-Original-URI', 'X-Forwarded-Uri', 'X-Envoy-Original-Path', 'URL', 'path']) assert.ok(rewritesPath([[n, '/x']]), `${n} passed`)
  for (const n of ['X-Urls', 'X-Pathway', 'X-Request-Id', 'Content-Type', 'Authorization']) assert.ok(!rewritesPath([[n, '/x']]), `${n} refused`)
})

test('D15 a GitHub token\'s expires_at is RFC 3339 or the answer gives no token (the Go fuzz found T0:00:00Z read two ways)', async () => {
  const { tokenOf } = await import('../mint.mjs')
  const m = { kind: 'github_app' }, now = 1793275200 - 600
  truthy(tokenOf(m, { token: 'ghs_1', expires_at: '2026-10-29T12:00:00Z' }, now)?.life === 600, 'RFC 3339 read')
  truthy(tokenOf(m, { token: 'ghs_1', expires_at: '2026-10-29T12:00:00.5+02:00' }, now)?.token === 'ghs_1', 'an offset and a fraction read')
  for (const at of ['2026-10-29', '2026-10-29T0:00:00Z', '2026-10-29 12:00:00Z', 'Oct 29 2026', '2026-10-29T12:00Z', '2026-10-29t12:00:00z', '+002026-10-29T12:00:00Z'])
    truthy(tokenOf(m, { token: 'ghs_1', expires_at: at }, now) === null, `read ${at}`)
})

test('D16 no header or body holds the process: a long run of white space is read once, not again from every character', async () => {
  const { overridesMethod, normalizeHost } = await import('../gate.mjs'), { fieldText } = await import('../dpop.mjs')
  const took = f => { const t = performance.now(); f(); return performance.now() - t }
  const sp = ' '.repeat(200000), tab = '\t'.repeat(200000)
  const text = body => overridesMethod([['content-type', 'text/plain']], '/x', Buffer.from(body))
  for (const [what, f] of Object.entries({
    'name* and spaces': () => assert.equal(text('name*' + sp), false),
    'name*1 and spaces': () => assert.equal(text('name*1' + sp + '*' + sp), false),
    'a name with tabs inside': () => assert.equal(text('method' + tab + 'x=1'), false),
    'a quoted name with tabs inside': () => assert.equal(text('name="_method' + tab + 'x"'), false),
    'a header value with spaces inside': () => assert.equal(fieldText('A' + sp + 'B'), 'a' + sp + 'b'),
    'a host with dots inside': () => assert.equal(normalizeHost('x' + '.'.repeat(200000) + 'x'), null),
  })) { const ms = took(f); assert.ok(ms < 1500, `${what}: ${ms.toFixed(0)} ms`) }
})

test('a local swap point answers only at its own address, and at the names local_names gives it (7.1, 2026-12-22)', async () => {
  const { serve, localNames } = await import('../server.mjs'), { setup } = await import('./helpers.mjs'), { fromConfig } = await import('../config.mjs')
  const { request } = await import('node:http'), { writeFileSync, mkdtempSync } = await import('node:fs'), { tmpdir } = await import('node:os'), { join } = await import('node:path')
  const server = await serve(setup().gate, { names: localNames(['gate.test', 'other.test:9000']) })
  const { port } = server.address()
  try {
    for (const [host, origin, want] of [
      [`127.0.0.1:${port}`, null, 200], [`gate.test:${port}`, null, 200], [`GATE.test:${port}`, null, 200], ['other.test:9000', null, 200],
      [`gate.test:${port}`, `http://gate.test:${port}`, 200], [`127.0.0.1:${port}`, 'http://other.test:9000', 200],
      ['gate.test', null, 403], ['gate.test:9000', null, 403], [`other.test:${port}`, null, 403], [`a.gate.test:${port}`, null, 403], [`gate.test.:${port}`, null, 403],
      [`gate.test:${port}`, `https://gate.test:${port}`, 403], [`gate.test:${port}`, 'http://page.example', 403],
    ]) {
      const got = await new Promise((r, no) => request({ host: '127.0.0.1', port, path: '/.well-known/stand-in', headers: { host, ...(origin ? { origin } : {}) } }, s => { s.resume(); r(s.statusCode) }).on('error', no).end())
      assert.equal(got, want, `Host ${host}, Origin ${origin}`)
    }
  } finally { server.close(); server.closeAllConnections() }
  const dir = mkdtempSync(join(tmpdir(), 'sti-'))
  const config = (local_names, relay = false) => {
    const path = join(dir, 'config.json')
    writeFileSync(path, JSON.stringify({ standin_harness: 1, audience: 'https://a.gate.example', upstream: 'http://127.0.0.1:1', relay, local_names, receipts: { path: join(dir, 'r.jsonl'), key_hex: '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' }, keys: [] }))
    return fromConfig(path)
  }
  assert.deepEqual(config(['gate.test']).names, ['gate.test'])
  for (const bad of ['gate.test', null, [7], [''], ['Gate.test'], ['gate.test/'], ['http://gate.test'], ['gate.test:443'], ['gate.test:0'], ['gate.test:99999'], ['*'], ['*.test'], ['gate .test'], Array(17).fill('gate.test')]) assert.throws(() => config(bad), /local_names/, JSON.stringify(bad))
  assert.throws(() => config(['gate.test'], true), /local_names/)
})

// A stream in pieces of `step` characters: what went out, and whether it was cut.
const flow = (s, text, step = text.length || 1) => {
  const st = new StreamScrub(s)
  let out = '', cut = false
  try { for (let i = 0; i < text.length; i += step) out += st.push(text.slice(i, i + step)); out += st.end() } catch { cut = true }
  return { out, cut, st }
}

test('D18 a long run of NUL is held as a count and comes back at its full length, wherever the pieces and other runs fall', () => {
  const { gate, values } = setup()
  const s = gate.scrubber.forBytes(), v = values.OPENAI_API_KEY, le = [...v].map(c => c + '\0').join('')
  for (const n of [15, 16, 17, 31, 32, 33, 5000]) for (const step of [1, 3, 16, 17, 1000]) {
    const z = '\0'.repeat(n)
    for (const [what, text, want] of [['alone', z], ['at the start', z + 'line'], ['at the end', 'line' + z], ['twice', 'a' + z + 'b' + z + 'c' + '-'.repeat(700)],
      ['around a value', z + v + z + 'x', z + '[secret OPENAI_API_KEY]' + z + 'x'], ['after UTF-16', 'x' + le + z + 'y', 'x[secret OPENAI_API_KEY]' + z + 'y']]) {
      const r = flow(s, text, step)
      assert.ok(!r.cut && r.out === (want ?? text), `${n} NULs ${what}, in pieces of ${step}: ${r.cut ? 'cut' : `${r.out.length} characters out, ${(want ?? text).length} expected`}`)
    }
  }
  // Two characters and 64 MiB of NUL after them wait for what follows in a few characters of memory.
  const st = new StreamScrub(s), mb = '\0'.repeat(1 << 20)
  let n = st.push('ab').length
  for (let i = 0; i < 64; i++) n += st.push(mb).length
  assert.ok(n === 0 && st.pending.length < 100, `64 MiB of NUL after two characters: ${n} went out, ${st.pending.length} wait`)
  for (const piece of st.rest()) { assert.ok(piece.length <= 1 << 17, `a piece of ${piece.length} characters`); n += piece.length }
  assert.equal(n, (64 << 20) + 2)
})

test('D19 whether a stream is cut does not depend on part of a value in it', () => {
  const { gate, values } = setup()
  const s = gate.scrubber.forBytes(), v = values.OPENAI_API_KEY
  for (const [nothing, cut] of [['\0', false], ['%00', true], ['\\u0000', true], ['&#0;', true]]) {
    const pad = nothing.repeat((1.2 * (1 << 20)) / nothing.length)
    // No filler a value can end in: it would complete the value.
    for (const n of [0, 7, 8, v.length - 1]) {
      const r = flow(s, v.slice(0, n).padStart(v.length + 20, '~') + pad + '~'.repeat(60), 1 << 16)
      assert.equal(r.cut, cut, `${n} characters of a value before 1.2 MiB of ${JSON.stringify(nothing)}`)
    }
  }
  // The same under 1 MiB is let through, whatever it says.
  for (const n of [0, 8]) assert.ok(!flow(s, v.slice(0, n) + '%00'.repeat(1e5) + '~'.repeat(60), 1 << 16).cut)
})

test('D20 a credential shape takes nothing of a value that starts in it or right after it', () => {
  const { gate, values } = setup()
  const s = gate.scrubber.forBytes(), v = values.OPENAI_API_KEY, half = [...v].map((c, i) => (i % 2 ? c : '%' + c.charCodeAt(0).toString(16))).join('')
  const leads = ['AI' + 'za' + 'a'.repeat(35), 'AI' + 'za' + 'a'.repeat(30), 'npm' + '_' + 'a'.repeat(36), 'npm' + '_' + 'a'.repeat(20), 'xo' + 'xb-' + '1'.repeat(400), 'gh' + 'p_' + 'a'.repeat(10)]
  for (const lead of leads) for (const step of [1, 2, 7, 64, 5000]) {
    const what = `${lead.slice(0, 4)} and ${lead.length - 4} more in pieces of ${step}`
    const plain = flow(s, 'x ' + lead + v + ' y' + '-'.repeat(700), step)
    assert.ok(!plain.cut && /^x (\[credential\]|\S{1,40})\[secret OPENAI_API_KEY\] y-+$/.test(plain.out), `${what}: the value is not marked as one`)
    const r = flow(s, 'x ' + lead + half + ' y' + '-'.repeat(700), step)
    assert.ok(longestRun(decodedView(r.out), v) < 8, `${what}: ${longestRun(decodedView(r.out), v)} characters of a value in escapes went out`)
    assert.equal(s.scrub('x ' + lead + half), WITHHELD, `${what}: a header with it went out`)
  }
})

test('D21 text in which the values of two keys overlap is withheld, and one value inside another is not', () => {
  const a = plant(), b = a.slice(-10) + plant()
  const s = new Scrubber([{ name: 'A', value: a }, { name: 'B', value: b }]).forBytes(), over = 'x ' + a + b.slice(10) + ' y'
  assert.equal(s.scrub(over), WITHHELD)
  for (const step of [1, 9, 500]) { const r = flow(s, over + '-'.repeat(400), step); assert.ok(r.cut && longestRun(r.out, b) < 8, `in pieces of ${step}`) }
  const inside = new Scrubber([{ name: 'A', value: a }, { name: 'B', value: a.slice(4, 16) }]).forBytes()
  assert.equal(inside.scrub('x ' + a + ' y'), 'x [secret A] y')
})

test('D22 the start of an escape before a value does not hide it, nor does what looks like an escape in it', () => {
  // `&#x` takes any number of zeros with its digits.
  const hex = randomBytes(16).toString('hex'), zeros = '0000010' + randomBytes(13).toString('hex'), number = '000000000010-' + plant(), odd = 'p%41\\n&lt;' + plant() + '\\'
  const all = { '%xx': c => '%' + c.charCodeAt(0).toString(16).padStart(2, '0'), '\\uxxxx': c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'), 'padded entities': c => `&#${String(c.charCodeAt(0)).padStart(9, '0')};`, 'NULs': c => c + '\0\0\0' }
  for (const [name, v] of [['hex', hex], ['hex after zeros', zeros], ['number', number], ['twelve', hex.slice(0, 12)], ['eleven odd', 'a%4&' + hex.slice(0, 6) + '\\'], ['odd', odd]]) {
    const s = new Scrubber([{ name: 'K', value: v }]).forBytes()
    for (const [what, enc] of Object.entries(all)) for (const lead of ['', '%', '%4', '\\', '\\u', '\\\\u', '\\u00', '\\\\\\', '&#x', '&#']) for (const step of [1, 7, 5000]) {
      const text = 'x ' + lead + [...v].map(enc).join('') + '-'.repeat(700)
      assert.ok(flow(s, text, step).cut, `${JSON.stringify(lead)} before a value of ${name} characters as ${what}, in pieces of ${step}: not cut`)
      if (step === 1) assert.equal(s.scrub(text), WITHHELD)
    }
    assert.ok(!flow(s, 'x ' + v.slice(Math.max(1, v.length - 18)) + ' %41 ' + '-'.repeat(700), 7).cut, 'the last characters of a value cut a stream')
  }
  // A header name keeps no case, and carries no mark.
  assert.ok(new Scrubber([{ name: 'K', value: hex }]).holdsAnyCase('X-%' + [...hex].map(all['%xx']).join('')))
})

test('D23 when text goes out, and how much of it, does not depend on part of a value in it', () => {
  const v = plant(), s = new Scrubber([{ name: 'K', value: v }]).forBytes()
  // Text of the same length that is no part of the value.
  const all = 'abcdefghijklmnopqrstuvwyzABCDEFGHIJKLMNOPQRSTUVWYZ0123456789-_', other = t => [...t].map(c => { const i = all.indexOf(c); return i < 0 ? c : all[(i + 7) % all.length] }).join('')
  const sizes = writes => {
    const st = new StreamScrub(s), out = []
    try { for (const w of writes) out.push(st.push(w).length); out.push(st.end().length) } catch { out.push('cut') }
    return out.join()
  }
  const each = f => t => [...t].map(c => f(c)).join(''), as = f => t => Buffer.from(t).toString(f)
  const encodings = { 'plain text': t => t, base64: as('base64url'), hex: as('hex'), 'UTF-16': each(c => c + '\0'), '%xx': each(c => '%' + c.charCodeAt(0).toString(16)), entities: each(c => `&#${String(c.charCodeAt(0)).padStart(3, '0')};`) }
  const plans = [g => ['w'.repeat(400), 'say ' + g, '\n', ...Array(80).fill('zzzzz')], g => Array(30).fill(`a line of a log, ${g}\n`), g => ['w'.repeat(300), ...g, ...Array(80).fill('~~~~~')]]
  for (const [what, enc] of Object.entries(encodings)) for (const [i, plan] of plans.entries()) {
    const wrong = t => (/%|&/.test(enc('a')) ? enc(other(t)) : other(enc(t)))
    for (let n = 1; n < v.length; n++) assert.ok(sizes(plan(enc(v.slice(0, n)))) === sizes(plan(wrong(v.slice(0, n)))), `${n} characters of a value as ${what}, plan ${i}`)
    assert.ok(sizes(plan(enc(v))) !== sizes(plan(wrong(v))), `the whole value as ${what}, plan ${i}: no difference seen, so this test sees none`)
  }
})

test('D24 a guess at a part of a value gets no answer: no mark, no cut, the text as it was', () => {
  const x = c => c.charCodeAt(0).toString(16).padStart(2, '0'), each = f => t => [...t].map(f).join('')
  const ways = { plain: t => t, '%xx': each(c => '%' + x(c)), '%25xx': each(c => '%25' + x(c)), '\\uxxxx': each(c => '\\u00' + x(c)), '\\xxx': each(c => '\\x' + x(c)), '&#x': each(c => `&#x${x(c)};`), padded: each(c => `&#${String(c.charCodeAt(0)).padStart(9, '0')};`),
    'every other': t => [...t].map((c, i) => (i % 2 || !/\w/.test(c) ? '%' + x(c) : c)).join(''), JSON: t => JSON.stringify(t).slice(1, -1), 'JSON in %xx': t => each(c => '%' + x(c))(JSON.stringify(t).slice(1, -1)), NULs: each(c => c + '\0'), base64: t => Buffer.from(t).toString('base64').replaceAll('=', '%3D'), hex: t => each(c => '%' + x(c))(Buffer.from(t).toString('hex')) }
  // One that starts with 3 or 6 can be the inside of an escape: `%31` is a `%` and then `31`.
  // The wrong last one differs in one of its first four bits: base64 is not compared by the others (SPEC 4.4).
  for (const v of ['correct-horse-battery-staple', 'e' + randomBytes(16).toString('hex'), plant(), 'e' + randomBytes(6).toString('hex'), 'p%41\\n&lt;' + plant()]) {
    const s = new Scrubber([{ name: 'K', value: v }]).forBytes()
    for (const [what, part] of Object.entries({ 'without its first 8': v.slice(8), 'without its first': v.slice(1), 'without its last': v.slice(0, -1), 'with 8 wrong first ones': 'q'.repeat(8) + v.slice(8), 'with a wrong last one': v.slice(0, -1) + String.fromCharCode(v.charCodeAt(v.length - 1) ^ 16) }))
      for (const [way, enc] of Object.entries(ways)) for (const lead of ['', '%', '%4', '\\', '\\u00', '&#x', '\\n']) {
        const text = `x ${lead}${enc(part)} y${'-'.repeat(700)}`, o = flow(s, text, 9)
        assert.ok(s.scrub(text) === text && !o.cut && o.out === text, `a value ${what}, as ${way}, after ${JSON.stringify(lead)}`)
      }
    assert.equal(s.scrub(`x %4${ways['%xx'](v)} y`), WITHHELD)
  }
  // One with a `&` or a `%` that ends in a letter an escape can start with, and the wrong last one written as an escape: the
  // letter is not read as the value's own. Where the rest stands as it is, that is a guess at the whole value, and marked.
  for (const head of ['p%41' + plant(), 'p%41\\n&lt;' + plant(), 'a&b' + plant()]) for (const last of 'xuXU') {
    const s = new Scrubber([{ name: 'K', value: head + last }]).forBytes()
    for (const way of ['\\uxxxx', '\\xxx']) for (const esc of ['\\x71', '\\u0071', '\\X71', '\\U0071']) {
      const text = `x ${ways[way](head)}${esc} y${'-'.repeat(700)}`, o = flow(s, text, 9)
      assert.ok(s.scrub(text) === text && !o.cut && o.out === text, `a value that ends in ${last} without it, as ${way}, before ${esc}`)
    }
    assert.equal(s.scrub(`x ${ways['\\xxx'](head + last)} y`), WITHHELD)
  }
})

test('D25 long text with nothing in it that is an escape is not cut, whatever its characters', () => {
  const s = new Scrubber([{ name: 'K', value: plant() }]).forBytes()
  for (const [what, text] of Object.entries({ hex: randomBytes(1300000).toString('hex'), digits: '0123456789'.repeat(250000), 'the letter a': 'a'.repeat(2500000), 'hex in %xx': '%61%62'.repeat(400000), 'hex after an ampersand': '&' + 'a1'.repeat(1250000) })) {
    const o = flow(s, text, 65536)
    assert.ok(!o.cut && o.out === text, what)
  }
})

test('D26 a numeric entity takes all its digits, and stays as it is when no character has its number, as in the Go swap point', () => {
  for (const [text, reads] of [['&#x41;', 'A'], ['&#65', 'A'], ['&#x0000041g', 'Ag'], ['&#x110000;', '&#x110000;'], ['&#x505d93009c', '&#x505d93009c'], ['&#1114112;', '&#1114112;'], ['&#12345678', '&#12345678'], ['&amp;#x110000;', '&#x110000;']]) assert.equal(decodedView(text), reads, text)
  // Six of a value's own digits were read as a number, and what came after them as the end of a credential: it was cut.
  const v = randomBytes(24).toString('hex').replace(/^./, '5'), s = new Scrubber([{ name: 'K', value: v }]).forBytes()
  const o = flow(s, '~'.repeat(400) + 'AIza3&#x' + v, 1)
  assert.ok(!o.cut && o.out.endsWith('AIza3&#x[secret K]'), 'a value of hex digits after `&#x`')
})

test('D27 a value with the value of another key in it does not go out around the mark of the inner one', () => {
  const x = c => c.charCodeAt(0).toString(16).padStart(2, '0'), late = f => t => [...t].map((c, i, all) => (i === all.length - 9 ? f(c) : c)).join('')
  const odd = { 'one %xx': late(c => '%' + x(c)), 'one \\uxxxx': late(c => '\\u00' + x(c)), 'one entity': late(c => `&#x${x(c)};`), 'one NUL': late(c => c + '\0'), 'UTF-16 without its last NUL': t => [...t].join('\0') }
  const b64 = t => Buffer.from(t).toString('base64'), hex = t => Buffer.from(t).toString('hex')
  const ways = { ...odd, ...Object.fromEntries(Object.entries(odd).flatMap(([n, f]) => [[`${n} in base64`, t => f(b64(t))], [`${n} in hex`, t => f(hex(t))], [`${n} in wrapped base64`, t => f(b64(t).replace(/.{20}/g, '$&\r\n'))]])) }
  const id = plant(), rest = () => randomBytes(33).toString('base64url')
  for (const [where, outer] of Object.entries({ 'at its start': id + ':' + rest(), 'in the middle': 'user-' + id + '/' + rest(), twice: `${id}.${id}.${rest()}`, 'at its end': rest() + '@' + id, 'next to a &': id + '&' + rest() })) {
    const inner2 = outer.slice(-14, -4), all = [{ name: 'INNER', value: id }, { name: 'OUTER', value: outer }]
    for (const keys of [all, [...all].reverse(), [{ name: 'SMALL', value: inner2 }, ...all]]) {
      const s = new Scrubber(keys).forBytes(), left = outer.replaceAll(id, '~'.repeat(id.length))
      for (const [way, f] of Object.entries(ways)) for (const lead of ['', '&#']) {
        const text = `x ${lead}${f(outer)} y${'~'.repeat(700)}`
        assert.equal(s.scrub(text), WITHHELD, `the inner one ${where}, ${way}, a header`)
        for (const step of [1, 9, 100]) {
          const o = flow(s, text, step), flat = o.out.replaceAll('\0', '').replace(/[\r\n]/g, '')
          assert.ok(o.cut && Math.max(longestRun(flat, left), longestRun(flat, b64(left)), longestRun(flat, hex(left))) < 8, `the inner one ${where}, ${way}, in pieces of ${step}: ${flat.slice(0, 120)}`)
        }
      }
      for (const f of [t => t, b64, hex]) assert.equal(s.scrub(`x ${f(outer)} y`), 'x [secret OUTER] y')
      assert.equal(s.scrub(`x ${id} y`), 'x [secret INNER] y')
    }
  }
})

test('D28 a stream lets nothing out of the hex or the base64 of a value, or of a credential, written in escapes and in small pieces', () => {
  const x = c => c.charCodeAt(0).toString(16).padStart(2, '0'), each = f => t => [...t].map(f).join('')
  const ways = { '%xx': each(c => '%' + x(c)), '\\u00xx': each(c => '\\u00' + x(c)), '&#x': each(c => `&#x${x(c)};`), '&#': each(c => `&#${c.charCodeAt(0)};`), padded: each(c => `&#x${'0'.repeat(29)}${x(c)};`), '\\u in %xx': t => each(c => '%' + x(c))(each(c => '\\u00' + x(c))(t)) }
  const said = t => [t, t = t.replace(/%([0-9a-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))), t.replace(/&#x0*([0-9a-f]{2});|\\u00([0-9a-f]{2})/g, (_, a, b) => String.fromCharCode(parseInt(a ?? b, 16))).replace(/&#([0-9]+);/g, (_, n) => String.fromCharCode(n))].join('\n')
  const event = t => `: hello\n\ndata: {"id":1,"text":"first"}\n\ndata: {"id":2,"text":"${t}"}\n\n` + 'data: {"text":"more"}\n\n'.repeat(40)
  for (const n of [8, 33, 120]) {
    const v = ('k' + randomBytes(90).toString('base64url')).slice(0, n - 1) + 'q', s = new Scrubber([{ name: 'K', value: v }]).forBytes()
    const hidden = { hex: Buffer.from(v).toString('hex'), base64: Buffer.from(v).toString('base64'), 'a new Linear key': 'lin_oauth_' + randomBytes(32).toString('hex'), 'a new GitHub token': 'ghp_' + randomBytes(18).toString('hex') }
    for (const [what, h] of Object.entries(hidden)) for (const [way, f] of Object.entries(ways)) for (const step of [1, 7, 40]) {
      const o = flow(s, event(f(h)), step), out = longestRun(said(o.out), h)
      assert.ok(out < 6 && (o.cut || /\[(?:secret K|credential)\]/.test(o.out)), `a key of ${n} characters, ${what} as ${way}, in pieces of ${step}: ${out} of ${h.length} characters came out${o.cut ? '' : ', and it was not cut'}`)
    }
  }
})

test('D29 a value with a letter past ASCII does not go out in another spelling of it: read as Latin-1 or Windows-1252, or written in one byte a character', () => {
  const windows = new TextDecoder('windows-1252'), hx = (c, n) => c.toString(16).padStart(n, '0'), after = randomBytes(24).toString('hex')
  const units = s => Array.from({ length: s.length }, (_, i) => (s.charCodeAt(i) < 0x80 ? s[i] : '\\u' + hx(s.charCodeAt(i), 4))).join('')
  const NAMES = { é: 'eacute', É: 'Eacute', '½': 'frac12', '€': 'euro', Ã: 'Atilde', '©': 'copy', â: 'acirc', '‚': 'sbquo', '¬': 'not', Â: 'Acirc', Ä: 'Auml', '‘': 'lsquo', '‰': 'permil', ð: 'eth', Ÿ: 'Yuml', '˜': 'tilde', Ð: 'ETH', '–': 'ndash', æ: 'aelig', '—': 'mdash', '¥': 'yen' }
  const named = t => [...t].map(c => (NAMES[c] ? `&${NAMES[c]};` : c)).join('')
  // What each server says back, as the bytes it writes. `one`: the letter in Windows-1252, where it has a byte there.
  for (const [letter, one, ...rest] of [['é', 0xe9], ['€', 0x80], ['đ'], ['Ж'], ['日'], ['😀'], ['Ã©', 0xc3, 0xa9], ['É½', 0xc9, 0xbd]]) {
    const v = 'pv' + randomBytes(3).toString('hex') + letter + after, b = Buffer.from(v), s = new Scrubber([{ name: 'K', value: v }])
    const texts = { 'as it is': v, 'read as Latin-1': b.toString('latin1'), 'read as Windows-1252': windows.decode(b) }
    const said = Object.entries(texts).flatMap(([what, t]) => [[what, Buffer.from(t)], [`${what}, JSON in ASCII`, Buffer.from(units(t))], [`${what}, UTF-16`, Buffer.from(t, 'utf16le')], [`${what}, UTF-16, high byte first`, Buffer.from(t, 'utf16le').swap16()],
      ...(['hex', 'base64'].map(e => [`${what}, ${e}`, Buffer.from(Buffer.from(t).toString(e))])), [`${what}, percent`, Buffer.from(encodeURIComponent(t))], [`${what}, entities`, Buffer.from([...t].map(c => `&#${c.codePointAt(0)};`).join(''))]])
    if (one) {
      const w = Buffer.concat([Buffer.from(v.slice(0, 8)), Buffer.from([one, ...rest]), Buffer.from(after)])
      said.push(['one byte', w], ['one byte, percent', Buffer.from(encodeURIComponent(v.slice(0, 8)) + [...w.subarray(8, -after.length)].map(c => '%' + hx(c, 2)).join('') + after)], ['one byte, hex', Buffer.from(w.toString('hex'))], ['one byte, base64', Buffer.from(w.toString('base64'))])
    }
    for (const [what, t] of said) for (const step of [1, 7, 4000]) {
      const o = flow(s.forBytes(), `{"got":"${t.toString('latin1')}"} and more${' '.repeat(600)}`, step)
      truthy(!o.cut && o.out.trimEnd() === '{"got":"[secret K]"} and more', `${letter}, ${what}, in pieces of ${step}: ${o.cut ? 'cut' : 'not marked'}`)
    }
    // As text, which is how a receipt and a refusal are cleaned: nothing of the value stays there either.
    for (const [what, t] of said) if (!/UTF-16|^one byte$/.test(what)) truthy(s.scrub(`x ${t} y`) === 'x [secret K] y', `${letter}, ${what}: not marked in text`)
    // As PHP's htmlentities writes it: no form, but the decoded view reads it.
    for (const [what, t] of Object.entries(texts)) {
      const o = s.forBytes().scrub(Buffer.from(named(t)).toString('latin1'))
      truthy(longestRun(o, after) < 8, `${letter}, ${what}, named entities: the value came out`)
      truthy(named(t) === t || o === WITHHELD, `${letter}, ${what}, named entities: not withheld`)
    }
    // Half of it escaped: the decoded view reads it.
    const half = t => [...t].map((c, i) => (i % 2 || c.charCodeAt(0) >= 0x80 ? c : '%' + hx(c.charCodeAt(0), 2))).join('')
    for (const t of [half(v), half(units(v)), `&#x${hx(v.codePointAt(0), 2)};` + v.slice(1)]) truthy(longestRun(decodedView(s.forBytes().scrub(Buffer.from(t).toString('latin1'))), after) < 8, `${letter}: half escaped, the value came out`)
    // What only looks like it goes through.
    for (const near of [v.replace(letter, 'e'), v.slice(0, 8) + letter, after]) truthy(s.forBytes().scrub(Buffer.from(near).toString('latin1')) === Buffer.from(near).toString('latin1'), `${letter}: something else was taken for it`)
  }
})

test('D30 an escape can be any length, and is read once, not again from every place in it (2026-12-23)', () => {
  const took = f => { const t = performance.now(); f(); return performance.now() - t }, zeros = '0'.repeat(200000)
  const hex = n => '1a' + randomBytes(n / 2).toString('hex'), pct = s => [...s].map(c => '%' + c.charCodeAt(0).toString(16)).join('')
  const long = hex(1000), short = hex(20), digits = '0000' + randomInt(100000, 1000000), s = new Scrubber([long, short, digits].map((value, i) => ({ name: 'K' + i, value }))).forBytes()
  for (const [what, t] of Object.entries({ decimal: '&#' + zeros, hexadecimal: '&#x' + zeros, 'one with an end': '&#' + zeros + '65; and more' })) {
    let out
    const one = took(() => { out = s.scrub(t) }), sent = took(() => flow(s, t, 16384))
    assert.equal(out, t)
    assert.ok(one < 1500 && sent < 1500, `${what}: ${one.toFixed(0)} ms as one text, ${sent.toFixed(0)} ms in pieces`)
  }
  // What the escape takes with it is still found: the first characters of a value, or all of one with NULs in it.
  for (const n of [0, 3, 8, 31, 32, 100, 990, 1000, 1010, 5000]) {
    for (const v of [long, short]) for (const k of [1, 2, 4]) assert.equal(s.scrub(`"&#x${zeros.slice(0, n)}${v.slice(0, k)}${pct(v.slice(k))}"`), WITHHELD, `${n} zeros, then ${k} characters of a value of ${v.length}`)
    assert.equal(s.scrub(`"&#${zeros.slice(0, n)}${[...digits].join('\0\0')};"`), WITHHELD, `${n} zeros, then a value with NULs in it`)
  }
})

test('D31 a line end in an escaped string is a line end, not the letter n: long base64 and hex in lines, and values of several lines (2026-12-23)', () => {
  const J = JSON.stringify, random = n => randomBytes(n).toString('base64url').slice(0, n), inLines = (s, w, nl = '\n') => s.match(new RegExp(`.{1,${w}}`, 'g')).join(nl)
  const written = { 'JSON in JSON': t => J(J({ t })), 'JSON, percent-encoded': t => encodeURIComponent(J({ t })), 'JSON in HTML': t => J({ t }).replaceAll('\\', '&#92;'), 'JSON with its backslashes as \\u005c': t => J({ t }).replaceAll('\\', '\\u005c') }
  for (const n of [40, 90, 400]) {
    const value = random(n), of = Buffer.from(value), s = new Scrubber([{ name: 'K', value }]).forBytes()
    for (const [how, w] of Object.entries(written)) for (const [what, said] of [['base64 in lines of 16', inLines(of.toString('base64'), 16)], ['base64 in lines of 50, CR LF', inLines(of.toString('base64'), 50, '\r\n')], ['hex in lines of 60', inLines(of.toString('hex'), 60)]]) {
      const text = w(`it is ${said} `) + ' '.repeat(3000)
      truthy(s.scrub(text) === WITHHELD, `${what} of a value of ${n}, ${how}`)
      for (const step of [1, 50]) { const r = flow(s, text, step); truthy(r.cut && !r.out.includes(said.slice(0, 8)), `${what} of a value of ${n}, ${how}, in pieces of ${step}`) }
    }
  }
  for (const [what, value] of [['three lines', [1, 2, 3].map(() => random(20)).join('\n')], ['a tab', `${random(12)}\t${random(12)}`]]) {
    for (const [how, w] of Object.entries(written)) truthy(new Scrubber([{ name: 'K', value }]).scrub(w(value)) !== w(value), `a value with ${what}, ${how}`)
  }
  // GitHub gives a file as base64 in lines of 60 in JSON: what a private key is known by can stand in two of them, at its
  // start and, with a key of this length, at its end too.
  const pem = `-----BEGIN ${'PRIVATE'} KEY-----\n${inLines(randomBytes(912).toString('base64'), 64)}\n-----END PRIVATE KEY-----\n`
  for (let before = 0; before < 60; before++) {
    const text = J({ content: inLines(Buffer.from('#'.repeat(before) + '\n' + pem).toString('base64'), 60) })
    truthy(new Scrubber([{ name: 'K', value: random(30) }]).scrub(text) === WITHHELD_KEY, `a private key ${before} characters into a file`)
  }
  // Read as the letter too: a program may put a backslash before any character.
  const value = 'nrtbf' + random(30), text = [...value].map(c => (/[a-z]/i.test(c) && !/[ux]/i.test(c) ? '\\' + c : c)).join('')
  truthy(new Scrubber([{ name: 'K', value }]).scrub(text) === WITHHELD, 'a backslash before every letter')
})

test('D32 the flat view: any value in it, however deep and in whatever mixture of escapes, from every place it can start at, and the hold counts what it reads (2026-12-23)', () => {
  const J = JSON.stringify, random = n => randomBytes(2 * n).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, n)
  const nest = (s, depth) => { for (let i = 0; i < depth; i++) s = J({ said: s }); return s }, html = s => s.replaceAll('&', '&amp;').replaceAll('"', '&quot;')
  const outer = { 'as it is': s => s, 'percent-encoded': encodeURIComponent, 'in HTML': html, 'in HTML twice': s => html(html(s)), 'each backslash an entity': s => s.replaceAll('\\', '&#92;'), 'each backslash as %5C': s => s.replaceAll('\\', '%5C') }
  const values = {
    'a quote': `${random(12)}"${random(12)}`, 'a backslash': `${random(12)}\\${random(12)}`, 'a backslash and %41': `${random(12)}\\x41${random(6)}%41${random(6)}`, '&amp; and lines': `${random(20)}\n${random(9)}&amp;${random(9)}`,
    'all of it': `${random(20)}\r\n${random(9)}%41\t${random(9)}&lt;"${random(4)}"\n${random(5)}\\x41${random(5)}`, 'many quotes': Array.from({ length: 8 }, () => `"${random(4)}`).join(''),
    'a service account': J({ type: 'service_account', id: random(20), key: `${random(64)}\n${random(64)}\n`, url: 'https://www.example.com/x509/name%40project.example.com' }, null, 2),
  }
  for (const [what, value] of Object.entries(values)) {
    const s = new Scrubber([{ name: 'K', value }]).forBytes(), first = value.match(/[A-Za-z0-9]{4,}/)[0]
    for (const [how, w] of Object.entries(outer)) for (const depth of [0, 1, 2, 3, 4, 6]) {
      const text = w(nest(`it is ${value} now`, depth)) + ' '.repeat(3000)
      truthy(!s.scrub(text).includes(first), `a value with ${what}, JSON ${depth} deep, ${how}`)
      if (depth % 3 === 0) truthy(!flow(s, text, 50).out.includes(first), `a value with ${what}, JSON ${depth} deep, ${how}, in pieces`)
    }
  }
  // A value in one line that a program breaks into lines, and one of two lines in one.
  const plain = random(40), two = `${random(20)}\n${random(20)}`
  for (const [what, value, text] of [['broken into lines', plain, plain.match(/.{1,16}/g).join('\r\n')], ['written in one line', two, two.replace('\n', '')]]) truthy(new Scrubber([{ name: 'K', value }]).scrub(`x ${text} y`) === WITHHELD, `a value ${what}`)
  // The letters after a backslash can be the value's own first ones, also where that backslash is read from inside an escape.
  for (const start of ['n', 'r', 't', 'nn', 'u000a', 'x0d', 'Cn', 'Cr', 'Cu000a']) for (const lead of ['\\', '\\\\\\', '\\'.repeat(8), '%5', '%255', '%25%35', '\\\\%5']) {
    const value = start + random(24), text = `it is ${lead}${value.slice(0, 12)}\\\\n${value.slice(12)}`, s = new Scrubber([{ name: 'K', value }])
    if (start[0] !== 'C' || lead.includes('5')) truthy(s.scrub(text) !== text, `a value that starts with ${start} after ${lead}`)
  }
  // What a caller learns: nothing, however many line ends stand after a guess. More than 1 MiB of them is cut, right or wrong.
  const s = new Scrubber([{ name: 'K', value: plain }]), run = text => { const r = flow(s, text, 65536); return r.cut ? `cut after ${r.out.length}` : r.out === text ? 'as it was' : 'changed' }
  for (const end of ['\\n', '\\\\n', '\\\\\\\\u000a', '%0A', '\\']) for (const [size, n] of [[200e3, 8], [200e3, 39], ...(['\\\\n', '%0A'].includes(end) ? [[2.2e6, 39]] : [])]) {
    const pad = end.repeat(size / end.length), right = plain.slice(0, n), wrong = right.slice(0, -1) + (right.at(-1) === 'A' ? 'B' : 'A')
    const got = [right, wrong].map(g => run(`x ${g}${pad} y`))
    truthy(got[0] === got[1] && (size > 1e6) === got[0].startsWith('cut'), `${n} characters of a value, then ${size} bytes of ${end}: ${got.join(' / ')}`)
  }
  // A stream kept open with bare line ends goes through.
  truthy(run('\n'.repeat(3e6)) === 'as it was', '3 MB of bare line ends')
})
