// Regression cases for the 0.1 adversarial review (2026-10-28). Each test names the finding it closes; each failed
// against commit ddeac59. Values stay out of assertion output (see helpers.mjs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { createHash, randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { setup, req, refused, header, truthy, plant, dir } from './helpers.mjs'
import { issue, derive, verifyChain } from '../grant.mjs'
import { prove } from '../dpop.mjs'
import { newKey, signJWS } from '../jose.mjs'
import { Scrubber, StreamScrub, forms, WITHHELD } from '../scrub.mjs'
import { gzipSync } from 'node:zlib'
import { Gate } from '../gate.mjs'
import { Receipts, verify } from '../receipts.mjs'
import { serve } from '../server.mjs'
import { normalizeHost } from '../gate.mjs'

const GH = { identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'], actions: ['GET', 'POST'], paths: ['/repos/kegolk/'] }
const URLBASE = 'https://gate.example/api.github.com'

function remote(gate, { chain, key, h, method = 'GET', path = '/repos/kegolk/hushporter', proofPath = path, body = Buffer.alloc(0), proofBody = body }) {
  const proof = prove({ key, method, url: URLBASE + proofPath, chain, body: proofBody })
  return gate.decide(req({ method, path, body, headers: [['Authorization', `Bearer ${h}`]], remote: { grant: chain, url: URLBASE + proofPath, proof } }))
}

test('H1 a holder cannot reset the quota or the rate limit by deriving children for its own key', async () => {
  const { gate, custodian, handle } = setup()
  const cloud = newKey(), h = handle('GITHUB_TOKEN')
  const limited = { ...GH, limits: { quota: 1, per_minute: 1 } }
  const root = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [limited] })
  let forwards = 0
  if ((await remote(gate, { chain: root, key: cloud, h })).forward) forwards++
  for (let i = 0; i < 5; i++) {
    const self = derive({ chain: root, holderKey: cloud.privateKey, child: cloud.jwk, agent: 'cloud', details: [limited] })
    if ((await remote(gate, { chain: self, key: cloud, h })).forward) forwards++
  }
  assert.equal(forwards, 1)
})

test('H1 a request one link refuses spends no budget on the others', async () => {
  const { gate, custodian, handle } = setup()
  const a = newKey(), b = newKey(), h = handle('GITHUB_TOKEN')
  const root = issue({ custodian, audience: gate.audience, holder: a.jwk, agent: 'a', details: [{ ...GH, limits: { quota: 2 } }] })
  const tight = derive({ chain: root, holderKey: a.privateKey, child: b.jwk, agent: 'b', details: [{ ...GH, limits: { quota: 1 } }] })
  const got = []
  for (let i = 0; i < 3; i++) got.push(!!(await remote(gate, { chain: tight, key: b, h })).forward)
  got.push(!!(await remote(gate, { chain: root, key: a, h })).forward)
  assert.deepEqual(got, [true, false, false, true], 'the root still has its second request after the child ran dry')
})

test('H2 no method override passes, on any key, in any of the spellings frameworks read', async () => {
  let asked = 0
  const { gate, handle } = setup({ approver: async () => { asked++; return { decision: 'deny' } }, keys: [{ name: 'K', value: 'a-long-test-value-h2', locations: ['https://api.example.com'], approval: 'writes' }] })
  const auth = ['Authorization', `Bearer ${handle('K')}`]
  const tries = [
    { headers: [auth, ['X-HTTP-Method-Override', 'DELETE']] },
    { headers: [auth, ['X-Original-HTTP-Method', 'DELETE']] },
    { headers: [auth, ['X-Method', 'DELETE']] },
    { method: 'POST', headers: [auth, ['Content-Type', 'application/x-www-form-urlencoded']], body: Buffer.from('%5Fmethod=DELETE') },
    { method: 'POST', headers: [auth], body: Buffer.from('{"_method":"DELETE"}') },
    { method: 'POST', headers: [auth], body: Buffer.from('{"\\u005fmethod":"DELETE"}') },
    { method: 'POST', headers: [auth], body: Buffer.from('--b\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--b--') },
    { path: '/v1/x?_method=DELETE', headers: [auth] },
  ]
  for (const t of tries) refused(await gate.decide(req({ host: 'api.example.com', path: '/v1/x', ...t })), 'method-override')
  assert.equal(asked, 0)
  assert.ok((await gate.decide(req({ host: 'api.example.com', path: '/v1/x', headers: [auth, ['Access-Control-Request-Method', 'GET']] }))).forward)
})

test('H3 the query is part of what the user approves, for writes and for remembered reads', async () => {
  const cards = []
  const { gate, handle } = setup({ approver: async c => { cards.push(c); return { decision: 'allow', digest: c.digest, remember: 600, uses: 20 } }, keys: [{ name: 'K', value: 'a-long-test-value-h3', locations: ['https://api.example.com'], approval: 'each' }] })
  const go = (method, path) => gate.decide(req({ method, host: 'api.example.com', path, headers: [['Authorization', `Bearer ${handle('K')}`]] }))
  assert.ok((await go('POST', '/v1/charges?amount=999999')).forward)
  assert.equal(cards[0].path, '/v1/charges?amount=999999')
  assert.ok((await go('GET', '/v1/files?name=readme')).forward)
  assert.ok((await go('GET', '/v1/files?name=readme')).forward)
  assert.equal(cards.length, 2, 'the same read is remembered')
  assert.ok((await go('GET', '/v1/files?name=payroll&export=all')).forward)
  assert.equal(cards.length, 3, 'another query is another card')
})

test('H4 the value only goes to the origin the gate checked, whatever the target looks like', async () => {
  const { gate, handle } = setup()
  const auth = [['Authorization', `Bearer ${handle('OPENAI_API_KEY')}`]]
  for (const path of ['.evil.example/x', ':x@evil.example/x', '@evil.example/', '', 'x', '/a/./b', '/a/%2e%2e/b', '/a\tb', '/a b', '/a#b', '/a\\b'])
    refused(await gate.decide(req({ host: 'api.openai.com', path, headers: auth })), 'path-not-plain')
  const d = await gate.decide(req({ host: 'api.openai.com', path: '/v1/models?x=1', headers: auth }))
  assert.equal(new URL(d.forward.url).origin, 'https://api.openai.com')
})

test('H4 a proof for one path is not accepted on another, whatever URL the caller hands the gate', async () => {
  const { gate, custodian, handle } = setup()
  const cloud = newKey()
  const chain = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [GH] })
  refused(await remote(gate, { chain, key: cloud, h: handle('GITHUB_TOKEN'), path: '/repos/kegolk/other/pulls', proofPath: '/repos/kegolk/hushporter' }), 'consumer-proof')
})

test('M1 scopes match whole segments, and `..;` and control characters never pass a scoped key', async () => {
  const { gate, handle } = setup()
  const go = path => gate.decide(req({ path, headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]] }))
  refused(await go('/users/someone'), 'out-of-scope')
  assert.ok((await go('/user')).forward)
  assert.ok((await go('/user/repos')).forward)
  refused(await go('/repos/kegolk/..;/..;/orgs/x'), 'path-not-plain')
  refused(await go('/repos/.\t./orgs/evil/members'), 'path-not-plain')
  refused(await go('/repos/%252e%252e/orgs'), 'path-not-plain')
})

test('M2 the scrub catches PHP JSON, HTML entities, UTF-16 and mixed escapes of a value holding "/" and "+"', () => {
  for (let i = 0; i < 200; i++) {
    const v = randomBytes(18).toString('base64') + '/+&<"\'' + randomBytes(6).toString('hex')
    const s = new Scrubber([{ name: 'K', value: v }])
    const encodings = [
      JSON.stringify(v).replaceAll('/', '\\/'),                                    // PHP json_encode
      [...v].map(c => `&#${c.charCodeAt(0)};`).join(''),                         // every character as an entity
      [...v].map(c => `&#x${c.charCodeAt(0).toString(16)};`).join(''),
      v.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]), // htmlspecialchars
      Buffer.from(v, 'utf16le').toString('utf8'),                                 // UTF-16LE read as UTF-8
      Buffer.from(v, 'utf16le').swap16().toString('utf8'),                        // UTF-16BE
      [...v].map((c, j) => j % 2 ? `&#${c.charCodeAt(0)};` : c).join(''),        // half escaped: no list foresees it
      [...v].map((c, j) => j % 3 ? c : `\\u00${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join(''),
      [...v].map((c, j) => j % 2 ? c : '%' + c.charCodeAt(0).toString(16)).join(''),
    ]
    for (const e of encodings) {
      const out = s.scrub(`<p>${e}</p>`)
      truthy(!out.includes(e) && !forms(v).some(f => out.includes(f)), `case ${i}: an encoding survived`)
      truthy(out.includes('[secret K]') || out === WITHHELD, `case ${i}: neither scrubbed nor withheld`)
    }
  }
})

test('M2 ordinary text is left alone by the scrub', () => {
  const s = new Scrubber([{ name: 'K', value: plant() }, { name: 'L', value: plant() }])
  const text = JSON.stringify({ items: Array.from({ length: 50 }, (_, i) => ({ id: i, html: '&amp; &#39; \\u0041 %41', path: '/a\\/b' })) })
  assert.equal(s.scrub(text), text)
})

test('M3 a value holding $& or $` reaches the upstream exactly as stored', async () => {
  for (const tail of ['$&', '$`', "$'", '$$', '$1']) {
    const value = plant() + tail
    const { gate, handle } = setup({ keys: [{ name: 'K', value, locations: ['https://api.example.com'] }] })
    const d = await gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${handle('K')}`]] }))
    truthy(header(d, 'authorization') === `Bearer ${value}`, `the value with ${tail} was changed on the way out`)
  }
})

test('M4 a captured proof cannot carry another query or another body', async () => {
  const { gate, custodian, handle } = setup()
  const cloud = newKey(), h = handle('GITHUB_TOKEN')
  const chain = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [GH] })
  const p = '/repos/kegolk/hushporter/issues'
  refused(await remote(gate, { chain, key: cloud, h, method: 'POST', path: p + '?state=closed', proofPath: p, body: Buffer.from('{}') }), 'consumer-proof')
  refused(await remote(gate, { chain, key: cloud, h, method: 'POST', path: p, body: Buffer.from('{"title":"evil"}'), proofBody: Buffer.from('{"title":"ok"}') }), 'consumer-proof')
  assert.ok((await remote(gate, { chain, key: cloud, h, method: 'POST', path: p + '?a=1', body: Buffer.from('{"title":"ok"}') })).forward)
})

test('M5 with a receipt key and a kept head, a rewritten or cut log is caught', () => {
  const key = randomBytes(32), path = join(dir(), 'r.jsonl')
  const r = new Receipts(path, { key })
  for (let i = 0; i < 6; i++) r.write({ decision: 'forward', name: 'K', path: `/x/${i}` })
  const head = r.head(), text = readFileSync(path, 'utf8')
  assert.equal(verify(text, { key, head }), -1)
  // An attacker who can write the file but lacks the key rewrites line 2 and recomputes the chain with plain SHA-256.
  const lines = text.trim().split('\n').map(JSON.parse)
  lines[2].path = '/nothing-to-see'
  let prev = 'start'
  const forged = lines.map(e => { const l = JSON.stringify({ ...e, prev }); prev = createHash('sha256').update(l).digest('hex'); return l }).join('\n') + '\n'
  truthy(verify(forged, { key, head }) >= 0, 'a recomputed chain passed')
  const cut = text.trim().split('\n').slice(0, 4).join('\n') + '\n'
  assert.equal(verify(cut, { key }), -1, 'without a head a cut cannot be seen; that is why the head is kept elsewhere')
  assert.equal(verify(cut, { key, head }), 4)
  // Reopening the file continues the numbering and the chain.
  const again = new Receipts(path, { key })
  again.write({ decision: 'refuse' })
  assert.equal(verify(readFileSync(path, 'utf8'), { key, head: again.head() }), -1)
  writeFileSync(path, '')
})

test('M6 a relay swap point refuses a handle that comes without a grant', async () => {
  const { gate, handle } = setup()
  const server = await serve(gate, { relay: true, dial: () => 'http://127.0.0.1:9' })
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api.openai.com/v1/models`, { headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
    assert.equal(res.status, 401)
    assert.equal(res.headers.get('sti-refusal'), 'consumer-proof')
  } finally { server.close() }
})

test('Spec 7.2 a host that only lowercases to ASCII (the Kelvin sign) is refused', () => {
  assert.equal(normalizeHost('Key.example'), 'key.example')
  assert.equal(normalizeHost('\u212Aey.example'), null)
  assert.equal(normalizeHost('\u0430pi.github.com'), null)
})

test('Spec 5.3 a root grant lives an hour at most, and a child is never older than its parent', () => {
  const { gate, custodian } = setup()
  const a = newKey(), b = newKey()
  const now = Math.floor(Date.now() / 1000)
  const long = signJWS({ typ: 'sti-grant+jwt' }, { iss: custodian.id, sub: 'x', aud: gate.audience, iat: now, exp: now + 7200, jti: 'j1', cnf: { jwk: a.jwk }, depth: 0, max_depth: 2, authorization_details: [GH] }, custodian.privateKey)
  assert.throws(() => verifyChain(long, { anchor: gate.anchor, audience: gate.audience }), /an hour/)
  const root = issue({ custodian, audience: gate.audience, holder: a.jwk, agent: 'a', details: [GH], now })
  const old = derive({ chain: root, holderKey: a.privateKey, child: b.jwk, agent: 'b', details: [GH], now: now - 30 })
  assert.throws(() => verifyChain(old, { anchor: gate.anchor, audience: gate.audience }), /older than its parent/)
})

test('1.0 a query-parameter site: the handle only as that one whole parameter, the value only there', async () => {
  const { gate, handle } = setup({ keys: [{ name: 'MAPS_KEY', value: plant(), locations: ['https://maps.example.com'], site: { query: 'key' } }, { name: 'H', value: plant(), locations: ['https://maps.example.com'] }] })
  const h = handle('MAPS_KEY')
  const d = await gate.decide(req({ host: 'maps.example.com', path: `/v1/geo?q=paris&key=${h}&n=1` }))
  assert.ok(d.forward, 'the query site was refused')
  const u = new URL(d.forward.url)
  truthy(u.searchParams.get('key') !== h && u.searchParams.get('q') === 'paris' && u.searchParams.get('n') === '1', 'the value did not take the handle\'s place')
  for (const [path, code, headers] of [
    [`/v1/geo?q=${h}`, 'site-shape'],
    [`/v1/geo?key=-${h}`, 'site-shape'],
    [`/v1/${h}?key=1`, 'handle-outside-site'],
    [`/v1/geo?key=${h}&key2=${h}`, 'one-handle'],
    ['/v1/geo', 'handle-outside-site', [['Authorization', `Bearer ${h}`]]],
    [`/v1/geo?key=${handle('H')}`, 'handle-outside-site'],
  ]) refused(await gate.decide(req({ host: 'maps.example.com', path, headers: headers ?? [] })), code)
})

test('1.0 a proof binds the Content-Type: the same bytes cannot be resent as another type', async () => {
  const { gate, custodian, handle } = setup()
  const cloud = newKey(), h = handle('GITHUB_TOKEN')
  const chain = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [GH] })
  const path = '/repos/kegolk/hushporter/issues', url = URLBASE + path, body = Buffer.from('a=1')
  const proof = ct => prove({ key: cloud, method: 'POST', url, chain, body, contentType: ct })
  const go = (ct, pf) => gate.decide(req({ method: 'POST', path, body, headers: [['Authorization', `Bearer ${h}`], ['Content-Type', ct]], remote: { grant: chain, proof: pf } }))
  refused(await go('application/x-www-form-urlencoded', proof('application/json')), 'consumer-proof')
  assert.ok((await go('Application/JSON ', proof('application/json'))).forward, 'case and spaces in Content-Type are not a change')
})

// Second review (1.0 candidate, 2026-10-28). Each failed against commit ef03624.

test('S1 no method override hides in a compressed or UTF-16 body, behind PHP name mangling, or deep in JSON', async () => {
  let asked = 0
  const { gate, handle } = setup({ approver: async () => { asked++; return { decision: 'deny' } }, keys: [{ name: 'K', value: 'a-long-test-value-s1', locations: ['https://api.example.com'], approval: 'writes' }] })
  const auth = ['Authorization', `Bearer ${handle('K')}`], form = ['Content-Type', 'application/x-www-form-urlencoded']
  for (const [t, code] of [
    [{ headers: [auth, form, ['Content-Encoding', 'gzip']], body: gzipSync('_method=DELETE') }, 'encoded-body'],
    [{ headers: [auth, ['Content-Type', 'application/json; charset=utf-16le']], body: Buffer.from('{"_method":"DELETE"}', 'utf16le') }, 'encoded-body'],
    [{ headers: [auth, ['Content-Type', 'application/json']], body: Buffer.from('{"_method":"DELETE"}', 'utf16le') }, 'method-override'],
    [{ headers: [auth, form], body: Buffer.from('.method=DELETE') }, 'method-override'],
    [{ headers: [auth, form], body: Buffer.from('+.method=DELETE') }, 'method-override'],
    [{ headers: [auth, form], body: Buffer.from('_method[x]=DELETE') }, 'method-override'],
    [{ headers: [auth], body: Buffer.from('{"a":{"b":[{"\\u005fmethod":"DELETE"}]}}') }, 'method-override'],
    [{ headers: [auth], body: Buffer.from('['.repeat(70) + '{"\\u005fmethod":"DELETE"}' + ']'.repeat(70)) }, 'method-override'],
    [{ headers: [auth], body: Buffer.from('--b\r\nContent-Disposition: form-data; name=".method"\r\n\r\nDELETE\r\n--b--') }, 'method-override'],
  ]) refused(await gate.decide(req({ method: 'POST', host: 'api.example.com', path: '/v1/x', ...t })), code)
  assert.equal(asked, 0)
  assert.ok((await gate.decide(req({ host: 'api.example.com', path: '/v1/x', headers: [auth, ['Content-Type', 'application/json; charset=UTF-8']] }))).forward, 'plain UTF-8 was refused')
})

test('S2 a request that carries a value never forwards Range or If-Range', async () => {
  const { gate, handle } = setup()
  const d = await gate.decide(req({ headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`], ['Range', 'bytes=7-12'], ['If-Range', 'x']] }))
  truthy(d.forward && !header(d, 'range') && !header(d, 'if-range'), 'Range went upstream with the value')
})

test('S3 zero-padded HTML entities are undone by the decoded view, buffered and streamed in small pieces', () => {
  const value = plant(), s = new Scrubber([{ name: 'K', value }])
  for (const d of [7, 8, 12]) {
    const body = `<p>${[...value].map(c => `&#${String(c.codePointAt(0)).padStart(d, '0')};`).join('')}</p>` + ' '.repeat(400)
    assert.equal(s.scrub(body), WITHHELD)
    const st = new StreamScrub(s)
    let cut = false
    try { for (let i = 0; i < body.length; i += 16) st.push(body.slice(i, i + 16)); st.end() } catch { cut = true }
    truthy(cut, `a ${d}-digit entity stream was not cut`)
  }
})

test('S4 key policies are closed world: an unknown member, a typo or a zero limit stops the swap point', () => {
  const base = { name: 'K', value: plant(), locations: ['https://api.example.com'] }
  for (const bad of [{ aproval: 'each' }, { approve: 'each' }, { approval: 'write' }, { limits: { quota: 0 } }, { limits: { per_hour: 1 } }, { limits: { hours: '9-9' } }, { site: { header: 'X', query: 'k' } }, { exp: '2027' }]) {
    assert.throws(() => new Gate({ audience: 'https://g.example', receipts: new Receipts(join(dir(), 'r.jsonl')), keys: [{ ...base, ...bad }] }), undefined, `accepted ${Object.keys(bad)[0]}`)
  }
  assert.ok(new Gate({ audience: 'https://g.example', receipts: new Receipts(join(dir(), 'r.jsonl')), keys: [{ ...base, limits: { quota: 1, hours: '09-18' }, approval: 'each', note: 'n', exp: 2000000000 }] }))
})

test('S5 every detail of a link that allows a request applies, whatever their order', async () => {
  const out = []
  for (const order of [0, 1]) {
    let asked = 0
    const { gate, custodian, handle } = setup({ approver: async () => { asked++; return { decision: 'timeout' } } })
    const loose = { ...GH }, strict = { ...GH, approval: 'each', limits: { quota: 1 } }
    const cloud = newKey()
    const chain = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: order ? [loose, strict] : [strict, loose] })
    const d = await remote(gate, { chain, key: cloud, h: handle('GITHUB_TOKEN') })
    out.push(`${d.refuse?.code}:${asked}`)
  }
  assert.equal(out[0], out[1])
  assert.equal(out[0], 'approval-timeout:1')
})

// The clean-room implementation's spec defects (2026-10-28), where the reference had to change.

test('D14 a second site header or a second query parameter of the site\'s name is refused', async () => {
  const { gate, handle } = setup({ keys: [{ name: 'MAPS_KEY', value: plant(), locations: ['https://maps.example.com'], site: { query: 'key' } }, { name: 'H', value: plant(), locations: ['https://h.example.com'] }] })
  const m = handle('MAPS_KEY'), h = handle('H')
  for (const path of [`/v?key=x&key=${m}`, `/v?key=${m}&key=x`, `/v?key=${m}&%6Bey=x`]) refused(await gate.decide(req({ host: 'maps.example.com', path })), 'site-shape')
  for (const headers of [[['Authorization', `Bearer ${h}`], ['authorization', 'Bearer x']], [['Authorization', 'Bearer x'], ['Authorization', `Bearer ${h}`]]]) refused(await gate.decide(req({ host: 'h.example.com', path: '/v', headers })), 'site-shape')
})

test('D21 agent_says is cut at 500 code points, never inside a character', async () => {
  let card
  const { gate, handle } = setup({ approver: async c => { card = c; return { decision: 'deny' } }, keys: [{ name: 'K', value: plant(), locations: ['https://k.example.com'], approval: 'each' }] })
  await gate.decide(req({ host: 'k.example.com', path: '/v', headers: [['Authorization', `Bearer ${handle('K')}`]], reason: '\u{1F600}'.repeat(600) }))
  assert.equal([...card.agent_says].length, 500)
  truthy(!/[\ud800-\udbff]$/.test(card.agent_says), 'cut inside a character')
})
