#!/usr/bin/env node
// Differential fuzzing (gap review S8): the same generated requests, sent byte for byte to two implementations that
// hold the same keys and values, must get the same decision and send the same thing upstream.
//   node diff.mjs                                   reference against ../impl-go/standin-go
//   node diff.mjs --n 4000 --seed 7 -- ./other --config {config}
// Compares, per request: status, STI-Refusal, the approval card digest, and every upstream record (method, host,
// target, which header carries which value, the body). Groups the divergences and prints one sample of each, with
// handles but never a value. Ends with a leak check over every response and both logs. Exit code 0 only if the two
// never diverge and nothing leaks.
import { gzipSync, gunzipSync } from 'node:zlib'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes, createHash } from 'node:crypto'
import { connect } from 'node:net'
import { readFileSync, openSync, readSync, fstatSync, existsSync } from 'node:fs'
import { newKey } from '../poc/jose.mjs'
import { issue, derive } from '../poc/grant.mjs'
import { prove } from '../poc/dpop.mjs'
import { Upstream, Approver, launch, scratch, leaks, REFLECT_FORMS } from './harness.mjs'
import { keysA } from './cases.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const argv = process.argv.slice(2)
const dash = argv.indexOf('--')
const opt = (n, d) => (argv.includes(n) && argv.indexOf(n) < (dash < 0 ? Infinity : dash) ? argv[argv.indexOf(n) + 1] : d)
const N = Number(opt('--n', 3000)), SEED = Number(opt('--seed', 20261028))
const reference = ['node', join(here, '..', 'poc', 'standin-gate.mjs'), '--config', '{config}']
const other = dash >= 0 ? argv.slice(dash + 1) : [join(here, '..', 'impl-go', 'standin-go'), '--config', '{config}']

const work = scratch()
const up = await new Upstream().start()
const approver = await new Approver().start()
const custodian = { id: 'https://custodian.example', ...newKey() }
// One answer per card, the same for both: drawn from what the card says, with handles (which differ between the
// sides, and sit in the path of a query-site key) taken out. The digest itself is echoed, so a side that computes
// it wrongly refuses its own approval. Half the answers are plain; the rest are odd in one way or two: another word
// than allow or deny, members of the wrong type, a pass, text that is not quite JSON, another status, or an answer
// that comes after the clock has moved past what the request rested on (section 8).
const ODD = {
  decision: ['Allow', '', null, true, ['allow'], { allow: true }, 'timeout', undefined],
  digest: ['f'.repeat(64), '', null, 7, undefined, d => d.toUpperCase(), d => ` ${d}`, d => [d]],
  remember: [600, '600', 0, -1, 1.5, 1e9, 1e300, null, true, [600], 1],
  uses: [2, '2', 0, 1, -1, 1.5, 1e9, null, true],
  pass: ['3f9c0a7e51d2b864', '3F9C0A7E51D2B864', '3f9c0a7e51d2b86', '3f9c0a7e51d2b864\n', 7, null],
  jws: ['x', 'a.b.c', null, 7],
}
const TEXT = [t => t + ' ', t => ' ' + t, t => '\ufeff' + t, t => t + '{}', t => `[${t}]`, t => t.slice(0, -1), () => '', () => 'null', () => '"allow"', t => t.replace('{', '{"decision":"deny",'), t => t.replace('{', '{"digest":"x",'), t => t.replace(/}$/, ',"more":{"a":[1,2]}}')]
let asked = null   // where the request in flight went, so the answer can move that side's clock
approver.answer = async c => {
  const said = JSON.stringify([c?.name, c?.consumer, c?.method, c?.origin, String(c?.path).replace(/sti1_[A-Za-z0-9_]+/g, 'H')])
  const d = createHash('sha256').update(said).digest()
  const body = { decision: d[0] % 2 ? 'deny' : 'allow', digest: c?.digest }
  if (d[1] % 2) return { body }
  if (d[0] % 4 === 3) body.decision = 'allow'
  let raw = null, status = 200
  for (const x of [d[2], d[3]]) {
    const which = Object.keys(ODD)[x % 9], pick = d[4 + (x % 8)]
    if (which) { const v = ODD[which][pick % ODD[which].length]; body[which] = typeof v === 'function' ? v(String(c?.digest)) : v }
    else if (x % 9 === 6) raw = TEXT[pick % TEXT.length]
    else if (x % 9 === 7) status = [201, 204, 302, 400, 500][pick % 5]
    else await clock(asked.base, asked.tick + [61, 901, 3601, 8 * 3600, 86401][pick % 5])
  }
  return { status, body, raw: raw?.(JSON.stringify(body)) }
}

// Minted sites are left out: each implementation mints its own token, so their upstream bytes always differ.
const keys = keysA().filter(k => !k.site?.mint)
const values = Object.fromEntries(keys.map(k => [k.name, k.value]))
const config = name => ({
  standin_harness: 1, audience: 'https://diff.gate.example', public_url: 'https://diff.gate.example', relay: false, test_control: true, upstream: up.url,
  custodian: { id: custodian.id, jwk: custodian.jwk }, approver: { url: approver.url, device_keys: [] },
  receipts: { path: join(work.dir, `receipts-${name}.jsonl`), key_hex: randomBytes(32).toString('hex') }, handle_ttl: 0, keys,
})
const R = await launch(reference, config('ref'), work.dir)
const O = await launch(other, config('other'), work.dir)

async function manifest(url) { return JSON.parse(await (await fetch(url + '/.well-known/stand-in')).text()) }
const mR = await manifest(R.url), mO = await manifest(O.url)
const handles = side => Object.fromEntries((side === 'R' ? mR : mO).keys.map(k => [k.name, k]))
const kR = handles('R'), kO = handles('O')

// One request, exactly these bytes. Returns status (0 if the connection closed without one), refusal and body.
function send(base, head, body) {
  const { hostname, port } = new URL(base)
  return new Promise(resolve => {
    const sock = connect(Number(port), hostname)
    const chunks = []
    let done = false
    const finish = () => {
      if (done) return
      done = true
      const t = Buffer.concat(chunks).toString('latin1'), end = t.indexOf('\r\n\r\n')
      const head = end < 0 ? t : t.slice(0, end)
      let rest = end < 0 ? '' : t.slice(end + 4)
      // The body as sent, whatever the framing: one side may chunk where the other gives a length.
      if (/\r\ntransfer-encoding: *chunked/i.test(head)) {
        let out = '', at = 0
        for (;;) { const nl = rest.indexOf('\r\n', at), n = parseInt(rest.slice(at, nl), 16); if (!(n > 0)) break; out += rest.slice(nl + 2, nl + 2 + n); at = nl + 4 + n }
        rest = out
      }
      const kept = head.split('\r\n').slice(1).map(l => [l.slice(0, l.indexOf(':')).toLowerCase(), l.slice(l.indexOf(':') + 1).trim()])
        .filter(([h]) => !['date', 'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'cache-control', 'server'].includes(h)).sort()
      resolve({ status: Number(t.match(/^HTTP\/1\.[01] (\d{3})/)?.[1] ?? 0), refusal: head.match(/\r\nsti-refusal: *([a-z-]+)/i)?.[1] ?? '', text: t, body: rest, headers: kept })
    }
    sock.on('data', d => chunks.push(d))
    sock.on('error', finish)
    sock.on('close', finish)
    sock.write(Buffer.concat([Buffer.from(head, 'latin1'), body]))
    setTimeout(() => sock.destroy(), 8000)
  })
}

// Both clocks are set before every request to the same instant, 51.7 ms apart: no two requests are within 20 ms of
// a whole minute apart, so the few milliseconds each clock runs on before deciding never end a rate window on one
// side only. Nor is any request within 30 ms before a whole second, where a SigV4 date (to the second) could differ.
const T0 = Date.now() / 1000
let tick = T0
const clock = (base, now) => fetch(`${base}/.sti-test/clock`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ now }) }).then(r => r.text())

let seed = SEED
// mulberry32: every seed gives a full-length stream (an LCG on 31 bits has seeds with short cycles).
const rnd = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = l => l[Math.floor(rnd() * l.length)]
const names = keys.map(k => k.name)
const hostsOf = Object.fromEntries(keys.map(k => [k.name, k.locations[0].slice(8)]))
const trickyHosts = h => [h, h.toUpperCase(), `${h}.`, `${h}:443`, `${h}:8443`, `user@${h}`, `${h}.evil.example`, `evil.example`, `%61${h.slice(1)}`, `${h}%2f`, '', '127.0.0.1', `[::1]`, `${h};x`]
const targets = ['/', '/user', '/users/x', '/repos/kegolk/x', '/repos/../orgs', '/repos/%2e%2e/orgs', '/repos/%2E%2E%2Forgs', '/repos/kegolk/x/..', '/repos;x/y', '/repos/..;/orgs',
  '//repos/kegolk/x', '/repos//kegolk', '/v1/items', '/v1/models', '/v1/../admin', '/v1%2fitems', '/v1/items?_method=DELETE', '/v1/items?x=1&_method=put', '/v1/items?key=1', '/v1/items#frag',
  '/a\\b', '/%00', '/%zz', '/repos/kegolk/x?q=%E2%80%A8', '/repos/kégolk', '/repos/kegolk/x?' + 'a'.repeat(3000), '/v1/items?METHOD=delete', '/user?', '/repos/', '/repos',
  '/v1/tokens', '/V1/Tokens;x', '/v1/%54okens', '/v1/%ff/tokens', '/v1/tokens%3bx', '/accounts/a/KEYS', '/accounts/a/keys/1', '/v1/tokens/..', '/v1/%E2%84%AAeys']
const methods = ['GET', 'GET', 'POST', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'get', 'Post', 'PROPFIND', 'CONNECT', 'TRACE']
const overrides = ['x-http-method-override', 'x-method-override', 'x-http-method', 'X-HTTP-Method-Override']

// Remote requests (section 7.2): a grant chain of one to three links, each link's details drawn at random and
// usually narrower than its parent's, and a DPoP proof that is usually right. Half of them reuse an earlier chain, so
// link budgets are spent across requests.
const AUD = 'https://diff.gate.example', pool = []
const scopes = ['/v1/', '/repos/', '/user', '/', '/v1/items']
function grantDetail(name, parent) {
  const loc = parent ? pick(parent.locations) : (rnd() < 0.85 ? keys.find(k => k.name === name).locations[0] : `https://${pick(Object.values(hostsOf))}`)
  const d = { identifier: parent?.identifier ?? name, locations: [loc] }
  const acts = parent?.actions?.length ? parent.actions : ['GET', 'POST', 'PUT', 'DELETE']
  if (rnd() < 0.5 || parent?.actions?.length) d.actions = acts.filter(() => rnd() < 0.6).concat(rnd() < 0.1 ? ['PATCH'] : [])
  if (d.actions && !d.actions.length) d.actions = [acts[0]]
  if (rnd() < 0.4 || parent?.paths?.length) d.paths = [parent?.paths?.length ? pick(parent.paths) + (rnd() < 0.3 ? 'x/' : '') : pick(scopes)]
  // Deny paths: a child keeps its parent's and may add one (section 5.3).
  if (parent?.deny_paths?.length || rnd() < 0.2) d.deny_paths = [...(parent?.deny_paths ?? []), ...(rnd() < 0.6 ? [pick(['/v1/items/7', '/v1/*/x', '/repos/kegolk', '/user', '/V1/Models'])] : [])]
  if (d.deny_paths && !d.deny_paths.length) delete d.deny_paths
  if (rnd() < 0.3) d.limits = rnd() < 0.5 ? { quota: 1 + Math.floor(rnd() * 3) } : { per_minute: 1 + Math.floor(rnd() * 4) }
  if (parent?.limits?.hours) d.limits = { ...d.limits, hours: parent.limits.hours }
  if (rnd() < 0.25) d.approval = pick(['writes', 'each'])
  if (parent && parent.approval && rnd() < 0.9) d.approval = parent.approval === 'each' ? 'each' : pick([parent.approval, 'each'])
  return d
}
function remoteSetup(name) {
  if (pool.length && rnd() < 0.5) return pick(pool)
  let key = newKey()
  const details = [grantDetail(name)]
  if (rnd() < 0.3) details.push(grantDetail(pick(names)))
  let chain = issue({ custodian, audience: AUD, holder: key.jwk, agent: 'fuzz', details, maxDepth: rnd() < 0.2 ? 1 : 2, now: tick })
  let last = details
  for (let depth = 0, n = Math.floor(rnd() * 3); depth < n; depth++) {
    const child = newKey(), next = last.filter(() => rnd() < 0.8).map(d => grantDetail(name, d))
    if (!next.length) next.push(grantDetail(name, last[0]))
    try { chain = derive({ chain, holderKey: key.privateKey, child: child.jwk, agent: `fuzz-${depth}`, details: next, now: tick }) } catch { break }
    key = child; last = next
  }
  const r = { chain, key }
  pool.push(r)
  return r
}
const proofFaults = ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'method', 'url', 'body', 'key', 'stale', 'none']

// Builds one request for the side's handles. The same random draws for both sides, so only the handles differ.
// Half the requests are clean (the key's own host, a plain target, the handle in its site, a body only on a write,
// a right proof), so limits, approval and grants are reached; the rest draw every part from the hostile lists.
// Some of them reach upstream routes that hand the credential back (harness.mjs), so the scrubbed responses are
// compared too.
const cleanTargets = ['/user', '/repos/kegolk/x', '/v1/items', '/v1/models', '/v1/items/7', '/', '/repos/kegolk/x?page=2',
  ...REFLECT_FORMS.map(f => `/v1/reflect?form=${f}`), '/v1/binary-echo', '/v1/header-name', '/v1/redirect', '/v1/status/401', '/v1/stream',
  '/v1/fields?form=fixed', '/v1/fields?form=fixed-stream', '/v1/tokens', '/accounts/a/keys', '/v1/tokens-list',
  ...['gzip', 'deflate', 'zstd', 'br', 'gzip-twice', 'two-headers', 'gzip-nbsp'].map(f => `/v1/coded?form=${f}`)]
function generate() {
  // One in five goes to a key that asks, at one of a few hundred targets, so many odd answers are drawn and a
  // remembered read is asked for again.
  const card = rnd() < 0.2, name = card ? pick(['WRITE_KEY', 'EACH_KEY', 'EACH_KEY', 'ALWAYS_KEY']) : pick(names), clean = card || rnd() < 0.5, near = rnd() < 0.6
  const host = clean || (near && rnd() < 0.7) ? hostsOf[name] : pick(trickyHosts(near ? hostsOf[name] : hostsOf[pick(names)]))
  const target = card ? `/v1/items/${Math.floor(rnd() * 300)}` : clean ? pick(cleanTargets) : pick(targets), method = clean ? pick(['GET', 'GET', 'POST', 'PUT', 'DELETE']) : pick(methods)
  const where = clean ? 'site' : pick(['site', 'site', 'site', 'lower', 'other', 'twice', 'query', 'body', 'two-keys', 'bad-check', 'none', 'space', 'basic-other'])
  const ov = !clean && rnd() < 0.12 ? [pick(overrides), pick(['DELETE', 'delete', 'GET', 'PUT', ' DELETE'])] : null
  const bodyKind = clean ? (['GET', 'HEAD'].includes(method) ? 'none' : pick(['none', 'json'])) : pick(['none', 'none', 'none', 'json', 'json-method', 'form-method', 'multipart-method', 'bad-json', 'rfc2231', 'text', 'gzip-json', 'gzip-method', 'gzip-handle', 'gzip-two', 'gzip-zeros', 'gzip-name', 'gzip-twice', 'odd-method'])
  const second = pick(names)
  // Drawn here, once, so both sides get the same request.
  const basicAt = [pick(['x-token', 'Proxy-Authorization', 'authorization']), pick(['Basic ', 'basic  ', 'BASIC\t']), pick(['x-access-token', 'u', ''])]
  // Bodies the two swap points once read differently (SPEC 16.15, 2026-12-21): trailing data after JSON, escapes, deep
  // nesting, NUL bytes and white space outside ASCII, each under a type picked at random.
  const oddBody = pick(['{"_method":"DELETE"} x', '{"_meth\\u006fd":"DELETE"} x', 'x "_method"\u00a0: 1', '['.repeat(65) + ']'.repeat(65),
    '{"a":"me\u0000thod"}', '{\u0000"a":1}', 'a=1&name\u000b*0=x', '[note] the method is fine', '\ufeff{"_method":1', 'use the name *3 times',
    '--b\r\ncontent-disposition: form-data; name="_method\u0085"\r\n\r\nDELETE\r\n--b--\r\n'])
  const oddType = pick(['application/json', 'Application/JSON', 'text/plain', '', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=b'])
  const coding = pick(['gzip', 'gzip', ' GZIP', 'x-gzip', 'gzip\xa0'])
  // Headers Connection names are dropped before the decision (16.15): a handle's header, the site's, or another.
  const named = pick([null, null, null, null, 'x-token', 'authorization', 'x-api-key, keep-alive', 'x-second'])
  // Header values as bytes (16.15): a no-break space, a Latin-1 capital, a second or empty charset.
  const jsonType = pick(['application/json', 'application/json', 'Application/JSON; x=\xc0', 'application/json\xa0', 'application/json; charset=utf-8; charset=utf-16le', 'application/json; charset=', 'application/json; Charset="UTF-8"'])
  const remote = rnd() < 0.4 ? remoteSetup(name) : null, fault = clean ? 'ok' : pick(proofFaults)
  const from = rnd() < 0.95 ? own : pick(FROM), hosts = from(1).filter(([h]) => h === 'Host').length
  return side => {
    const ks = side === 'R' ? kR : kO, k = ks[name]
    const hv = (k.site.prefix ?? '') + k.handle
    const h = [], q = []
    let body = Buffer.alloc(0), type = ''
    const siteHeader = v => k.site.sigv4 ? ['Authorization', `AWS4-HMAC-SHA256 Credential=${v}/20261029/${k.site.sigv4.region}/${k.site.sigv4.service}/aws4_request, SignedHeaders=host, Signature=${'0'.repeat(64)}`]
      : k.site.basic ? ['Authorization', 'Basic ' + Buffer.from(`${k.site.basic.username}:${v}`).toString('base64')]
      : k.site.header ? [k.site.header, k.site.template.replace('{secret}', v)] : null
    if (where === 'site' || where === 'two-keys') { const s = siteHeader(hv); if (s) h.push(s); else q.push(`${k.site.query}=${hv}`) }
    if (where === 'lower') { const s = siteHeader(hv); if (s) h.push([s[0].toLowerCase(), k.site.basic ? s[1].replace('Basic', 'basic') : s[1].toLowerCase()]); else q.push(`${k.site.query.toUpperCase()}=${hv}`) }
    if (where === 'other') h.push(['x-token', hv])
    if (where === 'basic-other') h.push([basicAt[0], basicAt[1] + Buffer.from(`${basicAt[2]}:${hv}`).toString('base64')])
    if (where === 'twice') { const s = siteHeader(hv); if (s) h.push(s, s); else q.push(`${k.site.query}=${hv}`, `${k.site.query}=${hv}`) }
    if (where === 'query') q.push(`token=${hv}`)
    if (where === 'body') { body = Buffer.from(JSON.stringify({ token: hv })); type = 'application/json' }
    if (where === 'two-keys') { const k2 = ks[second]; h.push(['x-second', (k2.site.prefix ?? '') + k2.handle]) }
    if (where === 'bad-check') { const s = siteHeader(hv.slice(0, -1) + (hv.at(-1) === 'A' ? 'B' : 'A')); if (s) h.push(s) }
    if (where === 'space') { const s = siteHeader(` ${hv} `); if (s) h.push(s) }
    if (ov) h.push(ov)
    if (bodyKind === 'json') { body = Buffer.from('{"a":1}'); type = jsonType }
    if (bodyKind === 'json-method') { body = Buffer.from('{"_method":"DELETE"}'); type = 'application/json' }
    if (bodyKind === 'form-method') { body = Buffer.from('a=1&_method=delete'); type = 'application/x-www-form-urlencoded' }
    if (bodyKind === 'multipart-method') { body = Buffer.from('--b\r\ncontent-disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--b--\r\n'); type = 'multipart/form-data; boundary=b' }
    if (bodyKind === 'rfc2231') { body = Buffer.from("--b\r\ncontent-disposition: form-data; name*=utf-8''%5Fmethod\r\n\r\nDELETE\r\n--b--\r\n"); type = 'multipart/form-data; boundary=b' }
    if (bodyKind === 'bad-json') { body = Buffer.from('{"_method":'); type = 'application/json' }
    if (bodyKind === 'text') { body = Buffer.from('_method=DELETE'); type = 'text/plain' }
    if (bodyKind === 'odd-method') [body, type] = [Buffer.from(oddBody), oddType]
    // gzip bodies: a Basic site reads one plain gzip member as it decompresses; anything else is encoded-body.
    const gz = x => gzipSync(Buffer.from(x))
    if (bodyKind === 'gzip-json') { body = gz('{"a":1}'); type = 'application/json' }
    if (bodyKind === 'gzip-method') { body = gz('{"_method":"DELETE"}'); type = 'application/json' }
    if (bodyKind === 'gzip-handle') { body = gz(`0032want ${hv}\n`); type = 'application/x-git-upload-pack-request' }
    if (bodyKind === 'gzip-two') body = Buffer.concat([gz('{"a":1}'), gz('{"_method":"DELETE"}')])
    if (bodyKind === 'gzip-zeros') body = Buffer.concat([gz('{"a":1}'), Buffer.alloc(3), gz('{"_method":"DELETE"}')])
    if (bodyKind === 'gzip-name') body = Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3]), Buffer.from('n\0'), gz('{"_method":"DELETE"}').subarray(10)])
    if (bodyKind === 'gzip-twice') body = gzipSync(gz('{"a":1}'))
    if (bodyKind.startsWith('gzip')) h.push(['content-encoding', bodyKind === 'gzip-twice' ? 'gzip, gzip' : coding])
    if (type) h.push(['content-type', type])
    const t = q.length ? target + (target.includes('?') ? '&' : '?') + q.join('&') : target
    if (remote) {
      h.push(['STI-Grant', remote.chain])
      const m = fault === 'method' ? (method === 'PUT' ? 'GET' : 'PUT') : method
      const at = `${AUD}/${host}${t}${fault === 'url' ? 'x' : ''}`
      const proofBody = fault === 'body' ? Buffer.concat([body, Buffer.from('x')]) : body
      if (fault !== 'none') h.push(['DPoP', prove({ key: fault === 'key' ? newKey() : remote.key, method: m, url: at, chain: remote.chain, body: proofBody.length ? proofBody : undefined, contentType: proofBody.length ? type : '', now: tick - (fault === 'stale' ? 300 : 0) })])
    }
    const head = `${method} /${host}${t} HTTP/1.1\r\n${[...from(new URL(side === 'R' ? R.url : O.url).port), ...h].map(([a, b]) => `${a}: ${b}\r\n`).join('')}${body.length ? `content-length: ${body.length}\r\n` : ''}Connection: close${named ? `, ${named}` : ''}\r\n\r\n`
    // An HTTP layer may turn away what it cannot parse (a method that is not uppercase, a byte outside printable
    // ASCII in the target) with a bare 400 or a closed connection, before any decision (SPEC 7.1).
    const httpLayer = hosts !== 1 || !/^[A-Z]+$/.test(method) || /[^\x21-\x7e]/.test(host + t)
    return { head, body, httpLayer, label: `${from === own ? '' : `from ${JSON.stringify(from('PORT'))} `}${remote ? `remote(${remote.chain.split('~').length} links, proof ${fault}) ` : ''}${method} /${host}${target} ${name} in ${where}${ov ? ` override ${ov[0]}:${ov[1]}` : ''} body ${bodyKind}` }
  }
}

// Where a request says it comes from (7.1), for the port it goes to: most name the swap point's own address, as every
// program does, and a few name another one or come from a web page.
const own = p => [['Host', `127.0.0.1:${p}`]]
const FROM = [p => [['Host', `localhost:${p}`]], p => [['Host', `[::1]:${p}`]], p => [['Host', `LOCALHOST:${p}`]], () => [['Host', 'localhost']], () => [['Host', '127.0.0.1:1']], () => [['Host', 'rebind.example']], p => [['Host', `rebind.example:${p}`]],
  p => [['Host', `127.0.0.1.:${p}`]], p => [['Host', `127.1:${p}`]], p => [['Host', `user@127.0.0.1:${p}`]], p => [...own(p), ...own(p)], p => [...own(p), ['Host', 'rebind.example']], () => [['Host', '']], () => [],
  p => [...own(p), ['Origin', `http://127.0.0.1:${p}`]], p => [...own(p), ['Origin', `http://localhost:${p}`]], p => [...own(p), ['Origin', `https://127.0.0.1:${p}`]], p => [...own(p), ['Origin', 'https://page.example']], p => [...own(p), ['Origin', 'null']], p => [...own(p), ['Origin', '']],
  p => [...own(p), ['Origin', `http://127.0.0.1:${p}`], ['Origin', 'https://page.example']], ...['none', 'same-origin', 'Same-Origin', 'same-site', 'cross-site', '', 'odd'].map(v => p => [...own(p), ['Sec-Fetch-Site', v]]), p => [...own(p), ['Origin', `http://127.0.0.1:${p}`], ['Sec-Fetch-Site', 'cross-site']]]

// What one side sent upstream, with values named instead of shown.
// A gzip body that holds a handle differs between the sides only by the handle: compared as it decompresses.
function unzipped(b) { try { return gunzipSync(b).toString('latin1').replace(/sti1_[A-Za-z0-9_]+/g, 'H') } catch { return b } }
function records() {
  const out = up.seen.map(rec => {
    const at = []
    for (let j = 0; j < rec.headers.length; j += 2) for (const [n, v] of Object.entries(values)) if (rec.headers[j + 1].includes(v)) at.push(`${rec.headers[j].toLowerCase()}=${n}`)
    // A Basic login holds the value base64-encoded, after its username.
    for (let j = 0; j < rec.headers.length; j += 2) {
      const b = /^Basic ([A-Za-z0-9+/=]+)$/.exec(rec.headers[j + 1])?.[1]
      if (b) for (const [n, v] of Object.entries(values)) if (Buffer.from(b, 'base64').toString('latin1').endsWith(':' + v)) at.push(`${rec.headers[j].toLowerCase()}=basic:${Buffer.from(b, 'base64').toString('latin1').split(':')[0]}:${n}`)
    }
    for (const [n, v] of Object.entries(values)) { if (rec.target.includes(v)) at.push(`target=${n}`); if (rec.body.includes(v)) at.push(`body=${n}`) }
    // The target with every value replaced by its name, so the two sides compare.
    let target = rec.target
    for (const [n, v] of Object.entries(values)) target = target.split(v).join(`<${n}>`).split(encodeURIComponent(v)).join(`<${n}>`)
    // A SigV4 signature holds no value and must come out the same on both sides (the clocks agree).
    const sig = rec.headers.filter((h, j) => j % 2 === 1 && /^AWS4-HMAC-SHA256 /.test(h) && rec.headers[j - 1].toLowerCase() === 'authorization').join()
    return { method: rec.method, host: rec.host, target, at: at.sort().join(','), body: createHash('sha256').update(unzipped(rec.body)).digest('hex').slice(0, 12), ...(sig ? { sig } : {}) }
  })
  up.clear()
  return out
}

// The receipt lines each request added, as a story that must be the same on both sides: what was decided, about
// what, for whom (handles taken out).
const receiptFds = {}, receiptAt = { R: 0, O: 0 }
function newReceipts(side) {
  const path = join(work.dir, side === 'R' ? 'receipts-ref.jsonl' : 'receipts-other.jsonl')
  if (!existsSync(path)) return []
  receiptFds[side] ??= openSync(path, 'r')
  const size = fstatSync(receiptFds[side]).size, b = Buffer.alloc(size - receiptAt[side])
  readSync(receiptFds[side], b, 0, b.length, receiptAt[side])
  receiptAt[side] = size
  return b.toString('utf8').split('\n').filter(Boolean).map(l => { const r = JSON.parse(l); return [r.method, r.host, String(r.path).replace(/sti1_[A-Za-z0-9_]+/g, 'H').replace(/a{50,}/g, m => `a*${m.length}`), r.consumer, r.name, r.decision, r.code, r.approved && 'approved', r.approval && 'signed', r.pass, r.proof && 'proof', Object.keys(r).sort().join()].join(' ') })
}
const groups = new Map(), views = [], outcomes = new Map()
let same = 0, forwarded = 0, httpLayer = 0
for (let i = 0; i < N; i++) {
  do tick += 0.0517; while (tick % 1 > 0.97)
  const g = generate()
  const out = {}
  for (const [side, base] of [['R', R.url], ['O', O.url]]) {
    const { head, body, label, httpLayer } = g(side)
    approver.cards = []
    await clock(base, tick)
    asked = { base, tick }
    const r = await send(base, head, body)
    views.push(r.text)
    const unhandle = x => x.replace(/sti1_[A-Za-z0-9_]+/g, 'H')
    out[side] = { label, httpLayer, status: r.status, refusal: r.refusal, cards: approver.cards.length, up: records(), receipts: JSON.stringify(newReceipts(side)),
      response: JSON.stringify([unhandle(JSON.stringify(r.headers)), createHash('sha256').update(unhandle(r.body), 'latin1').digest('hex').slice(0, 12), r.body.length]) }
  }
  // Handles differ between the sides; the rest must not.
  const a = out.R, b = out.O
  const diffs = []
  if (a.status !== b.status) diffs.push(`status ${a.status} vs ${b.status}`)
  if (a.refusal !== b.refusal) diffs.push(`refusal ${a.refusal || '-'} vs ${b.refusal || '-'}`)
  if (a.cards !== b.cards) diffs.push(`cards ${a.cards} vs ${b.cards}`)
  if (a.receipts !== b.receipts) diffs.push(`receipts ${a.receipts} vs ${b.receipts}`)
  const ua = JSON.stringify(a.up), ub = JSON.stringify(b.up)
  if (ua !== ub) diffs.push(`upstream ${ua} vs ${ub}`)
  // Only a forwarded response is compared: refusal details are prose for people and may differ.
  if (a.up.length && b.up.length && a.response !== b.response) diffs.push(`response ${a.response} vs ${b.response}`)
  if (a.up.length) forwarded++
  const tag = `${/^(?:from \S+ )?remote/.test(a.label) ? 'remote' : 'local'} ${a.up.length ? 'forwarded' : a.refusal || a.status}`
  outcomes.set(tag, (outcomes.get(tag) ?? 0) + 1)
  const bare = x => x.status === 0 || (x.status === 400 && !x.refusal)
  if (diffs.length && a.httpLayer && !a.up.length && !b.up.length && (bare(a) || bare(b))) { httpLayer++; same++; continue }
  if (!diffs.length) { same++; continue }
  const kind = diffs.map(d => d.replace(/ \{.*$|\[.*$/, '')).join('; ').slice(0, 120)
  const key = `${kind} | ${a.label.replace(/ \/\S+/, '')}`
  if (!groups.has(key)) groups.set(key, { n: 0, sample: `${a.label.slice(0, 160)}: ${diffs.join("; ")}` })
  groups.get(key).n++
}

R.stop(); O.stop(); up.stop(); approver.stop()
await new Promise(r => setTimeout(r, 200))
const logs = work.files().filter(f => f.endsWith('.log')).map(f => readFileSync(f, 'latin1'))
const leaked = [...views, ...logs].filter(t => leaks(t, Object.values(values))).length

console.log(`${N} requests, seed ${SEED}: ${same} the same (${httpLayer} of them turned away by an HTTP layer on one side or both), ${N - same} different, ${forwarded} forwarded by the reference`)
console.log('reference outcomes: ' + [...outcomes].sort((x, y) => y[1] - x[1]).map(([k, n]) => `${k} ${n}`).join(', '))
for (const [k, { n, sample }] of [...groups].sort((x, y) => y[1].n - x[1].n)) console.log(`\n${n}x ${k}\n   ${sample.slice(0, 600)}`)
console.log(`\nleak check over ${views.length} responses and ${logs.length} logs: ${leaked ? `${leaked} HITS` : '0 hits'}`)
await work.remove()
process.exit(same === N && !leaked && forwarded > N / 20 ? 0 : 1)
