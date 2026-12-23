// Property tests. Seeded, so a failure names the seed that reproduces it: STI_SEED=<n> node --test test/fuzz.mjs.
// They check safety properties independently of how the gate reaches its decisions.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { setup, req, truthy } from './helpers.mjs'
import { issue, derive, verifyChain, allows, under } from '../grant.mjs'
import { prove } from '../dpop.mjs'
import { newKey, unb64u } from '../jose.mjs'
import { mint } from '../handle.mjs'
import { scrub, forms, Scrubber, StreamScrub, WITHHELD } from '../scrub.mjs'
import { plainPath, normalizeHost } from '../gate.mjs'

const SEED = Number(process.env.STI_SEED ?? 20261028)
function rng(seed) {
  let a = seed >>> 0
  const next = () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
  return { next, pick: l => l[Math.floor(next() * l.length)], int: n => Math.floor(next() * n), chance: p => next() < p }
}

test(`P1 no request, however built, gets a value attached outside its policy (seed ${SEED}, 20000 requests)`, async t => {
  const r = rng(SEED)
  const { gate, values, handle } = setup()
  const keys = Object.fromEntries(gate.manifest().keys.map(k => [k.name, k]))
  const H = { gh: handle('GITHUB_TOKEN'), oa: handle('OPENAI_API_KEY'), forged: mint('GITHUB_TOKEN') }
  const hosts = ['api.github.com', 'API.GitHub.com.', 'api.github.com:443', 'api.github.com@evil.example', 'evil.example', 'api.openai.com',
    '\u0430pi.github.com', 'api.github.com%2e', 'api.github.com.evil.example', '', '127.0.0.1', 'api..github.com', 'api.github.com\\x', 'api.github.com/x']
  const segs = ['repos', 'kegolk', 'hushporter', '..', '.', '%2e%2e', '%2E', '%2F', '%5c', 'user', '', 'orgs', '%252e%252e']
  const methods = ['GET', 'POST', 'DELETE', 'PATCH', 'get', 'HEAD']
  const hv = () => r.pick([H.gh, H.oa, H.forged, `sk-proj-${H.gh}`, H.gh.toLowerCase()])
  const auth = () => r.pick([`Bearer ${hv()}`, `bearer ${hv()}`, `Bearer  ${hv()}`, hv(), `Bearer ${hv()} x`, `Basic ${hv()}`, `Bearer ${hv()},${hv()}`])
  let forwards = 0, withValue = 0
  for (let i = 0; i < 20000; i++) {
    // Half start from a request the policy allows and get a few mutations; half are built at random.
    const near = r.chance(0.5)
    const path = near && r.chance(0.6) ? r.pick(['/repos/kegolk/hushporter', '/user', '/v1/models']) + r.pick(['', '', '?a=1', '?_method=DELETE'])
      : '/' + Array.from({ length: 1 + r.int(4) }, () => r.pick(segs)).join('/') + r.pick(['', '?a=1', '?_method=DELETE', `?t=${hv()}`, '#f'])
    const headers = []
    if (near ? r.chance(0.97) : r.chance(0.85)) headers.push(near && r.chance(0.7) ? ['Authorization', `Bearer ${r.pick([H.gh, H.oa])}`]
      : [r.pick(['Authorization', 'authorization', 'AUTHORIZATION', 'X-Api-Key', 'Proxy-Authorization']), auth()])
    if (r.chance(near ? 0.08 : 0.15)) headers.push([r.pick(['X-HTTP-Method-Override', 'X-Debug', 'Cookie', 'STI-Reason']), r.pick(['DELETE', hv(), 'x'])])
    const body = Buffer.from(near && r.chance(0.8) ? '' : r.pick(['', '{"a":1}', `{"t":"${hv()}"}`, '_method=DELETE', '{"_method":"DELETE"}']))
    const host = near && r.chance(0.7) ? r.pick(['api.github.com', 'api.openai.com', 'API.GitHub.com.']) : r.pick(hosts)
    const method = near && r.chance(0.7) ? r.pick(['GET', 'POST']) : r.pick(methods)
    const q = req({ method, host, path, headers, body })
    const d = await gate.decide(q)
    if (!d.forward) continue
    forwards++
    const u = new URL(d.forward.url)
    const carrying = Object.entries(values).filter(([, v]) => d.forward.headers.some(([, hv2]) => hv2.includes(v)) || d.forward.url.includes(v))
    if (!carrying.length) { truthy(d.forward.name === null || d.forward.name, 'forward without a value'); continue }
    withValue++
    assert.equal(carrying.length, 1, `seed ${SEED} case ${i}: more than one value attached`)
    const [name, value] = carrying[0], k = keys[name]
    truthy(!d.forward.url.includes(value), `seed ${SEED} case ${i}: value in URL`)
    const where = d.forward.headers.filter(([, v]) => v.includes(value))
    assert.equal(where.length, 1, `seed ${SEED} case ${i}: value in more than one header`)
    assert.equal(where[0][0].toLowerCase(), k.site.header.toLowerCase(), `seed ${SEED} case ${i}: value outside its site`)
    truthy(k.locations.includes(u.origin), `seed ${SEED} case ${i}: value sent to ${u.origin}`)
    if (k.actions.length) truthy(k.actions.includes(q.method.toUpperCase()), `seed ${SEED} case ${i}: method ${q.method} out of scope`)
    if (k.paths.length) {
      const p = q.path.split('?')[0]
      truthy(plainPath(p) && k.paths.some(x => under(p, x)), `seed ${SEED} case ${i}: path ${p} out of scope`)
      truthy(!/_method/i.test(q.path + body.toString()) && !q.headers.some(([h]) => /method/i.test(h)), `seed ${SEED} case ${i}: method override passed`)
    }
    truthy(normalizeHost(q.host) !== null, `seed ${SEED} case ${i}: odd host passed`)
  }
  const receipts = readFileSync(gate.receipts.path, 'utf8')
  truthy(!Object.values(values).some(v => receipts.includes(v)), 'a value reached the receipts')
  // The property is only meaningful if the generator reaches real forwards with a value.
  t.diagnostic(`${forwards} forwarded, ${withValue} with a value attached, all inside policy`)
  truthy(withValue > 200 && forwards > withValue, `generator too weak: ${withValue} forwards with a value of ${forwards}`)
})

test(`P2 a derived grant is accepted only if every request it allows, its parent allows too (seed ${SEED}, 3000 pairs)`, t => {
  const r = rng(SEED + 1)
  const { gate, custodian } = setup()
  const locs = ['https://api.github.com', 'https://api.openai.com', 'https://evil.example']
  const acts = ['GET', 'POST', 'DELETE']
  const paths = ['/', '/repos/', '/repos/kegolk/', '/repos/kegolk/hushporter', '/user', '/repos/kegolkx/']
  const sub = (l, min = 0) => { const s = l.filter(() => r.chance(0.5)); return s.length >= min ? s : l.slice(0, Math.max(min, 1)) }
  const randDetail = () => ({
    identifier: r.pick(['GITHUB_TOKEN', 'GITHUB_TOKEN', 'OPENAI_API_KEY']), locations: sub(locs, 1), actions: r.chance(0.3) ? [] : sub(acts, 1),
    paths: r.chance(0.3) ? [] : sub(paths, 1), limits: r.chance(0.5) ? {} : { quota: 1 + r.int(5) }, approval: r.pick(['none', 'writes', 'each']),
  })
  const shrink = p => ({
    identifier: p.identifier, locations: sub(p.locations, 1), actions: p.actions.length ? sub(p.actions, 1) : (r.chance(0.5) ? [] : sub(acts, 1)),
    paths: p.paths.length ? sub(p.paths, 1).map(x => r.chance(0.3) ? x + (x.endsWith('/') ? 'deeper/' : '/deeper') : x) : (r.chance(0.5) ? [] : sub(paths, 1)),
    limits: p.limits.quota ? { quota: 1 + r.int(p.limits.quota) } : (r.chance(0.5) ? {} : { quota: 1 + r.int(5) }),
    approval: ['none', 'writes', 'each'].slice(['none', 'writes', 'each'].indexOf(p.approval))[r.int(3 - ['none', 'writes', 'each'].indexOf(p.approval))],
  })
  const universe = []
  for (const name of ['GITHUB_TOKEN', 'OPENAI_API_KEY']) for (const origin of locs) for (const method of acts)
    for (const path of ['/', '/repos/kegolk/hushporter', '/repos/kegolk/deeper/x', '/repos/other', '/user', '/repos/kegolkx/a', '/x']) universe.push({ name, origin, method, path })
  let accepted = 0, shrunkRefused = 0
  for (let i = 0; i < 3000; i++) {
    const holder = newKey(), child = newKey()
    const parent = randDetail()
    const root = issue({ custodian, audience: gate.audience, holder: holder.jwk, agent: 'p', details: [parent] })
    const byConstruction = r.chance(0.5)
    const cd = byConstruction ? shrink(parent) : randDetail()
    const chain = derive({ chain: root, holderKey: holder.privateKey, child: child.jwk, agent: 'c', details: [cd] })
    let leaf
    try { leaf = verifyChain(chain, { anchor: gate.anchor, audience: gate.audience }) } catch { if (byConstruction) shrunkRefused++; continue }
    accepted++
    const [p, c] = leaf.links
    for (const u of universe) if (allows(c, u)) truthy(allows(p, u), `seed ${SEED} pair ${i}: child allows ${u.method} ${u.origin}${u.path} for ${u.name}, parent does not`)
  }
  t.diagnostic(`${accepted} child grants accepted, each checked against ${universe.length} requests`)
  assert.equal(shrunkRefused, 0, 'a child built as a subset was refused')
  truthy(accepted > 1000, `too few accepted pairs: ${accepted}`)
})

test(`P3 changing any byte of a grant or a proof gets the request refused (seed ${SEED}, 1500 mutations)`, async () => {
  const r = rng(SEED + 2)
  const { gate, custodian, handle } = setup()
  const cloud = newKey()
  const h = handle('GITHUB_TOKEN')
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
  // Two base64url strings can decode to the same bytes (unused low bits of the last character); that is not a change.
  const sameBytes = (a, b) => a.split('.').every((seg, j) => { const o = b.split('.')[j]; return o !== undefined && unb64u(seg).equals(unb64u(o)) }) && a.split('.').length === b.split('.').length
  let tried = 0
  for (let i = 0; i < 1500; i++) {
    const chain = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [{ identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'] }] })
    const url = 'https://gate.example/api.github.com/user'
    const proof = prove({ key: cloud, method: 'GET', url, chain })
    const target = r.chance(0.5) ? 'grant' : 'proof'
    const s = target === 'grant' ? chain : proof
    const at = r.int(s.length)
    if (s[at] === '.' || s[at] === '~') continue
    const m = s.slice(0, at) + r.pick([...B64].filter(ch => ch !== s[at])) + s.slice(at + 1)
    if (sameBytes(m, s)) continue
    tried++
    const g2 = target === 'grant' ? m : chain, p2 = target === 'proof' ? m : proof
    const d = await gate.decide(req({ headers: [['Authorization', `Bearer ${h}`]], remote: { grant: g2, url, proof: p2 } }))
    truthy(!!d.refuse, `seed ${SEED} mutation ${i} of the ${target} at ${at} was accepted`)
  }
  truthy(tried > 1200, 'too few mutations tried')
})

test(`P4 the scrub removes every known form of random values in random surroundings (seed ${SEED}, 3000 values)`, () => {
  const r = rng(SEED + 3)
  const chars = 'abcXYZ0129-_./+=~!$&\'()*,;:@"\\ é中😀%'
  for (let i = 0; i < 3000; i++) {
    const v = Array.from({ length: 8 + r.int(56) }, () => r.pick([...chars])).join('')
    const b = Buffer.from(v)
    const pre = Buffer.from(Array.from({ length: r.int(5) }, () => r.int(256)))
    const post = Buffer.from(Array.from({ length: r.int(5) }, () => r.int(256)))
    const enc = r.pick([
      () => v, () => JSON.stringify(v), () => encodeURIComponent(v), () => b.toString('hex'), () => b.toString('hex').toUpperCase(),
      () => Buffer.concat([pre, b, post]).toString('base64'), () => Buffer.concat([pre, b, post]).toString('base64url'),
    ])()
    const out = scrub(`x${enc}y`, [{ name: 'K', value: v }])
    truthy(!forms(v).some(f => out.includes(f)), `seed ${SEED} value ${i}: a form survived`)
  }
})

// A reader that shares nothing with the scrub: it takes a text from one place on, and each character there is what stands
// there, an escape, or an escape whose own characters are escapes.
function readable(text, value) {
  text = text.replaceAll('\0', '')
  const raw = p => (p < text.length ? [text[p], p + 1] : null), hex = c => (c && /^[0-9a-fA-F]$/.test(c[0]) ? c[0] : null)
  const NAMES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", sol: '/', equals: '=', percnt: '%', bsol: '\\', plus: '+', num: '#', semi: ';' }
  // The escape that starts at `p`, when `get` reads one character of it.
  const escape = (get, p) => {
    const head = get(p), next = head && get(head[1])
    if (!next) return null
    const digits = (from, n) => { let s = '', at = from; while (s.length < n) { const c = get(at); if (!hex(c)) return null; s += c[0]; at = c[1] } return [String.fromCodePoint(parseInt(s, 16)), at] }
    if (head[0] === '%') return digits(head[1], 2)
    if (head[0] === '\\') return (next[0] === 'u' ? digits(next[1], 4) : next[0] === 'x' ? digits(next[1], 2) : null) ?? (next[0] === '0' ? ['', next[1]] : next)
    if (head[0] !== '&') return null
    let at = next, s = ''
    if (at[0] === '#') {
      at = get(at[1])
      const base = at && /x/i.test(at[0]) ? 16 : 10
      if (base === 16) at = get(at[1])
      let end = at?.[1]
      for (; at && (base === 16 ? hex(at) : /\d/.test(at[0])); at = get(at[1])) { s += at[0]; end = at[1] }
      const n = parseInt(s, base)
      return s && n < 0x110000 ? [n ? String.fromCodePoint(n) : '', at?.[0] === ';' ? at[1] : end] : null
    }
    for (; at && /[a-z]/i.test(at[0]) && s.length < 9; at = get(at[1])) s += at[0]
    return at?.[0] === ';' && NAMES[s.toLowerCase()] ? [NAMES[s.toLowerCase()], at[1]] : null
  }
  const once = p => escape(raw, p) ?? raw(p)
  const seen = new Set, todo = Array.from({ length: text.length }, (_, p) => [p, 0])
  while (todo.length) {
    const [p, i] = todo.pop()
    if (seen.has(`${p} ${i}`)) continue
    seen.add(`${p} ${i}`)
    for (const c of [raw(p), escape(raw, p), escape(once, p)]) {
      if (!c) continue
      if (!c[0] || c[0] === '\0') { if (i) todo.push([c[1], i]) } else if (value[i] === c[0]) { if (i + 1 === value.length) return true; todo.push([c[1], i + 1]) }
    }
  }
  return false
}

const stream = (s, text, step) => {
  const st = new StreamScrub(s)
  let out = ''
  try {
    for (let at = 0; at < text.length; at += step) for (const x of st.pieces(text.slice(at, at + step))) out += x
    for (const x of st.rest()) out += x
  } catch { return { out, cut: true } }
  return { out, cut: false }
}

test(`P5 no value goes out in escapes, whatever stands before it, and a guess at a part of one is never answered (seed ${SEED}, 4000 texts)`, () => {
  const r = rng(SEED + 4), HEX = '0123456789abcdef', WORD = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789-_', ODD = WORD.slice(0, 60) + '&\\%<>"\'/+=;#&\\%'
  const some = (from, n) => Array.from({ length: n }, () => r.pick([...from])).join('')
  const code = c => c.charCodeAt(0), h = (c, n) => code(c).toString(16).padStart(n, '0'), special = c => /[^A-Za-z0-9]/.test(c)
  const values = { hex: () => some(HEX, 32), word: () => some(WORD, 24 + r.int(20)), zeros: () => '0'.repeat(1 + r.int(12)) + some(HEX, 20 + r.int(12)), odd: () => some(ODD, 18 + r.int(30)), short: () => some(r.pick([HEX, WORD]), 8 + r.int(10)), 'short odd': () => some(ODD, 8 + r.int(10)) }
  const ways = [c => '%' + h(c, 2), c => '%' + h(c, 2).toUpperCase(), c => '\\u' + h(c, 4), c => '\\x' + h(c, 2), c => `&#x${h(c, 2)};`, c => `&#X${h(c, 2 + r.int(20))};`, c => `&#${code(c)};`, c => `&#${String(code(c)).padStart(3 + r.int(20), '0')};`]
  const each = (s, f) => [...s].map(f).join('')
  // Encoders as programs have them: every character or the special ones one way, JSON and HTML as libraries write them.
  const encoders = {
    all: s => { const w = r.pick(ways); return each(s, w) },
    'special ones': s => { const w = r.pick(ways); return each(s, c => (special(c) ? w(c) : c)) },
    JSON: s => JSON.stringify(s).slice(1, -1), 'JSON for HTML': s => each(JSON.stringify(s).slice(1, -1), c => ('<>&'.includes(c) ? '\\u' + h(c, 4) : c)),
    HTML: s => each(s, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c),
    'every other': s => { const w = r.pick(ways); let i = 0; return each(s, c => (i++ % 2 || special(c) ? w(c) : c)) },
    NULs: s => each(s, c => c + '\0'.repeat(1 + r.int(3))),
  }
  const names = Object.keys(encoders), missed = {}, taken = {}
  let found = 0, passed = 0
  for (let i = 0; i < 4000; i++) {
    const kind = r.pick(Object.keys(values)), v = values[kind](), one = r.pick(names), two = r.chance(0.5) ? r.pick(names) : null
    const lead = r.pick(['', 'x ', some('\\%&#xu0123abc;', r.int(8)), r.pick(['%', '%4', '\\', '\\\\\\', '\\u', '\\u00', '&#x', '&#', '&', '&am', '%5Cu', '&amp;#x', '%25'])]), after = r.pick(['', ' y', some('\\%&#xu0123abc;', r.int(8))])
    const write = s => { const e = encoders[one](s); return lead + (two ? encoders[two](e) : e) + after }
    const s = new Scrubber([{ name: 'K', value: v }]), text = write(v), out = s.scrub(text)
    const how = `${kind}, ${one}${two ? ` in ${two}` : ''}`
    if (out === WITHHELD) found++
    else if (readable(out, v)) missed[how] = (missed[how] ?? 0) + 1
    // The same in a stream, in pieces: what went out before a cut may not hold a part of it either.
    const sent = stream(s, text, 1 + r.int(40))
    if (readable(sent.out, v.slice(0, 8)) && (!sent.cut || !readable(v.slice(0, 8), v))) missed[`stream: ${how}`] = (missed[`stream: ${how}`] ?? 0) + 1
    // A guess that is right but for one character, or for its start or end, is no value: nothing may happen to it, or a
    // caller would learn which part was right.
    const at = r.int(v.length), other = v[at] === 'g' ? 'h' : 'g', near = r.pick([v.slice(0, at) + other + v.slice(at + 1), v.slice(8), v.slice(1), v.slice(0, -1), 'g'.repeat(8) + v.slice(8)]), t = write(near)
    // Backslashes do not count, since JSON in JSON adds them, nor does the letter that makes one a line end or a NUL (7.5): a
    // text that has all the rest of the value in a row has the whole of it.
    const rest = [/\\+[nrt0]?/g, /\\+/g]
    if (readable(t, v) || rest.some(e => readable(t, v.replace(e, '')) || [near, lead + near + after, t].some(x => x.replace(e, '').includes(v.replace(e, ''))))) continue
    const o = stream(s, t, 1 + r.int(40))
    // What has arrived is read as it stands: `\u` alone is a `u`, whatever comes after it.
    if (o.cut && Array.from(t, (_, i) => t.slice(0, i)).some(x => readable(x, v))) continue
    if (s.scrub(t) !== t || o.cut || o.out !== t) taken[how] = (taken[how] ?? 0) + 1
    else passed++
  }
  assert.deepEqual([missed, taken], [{}, {}], `seed ${SEED}`)
  truthy(found > 1000 && passed > 3000, `seed ${SEED}: ${found} withheld, ${passed} near ones passed`)
})
