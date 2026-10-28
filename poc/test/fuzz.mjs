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
import { scrub, forms } from '../scrub.mjs'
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
