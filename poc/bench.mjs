// Benchmarks for the reference swap point: `node bench.mjs` (about a minute). Prints medians and tails only, never
// a value. These are the protocol's costs in Node; the Swift gate's own numbers come from the Mac.
import { createServer } from 'node:http'
import { cpus } from 'node:os'
import { join } from 'node:path'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { randomBytes } from 'node:crypto'
import { Gate } from './gate.mjs'
import { Receipts } from './receipts.mjs'
import { issue, derive } from './grant.mjs'
import { prove } from './dpop.mjs'
import { newKey } from './jose.mjs'
import { Scrubber, forms, cutFields } from './scrub.mjs'
import { serve } from './server.mjs'

const plant = () => 'pv_' + randomBytes(24).toString('base64url')
const ns = () => process.hrtime.bigint()
const fmt = n => n >= 1000 ? `${(n / 1000).toFixed(1)} ms` : `${n.toFixed(1)} us`
function stats(samples) {
  const s = [...samples].sort((a, b) => a - b), q = p => s[Math.min(s.length - 1, Math.floor(p * s.length))]
  return { p50: q(0.5), p99: q(0.99), n: s.length }
}
async function time(label, n, fn) {
  for (let i = 0; i < Math.min(500, n); i++) await fn(i)   // warm up
  const out = []
  for (let i = 0; i < n; i++) { const t = ns(); await fn(i); out.push(Number(ns() - t) / 1000) }
  const st = stats(out)
  console.log(`${label.padEnd(52)} p50 ${fmt(st.p50).padStart(9)}   p99 ${fmt(st.p99).padStart(9)}   (${st.n} runs)`)
  return st
}

console.log(`node ${process.version}, ${cpus()[0].model}, ${cpus().length} cores\n`)
const custodian = { id: 'https://custodian.example', ...newKey() }
const gate = new Gate({
  audience: 'https://gate.example', anchor: { id: custodian.id, jwk: custodian.jwk },
  receipts: new Receipts(join(mkdtempSync(join(tmpdir(), 'standin-bench-')), 'r.jsonl')),
  keys: [{ name: 'GITHUB_TOKEN', value: plant(), locations: ['https://api.github.com'], actions: ['GET'], paths: ['/repos/'] },
    { name: 'CF_PARENT', value: plant(), locations: ['https://api.cloudflare.com'], deny_paths: ['/client/v4/user/tokens', '/client/v4/accounts/*/tokens'], withhold_fields: ['value'] },
    { name: 'AWS_S3', value: plant(), locations: ['https://s3.eu-central-1.amazonaws.com'], site: { sigv4: { access_key_id: 'AKIDBENCH000000001', region: 'eu-central-1', service: 's3' } } },
    ...Array.from({ length: 8 }, (_, i) => ({ name: `KEY_${i}`, value: plant(), locations: [`https://api${i}.example.com`] }))],
})
const h = gate.manifest().keys.find(k => k.name === 'GITHUB_TOKEN').handle
const base = { method: 'GET', host: 'api.github.com', path: '/repos/kegolk/hushporter', body: Buffer.alloc(0) }

console.log('Decisions (receipt written to disk each time)')
await time('local, allowed, 10 keys loaded', 20000, async () => {
  const d = await gate.decide({ ...base, headers: [['Authorization', `Bearer ${h}`], ['Accept', 'application/json']] })
  if (!d.forward) throw new Error(`benchmark request refused: ${d.refuse.code}`)
})
await time('local, refused (host not bound)', 20000, () => gate.decide({ ...base, host: 'evil.example', headers: [['Authorization', `Bearer ${h}`]] }))
const hk = n => gate.manifest().keys.find(k => k.name === n).handle
const cfh = hk('CF_PARENT'), s3h = hk('AWS_S3')
await time('local, allowed, key with 2 deny paths', 20000, async () => {
  const d = await gate.decide({ method: 'GET', host: 'api.cloudflare.com', path: '/client/v4/accounts/0123abcd/workers/scripts', body: Buffer.alloc(0), headers: [['Authorization', `Bearer ${cfh}`]] })
  if (!d.forward) throw new Error(`benchmark request refused: ${d.refuse.code}`)
})
const s3auth = `AWS4-HMAC-SHA256 Credential=${s3h}/20261029/eu-central-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=${'0'.repeat(64)}`
const s3body = randomBytes(4096)
await time('local, allowed, SigV4 signed again, 4 KB PUT', 20000, async () => {
  const d = await gate.decide({ method: 'PUT', host: 's3.eu-central-1.amazonaws.com', path: '/my-bucket/a/b.txt', body: s3body, headers: [['Authorization', s3auth], ['Content-Type', 'text/plain'], ['X-Amz-Date', '20261029T083000Z']] })
  if (!d.forward) throw new Error(`benchmark request refused: ${d.refuse.code}`)
})

const GH = { identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'], actions: ['GET'], paths: ['/repos/kegolk/'] }
const keys = Array.from({ length: 4 }, newKey)
let chain = issue({ custodian, audience: gate.audience, holder: keys[0].jwk, agent: 'a0', details: [GH], maxDepth: 3 })
const chains = [chain]
for (let i = 1; i < 4; i++) { chain = derive({ chain, holderKey: keys[i - 1].privateKey, child: keys[i].jwk, agent: `a${i}`, details: [GH] }); chains.push(chain) }
const url = 'https://gate.example/api.github.com/repos/kegolk/hushporter'
for (const depth of [0, 3]) {
  const proofs = Array.from({ length: 3500 }, () => prove({ key: keys[depth], method: 'GET', url, chain: chains[depth] }))
  let next = 0   // every proof is single use, so each run takes a fresh one
  await time(`remote, ${depth + 1} link${depth ? 's' : ''}, chain seen before (cached)`, 3000, async () => {
    const d = await gate.decide({ ...base, headers: [['Authorization', `Bearer ${h}`]], remote: { grant: chains[depth], proof: proofs[next++] } })
    if (!d.forward) throw new Error(`benchmark request refused: ${d.refuse.code}`)
  })
  // First sight of a chain: every link's signature is checked. Fresh chains are built outside the timing.
  const fresh = Array.from({ length: 1300 }, () => {
    let c = issue({ custodian, audience: gate.audience, holder: keys[0].jwk, agent: 'a0', details: [GH], maxDepth: 3 })
    for (let i = 1; i <= depth; i++) c = derive({ chain: c, holderKey: keys[i - 1].privateKey, child: keys[i].jwk, agent: `a${i}`, details: [GH] })
    return [c, prove({ key: keys[depth], method: 'GET', url, chain: c })]
  })
  let f = 0
  await time(`remote, ${depth + 1} link${depth ? 's' : ''}, new chain (every signature checked)`, 800, async () => {
    const [c, proof] = fresh[f++]
    const d = await gate.decide({ ...base, headers: [['Authorization', `Bearer ${h}`]], remote: { grant: c, proof } })
    if (!d.forward) throw new Error(`benchmark request refused: ${d.refuse.code}`)
  })
}
await time('consumer side: make one DPoP proof', 5000, () => prove({ key: keys[0], method: 'GET', url, chain: chains[0] }))

// The 0.1 scrub, one split and join per form of every key, kept here to compare against.
function sequential(text, secrets) {
  let s = text
  for (const { name, value } of secrets) for (const f of forms(value)) s = s.split(f).join(`[secret ${name}]`)
  return s
}
console.log('\nResponse scrub: one pass for all keys plus the decoded-view check, against one pass per form (0.1)')
for (const nKeys of [1, 10, 50]) {
  const secrets = Array.from({ length: nKeys }, (_, i) => ({ name: `K${i}`, value: plant() }))
  const s = new Scrubber(secrets)
  for (const size of [1024, 65536, 1048576]) {
    // Plain base64 and JSON full of backslashes and entities, the worst case for the decoded view.
    const text = randomBytes(size * 0.75).toString('base64').slice(0, size)
    const json = JSON.stringify(Array.from({ length: size / 64 }, (_, i) => ({ i, h: '&amp;\\u0041%41' }))).slice(0, size)
    const label = `${nKeys} key${nKeys > 1 ? 's' : ''}, ${size >= 1048576 ? '1 MB' : size / 1024 + ' KB'}`
    const n = size >= 1048576 ? 30 : 300
    const a = await time(`${label}, base64 text`, n, () => s.scrub(text))
    const b = await time(`${label}, escaped JSON`, n, () => s.scrub(json))
    const c = await time(`${label}, base64 text, 0.1 sequential`, n, () => sequential(text, secrets))
    console.log(`${''.padEnd(52)} = ${(size / 1048576 / (a.p50 / 1e6)).toFixed(0)} / ${(size / 1048576 / (b.p50 / 1e6)).toFixed(0)} / ${(size / 1048576 / (c.p50 / 1e6)).toFixed(0)} MB/s`)
  }
}

console.log('\nWithheld fields (withhold_fields), buffered cut, 1 MB of JSON objects with one field named')
{
  const json = JSON.stringify(Array.from({ length: 1048576 / 80 }, (_, i) => ({ id: `tok_${i}`, name: 'deploy', value: plant(), status: 'active' }))).slice(0, 1048576)
  const f = await time('1 MB, every object has the field', 30, () => cutFields(json, ['value']))
  const none = json.replaceAll('"value"', '"vaxue"')
  const g = await time('1 MB, no object has it', 30, () => cutFields(none, ['value']))
  console.log(`${''.padEnd(52)} = ${(1 / (f.p50 / 1e6)).toFixed(0)} / ${(1 / (g.p50 / 1e6)).toFixed(0)} MB/s`)
}

console.log('\nEnd to end over loopback (fetch default, keep-alive on), 2000 sequential GETs, 2 KB JSON responses')
const payload = JSON.stringify({ items: Array.from({ length: 40 }, (_, i) => ({ id: i, name: `repo-${i}`, private: true })) })
const upstream = createServer((q, s) => { s.writeHead(200, { 'content-type': 'application/json' }); s.end(payload) })
await new Promise(r => upstream.listen(0, '127.0.0.1', r))
const up = `http://127.0.0.1:${upstream.address().port}`
const server = await serve(gate, { dial: () => up })
const gw = `http://127.0.0.1:${server.address().port}`
const direct = await time('direct to the upstream', 2000, async () => { await (await fetch(`${up}/repos/kegolk/hushporter`)).text() })
const via = await time('through the swap point', 2000, async () => { await (await fetch(`${gw}/api.github.com/repos/kegolk/hushporter`, { headers: { authorization: `Bearer ${h}` } })).text() })
console.log(`${'added by the swap point'.padEnd(52)} p50 ${fmt(via.p50 - direct.p50).padStart(9)}`)
server.close(); upstream.close()
