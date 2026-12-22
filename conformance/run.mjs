#!/usr/bin/env node
// Runs the Stand-in conformance cases against an implementation:
//   node run.mjs                                   the Node reference in ../poc
//   node run.mjs -- ./my-gate --config {config}    any other; "{config}" becomes the config path
//   node run.mjs --only C1,C9 -- ...               some cases
// Starts three instances (A: local with test control; B: local with device keys and a 600 s handle TTL; C: a relay),
// a recording upstream and an approver. Ends with a leak check over everything the agent saw, the receipts and the
// IUT's own output. Prints case ids, pass or fail and reasons; never a value. Exit code 0 only if every case passes.
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import { newKey } from '../poc/jose.mjs'
import { Upstream, Approver, launch, scratch, leaks, plant } from './harness.mjs'
import { cases, keysA, Failed, FEATURES } from './cases.mjs'
import { request } from 'node:http'

const here = dirname(fileURLToPath(import.meta.url))
const argv = process.argv.slice(2)
const dash = argv.indexOf('--')
const command = dash >= 0 ? argv.slice(dash + 1) : ['node', join(here, '..', 'poc', 'standin-gate.mjs'), '--config', '{config}']
const only = argv.includes('--only') ? new Set(argv[argv.indexOf('--only') + 1].split(',')) : null

const work = scratch()
const up = await new Upstream().start()
const approver = await new Approver().start()
const custodian = { id: 'https://custodian.example', ...newKey() }
const device = newKey()
const views = [], seenIn = []   // what the agent saw, and in which case
let running = 'the start'
const see = v => { views.push(v); seenIn.push(running) }

// As fetch, with the Host a consumer of a relay sends: the one of the relay's public URL (fetch always sends the address
// it connects to).
const fetchAs = (host, url, { method, headers, body, signal }) => new Promise((resolve, reject) => {
  const q = request(url, { method, headers: { ...headers, host }, signal }, r => {
    const out = new Headers()
    for (let i = 0; i < r.rawHeaders.length; i += 2) out.append(r.rawHeaders[i], r.rawHeaders[i + 1])
    resolve({ status: r.statusCode, headers: out, body: r })
  })
  q.on('error', reject)
  q.end(body)
})

async function instance(name, { keys, relay = false, deviceKeys = [], handleTTL = 0, edit = c => c } = {}, again = null) {
  // `again`: the config of an instance that stopped, to start it once more on the same receipt log (C30).
  const config = again ?? {
    standin_harness: 1, audience: `https://${name.toLowerCase()}.gate.example`, relay, test_control: true, upstream: up.url,
    custodian: { id: custodian.id, jwk: custodian.jwk },
    approver: { url: approver.url, device_keys: deviceKeys },
    receipts: { path: join(work.dir, `receipts-${name}-${randomBytes(3).toString('hex')}.jsonl`), key_hex: randomBytes(32).toString('hex') },
    handle_ttl: handleTTL, keys,
  }
  config.public_url = config.audience
  const proc = await launch(command, edit(config), work.dir)
  const inst = {
    name, config, url: proc.url, audience: config.audience, publicURL: config.public_url, stop: proc.stop,
    async call(method, path, { headers = {}, body, quiet = false, timeout } = {}) {
      let r
      try { r = await (relay || again?.relay ? fetchAs.bind(null, new URL(config.public_url).host) : fetch)(proc.url + path, { method, headers, body: ['GET', 'HEAD'].includes(method) ? undefined : body, redirect: 'manual', signal: timeout ? AbortSignal.timeout(timeout) : undefined }) } catch { return { status: 0, headers: new Headers(), text: '', view: '', cut: true } }
      // Read as it comes: of an answer that is cut, what came before the cut is what the agent has.
      let cut = false
      const got = []
      try { for await (const c of r.body ?? []) got.push(c) } catch { cut = true }
      const bytes = Buffer.concat(got), text = new TextDecoder().decode(bytes)
      const view = `${r.status}\n${[...r.headers].map(([h, v]) => `${h}: ${v}`).join('\n')}\n\n${text}`
      if (!quiet || views.length < 5000) see(view)
      return { status: r.status, headers: r.headers, text, bytes, view, cut, refusal: r.headers.get('sti-refusal') ?? undefined }
    },
    async manifest() { const r = await fetch(proc.url + '/.well-known/stand-in'); const t = await r.text(); see(t); return JSON.parse(t) },
    async handle(n) { if (name === 'A' && dropped.has(n)) throw new Failed(`the IUT would not start with ${n}, so this case cannot run (${dropped.get(n)})`); return (await inst.manifest()).keys.find(k => k.name === n)?.handle },
    async control(what, body = {}) { const r = await fetch(`${proc.url}/.sti-test/${what}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); if (r.status !== 200) throw new Failed(`control ${what} answered ${r.status}`); return r.json() },
    async statement(jws) { const r = await fetch(`${proc.url}/.well-known/stand-in/statements`, { method: 'POST', body: jws }); see(await r.text()); return { status: r.status, refusal: r.headers.get('sti-refusal') ?? undefined } },
  }
  return inst
}

const values = {}
// Started without a feature's keys when it will not start with them (cases.mjs FEATURES): each feature is tried on
// its own beside the keys every implementation has, after a start with them all fails.
const dropped = new Map()
let A
const allA = keysA()
try { A = await instance('A', { keys: allA }) } catch {
  const featureKeys = new Set(FEATURES.flatMap(([, ks]) => ks)), base = allA.filter(k => !featureKeys.has(k.name))
  for (const [what, ks] of FEATURES) {
    try { (await instance('P', { keys: [...base, ...allA.filter(k => ks.includes(k.name))] })).stop() } catch { for (const k of ks) dropped.set(k, what) }
  }
  A = await instance('A', { keys: allA.filter(k => !dropped.has(k.name)) })
}
if (dropped.size) console.log(`the IUT would not start with every key; started without the keys for ${[...new Set(dropped.values())].join('; ')}\n`)
for (const k of A.config.keys) values[k.name] = k.value
const plainB = { name: 'PLAIN_KEY', value: plant(), locations: ['https://plain.example.com'] }
const eachB = { name: 'EACH_KEY', value: plant(), locations: ['https://each.example.com'], approval: 'each' }
const B = await instance('B', { keys: [plainB, eachB], deviceKeys: [device.jwk], handleTTL: 600 })
const plainC = { name: 'PLAIN_KEY', value: plant(), locations: ['https://plain.example.com'] }
const C = await instance('C', { keys: [plainC], relay: true })
const allValues = [...Object.values(values), plainB.value, eachB.value, plainC.value]

// Whether the IUT starts at all with these keys (C21): it must refuse a policy it does not fully understand.
// `edit` takes the whole config and gives back what the IUT gets instead: another object, or the text of the file.
async function starts(keys, edit) {
  for (const k of keys) allValues.push(k.value)
  try { const i = await instance('D', { keys, edit }); i.stop(); return true } catch (e) { ctx.said = e.log ?? ''; return false }
}
// A fresh instance for one case, and the same one started again after it stopped; null if it will not start.
async function fresh(name, opts) { for (const k of opts.keys) allValues.push(k.value); return instance(name, opts) }
async function again(inst, receipts = {}) {
  inst.stop()
  await new Promise(r => setTimeout(r, 100))
  // Why the last start failed (a timeout or an exit code, never the IUT's output), for a case to report.
  try { return await instance(inst.name, {}, { ...inst.config, receipts: { ...inst.config.receipts, ...receipts } }) } catch (e) { ctx.againError = e.message; return null }
}
const ctx = { A, B, C, up, approver, custodian, device, values, starts, fresh, again }
const list = cases(ctx)
// Receipts and the manifest are judged last, after every other case has written to them.
list.sort((a, b) => (['C12', 'C13'].includes(a[0]) ? 1 : 0) - (['C12', 'C13'].includes(b[0]) ? 1 : 0))
let pass = 0, fail = 0
// STI_FAIL_FAST=1 (the mutant selftest) stops at the first failed case: one is enough to judge the copy, and the
// rest of the suite would only cost time. The leak check below still runs.
const failFast = process.env.STI_FAIL_FAST === '1'
for (const [id, title, fn] of list) {
  if (only && !only.has(id)) continue
  if (failFast && fail) break
  running = id
  try { await fn(); pass++; console.log(`ok      ${id.padEnd(5)} ${title}`) }
  catch (e) { fail++; console.log(`not ok  ${id.padEnd(5)} ${title}\n        ${e instanceof Failed ? e.message : 'error: ' + String(e.message).slice(0, 200)}`) }
}

for (const i of [A, B, C]) i.stop()
await new Promise(r => setTimeout(r, 200))
up.stop(); approver.stop()

// The leak check: every planted value, in every form, over what the agent saw, every receipts file and the IUT's
// own output. The upstream is the positive control: it must have received the values, or the check proves nothing.
// Tokens the upstream minted for minted sites are secrets too (section 5.2).
allValues.push(...up.issued.map(x => x.token))
const agentLeak = [...new Set(seenIn.filter((_, i) => leaks(views[i], allValues)))]
const fileLeaks = work.files().filter(f => !f.includes('config-') || f.endsWith('.log')).filter(f => leaks(work.read(f).toString('latin1'), allValues))
const control = [...up.headersSeen, ...up.seen.map(r => r.headers)].some(hs => hs.some(h => h.includes(values.GITHUB_TOKEN)))
console.log(`\nleak check: agent views ${views.length}, hits ${agentLeak.length ? `FOUND in ${agentLeak.join(', ')}` : 0}; receipts and IUT output ${work.files().length - 3} files, hits ${fileLeaks.length}; positive control ${control ? 'found' : 'MISSING'}`)
await work.remove()
const ok = fail === 0 && !agentLeak.length && fileLeaks.length === 0 && control && dropped.size === 0
console.log(`${pass} passed, ${fail} failed; ${ok ? 'CONFORMS' : 'DOES NOT CONFORM'}`)
process.exit(ok ? 0 : 1)
