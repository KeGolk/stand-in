#!/usr/bin/env node
// The reference swap point as a program, for the conformance harness (ASU section 11.1):
//   node asu-gate.mjs --config FILE
// FILE is the harness config. It holds test values only, never a real key. Prints one line, the address it listens
// on, and nothing else: no value, no handle.
import { readFileSync } from 'node:fs'
import { Gate } from './gate.mjs'
import { Receipts, exportReceipts } from './receipts.mjs'
import { serve } from './server.mjs'

const at = process.argv.indexOf('--config')
if (at < 0) { console.error('usage: asu-gate.mjs --config FILE'); process.exit(2) }
const cfg = JSON.parse(readFileSync(process.argv[at + 1], 'utf8'))
if (cfg.asu_harness !== 1) { console.error('not an ASU harness config'); process.exit(2) }

let offset = 0   // seconds the harness moved the clock
const clock = () => new Date(Date.now() + offset * 1000)

// The approver is the harness: it gets the card and answers. Anything but a 200 with JSON is a timeout.
const approver = cfg.approver?.url ? async card => {
  try {
    const r = await fetch(cfg.approver.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(card), signal: AbortSignal.timeout(10_000) })
    return r.status === 200 ? await r.json() : { decision: 'timeout' }
  } catch { return { decision: 'timeout' } }
} : null

const receipts = new Receipts(cfg.receipts.path, { key: cfg.receipts.key_hex ? Buffer.from(cfg.receipts.key_hex, 'hex') : null })
const gate = new Gate({
  audience: cfg.audience, publicURL: cfg.public_url ?? cfg.audience, keys: cfg.keys, anchor: cfg.custodian ?? null,
  approver, approverKeys: cfg.approver?.device_keys ?? [], handleTTL: cfg.handle_ttl ?? 0, receipts, clock,
})

const json = (send, status, o) => send(status, { 'content-type': 'application/json' }, JSON.stringify(o))
function control(req, body, send) {
  let q = {}
  try { q = body.length ? JSON.parse(body.toString('utf8')) : {} } catch { return json(send, 400, { error: 'bad json' }) }
  switch (req.url) {
    case '/.asu-test/clock': offset = q.now - Date.now() / 1000; return json(send, 200, { now: q.now })
    case '/.asu-test/rotate': gate.rotate(q.name); return json(send, 200, { rotated: q.name })
    case '/.asu-test/receipts-head': return json(send, 200, receipts.head())
    case '/.asu-test/export': {
      const e = exportReceipts({ path: receipts.path, from: q.from, to: q.to, signer: gate.receiptSigner, issuer: gate.audience, now: clock().getTime() / 1000 })
      return json(send, 200, e)
    }
    default: return json(send, 404, { error: 'unknown control' })
  }
}

const upstream = cfg.upstream.replace(/\/$/, '')
const server = await serve(gate, { dial: origin => `${upstream}/${new URL(origin).host}`, relay: !!cfg.relay, control: cfg.test_control ? control : null, port: cfg.listen?.port ?? 0 })
console.log(`listening http://127.0.0.1:${server.address().port}`)
