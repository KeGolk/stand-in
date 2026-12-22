#!/usr/bin/env node
// The reference swap point as a program, for the conformance harness (Stand-in section 11.1):
//   node standin-gate.mjs --config FILE
// FILE is the harness config. It holds test values only, never a real key. Prints one line, the address it listens
// on, and nothing else: no value, no handle.
import { exportReceipts } from './receipts.mjs'
import { fromConfig } from './config.mjs'
import { serve, realDial } from './server.mjs'

const at = process.argv.indexOf('--config')
if (at < 0) { console.error('usage: standin-gate.mjs --config FILE'); process.exit(2) }

let built
try { built = fromConfig(process.argv[at + 1]) } catch (e) { console.error(`stand-in: refusing to start: ${e.message}`); process.exit(2) }
const { cfg, gate, receipts, setNow, clock, names } = built

const json = (send, status, o) => send(status, { 'content-type': 'application/json' }, JSON.stringify(o))
function control(req, body, send) {
  let q = {}
  try { q = body.length ? JSON.parse(body.toString('utf8')) : {} } catch { return json(send, 400, { error: 'bad json' }) }
  switch (req.url) {
    case '/.sti-test/clock': setNow(q.now); return json(send, 200, { now: q.now })
    case '/.sti-test/rotate': gate.rotate(q.name); return json(send, 200, { rotated: q.name })
    case '/.sti-test/receipts-head': return json(send, 200, receipts.head())
    case '/.sti-test/export': {
      const e = exportReceipts({ path: receipts.path, from: q.from, to: q.to, signer: gate.receiptSigner, issuer: gate.audience, now: clock().getTime() / 1000 })
      return json(send, 200, e)
    }
    default: return json(send, 404, { error: 'unknown control' })
  }
}

// No upstream: the real hosts (section 7.7).
const upstream = cfg.upstream?.replace(/\/$/, '')
const server = await serve(gate, { dial: upstream ? origin => `${upstream}/${new URL(origin).host}` : realDial, relay: !!cfg.relay, control: cfg.test_control ? control : null, port: cfg.listen?.port ?? 0, names })
console.log(`listening http://127.0.0.1:${server.address().port}`)
