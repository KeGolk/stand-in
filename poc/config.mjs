// Builds a swap point from a conformance harness config (Stand-in section 11.1). Shared by the HTTP binding
// (standin-gate.mjs) and the MCP binding (mcp.mjs). The config holds test values only, never a real key.
import { readFileSync } from 'node:fs'
import { Gate } from './gate.mjs'
import { Receipts } from './receipts.mjs'
import { tokenPost } from './server.mjs'

export function fromConfig(path) {
  const cfg = JSON.parse(readFileSync(path, 'utf8'))
  if (cfg.standin_harness !== 1) throw new Error('not an Stand-in harness config')
  let offset = 0   // seconds the harness moved the clock
  const clock = () => new Date(Date.now() + offset * 1000)

  // The approver is the harness: it gets the card and answers. Anything but a 200 with JSON is a timeout.
  const approver = cfg.approver?.url ? async card => {
    try {
      const r = await fetch(cfg.approver.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(card), signal: AbortSignal.timeout(10_000) })
      return r.status === 200 ? await r.json() : { decision: 'timeout' }
    } catch { return { decision: 'timeout' } }
  } : null

  // A relay syncs every receipt to disk (section 9). `head`: what the custodian kept of the log, checked at start.
  const receipts = new Receipts(cfg.receipts.path, { key: cfg.receipts.key_hex ? Buffer.from(cfg.receipts.key_hex, 'hex') : null, head: cfg.receipts.head ?? null, sync: !!cfg.relay })
  // Every origin goes to the harness upstream at `{upstream}/{host}`, token endpoints included.
  const upstream = cfg.upstream?.replace(/\/$/, '')
  const dial = upstream ? origin => `${upstream}/${new URL(origin).host}` : o => o
  const gate = new Gate({
    audience: cfg.audience, publicURL: cfg.public_url ?? cfg.audience, keys: cfg.keys, anchor: cfg.custodian ?? null,
    approver, approverKeys: cfg.approver?.device_keys ?? [], handleTTL: cfg.handle_ttl ?? 0, receipts, clock, post: tokenPost(dial),
  })
  return { cfg, gate, receipts, dial, setNow: now => { offset = now - Date.now() / 1000 }, clock }
}
