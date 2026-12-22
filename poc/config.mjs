// Builds a swap point from a conformance harness config (Stand-in section 11.1). Shared by the HTTP binding
// (standin-gate.mjs) and the MCP binding (mcp.mjs). The config holds test values only, never a real key.
import { readFileSync } from 'node:fs'
import { Gate } from './gate.mjs'
import { strictJSON } from './jose.mjs'
import { Receipts } from './receipts.mjs'
import { tokenPost, realDial, localNames } from './server.mjs'

// Real egress (section 7.7). With no harness upstream the swap point reaches the real hosts with fetch, which checks
// each certificate for its host against Node's built-in roots and takes no proxy. These variables would add a root,
// turn the check off, send the connection through a proxy or change a TLS setting, so the start stops while any is
// set. SSL_CERT_FILE and SSL_CERT_DIR stop the Go swap point too.
export const EGRESS_ENV = ['NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_USE_ENV_PROXY', 'NODE_USE_SYSTEM_CA', 'OPENSSL_CONF', 'SSL_CERT_FILE', 'SSL_CERT_DIR']
// A flag on Node's own command line can do the same (--tls-min-v1.0, --tls-keylog, --use-openssl-ca, --openssl-config)
// or load code before the swap point's (--import, --require), so real egress starts with none at all. The Go swap
// point's equivalent is its build's GODEBUG defaults.
export function egressReady(env = process.env, argv = process.execArgv, version = process.versions.node) {
  const set = EGRESS_ENV.find(v => Object.hasOwn(env, v))
  if (set) throw new Error(`${set} is set: a swap point that reaches real hosts takes no trust root or TLS setting from its environment (section 7.7)`)
  if (argv.length) throw new Error(`Node was started with ${String(argv[0]).split('=')[0]}: a swap point that reaches real hosts starts with no Node flag (section 7.7)`)
  // CVE-2026-143945: a crafted JSON text corrupts the memory of the process that holds the values.
  const [major, minor] = version.split('.').map(Number)
  if (version.includes('-') || major === 26 && (minor < 15 || version === '26.15.0')) throw new Error(`Node ${version} is a pre-release or has a fault in JSON.parse that can run code (CVE-2026-143945): use Node 22, 24, or 26.15.1 and newer (section 7.7)`)
}

export function fromConfig(path, env = process.env, argv = process.execArgv) {
  const cfg = strictJSON(readFileSync(path))
  if (cfg.standin_harness !== 1) throw new Error('not an Stand-in harness config')
  if (!cfg.upstream) egressReady(env, argv)
  let offset = 0   // seconds the harness moved the clock
  const clock = () => new Date(Date.now() + offset * 1000)

  // The approver is the harness: it gets the card and answers. Anything but a 200 with a JSON object is no answer. Read
  // as JSON.parse reads it: fetch's own json() takes away a byte order mark, which JSON does not have.
  const approver = cfg.approver?.url ? async card => {
    try {
      const r = await fetch(cfg.approver.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(card), signal: AbortSignal.timeout(10_000) })
      const a = r.status === 200 ? JSON.parse(Buffer.from(await r.arrayBuffer()).toString('utf8')) : null
      return a !== null && typeof a === 'object' && !Array.isArray(a) ? a : null
    } catch { return null }
  } : null

  // A relay syncs every receipt to disk (section 9). `head`: what the custodian kept of the log, checked at start.
  const receipts = Receipts.open(cfg.receipts, { sync: !!cfg.relay })
  // Every origin goes to the harness upstream at `{upstream}/{host}`, token endpoints included.
  const upstream = cfg.upstream?.replace(/\/$/, '')
  const dial = upstream ? origin => `${upstream}/${new URL(origin).host}` : realDial
  const gate = new Gate({
    audience: cfg.audience, publicURL: cfg.public_url ?? cfg.audience, keys: cfg.keys, anchor: cfg.custodian ?? null,
    approver, approverKeys: cfg.approver?.device_keys ?? [], handleTTL: cfg.handle_ttl ?? 0, receipts, clock, post: tokenPost(dial),
    ...(cfg.max_body != null ? { maxBody: cfg.max_body } : {}),
  })
  if (cfg.relay && cfg.local_names !== undefined) throw new Error('local_names is for a local swap point')
  return { cfg, gate, receipts, dial, names: localNames(cfg.local_names), setNow: now => { offset = now - Date.now() / 1000 }, clock }
}
