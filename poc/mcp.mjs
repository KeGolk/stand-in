#!/usr/bin/env node
// The MCP binding (Stand-in section 7.3): a stdio MCP server that is itself a swap point.
//   node mcp.mjs --config FILE
// Tools: `list_keys` (the manifest's key objects) and `http_request` (the agent names a key; the server puts the
// handle in the key's site, decides, forwards and scrubs). No tool takes or returns a value. A refusal is a tool
// error whose structured content is the section 7.6 problem object. Newline-delimited JSON-RPC 2.0 on stdin and
// stdout; nothing else is written to stdout.
import { createInterface } from 'node:readline'
import { fromConfig } from './config.mjs'
import { sendUpstream, responseHeaders, noticeOf, undecoded, forThisHop, realDial } from './server.mjs'
import { cutFields } from './scrub.mjs'

const at = process.argv.indexOf('--config')
if (at < 0) { console.error('usage: mcp.mjs --config FILE'); process.exit(2) }
let built
try { built = fromConfig(process.argv[at + 1]) } catch (e) { console.error(`stand-in: refusing to start: ${e.message}`); process.exit(2) }
const { cfg, gate } = built
const upstream = cfg.upstream?.replace(/\/$/, '')
const dial = upstream ? origin => `${upstream}/${new URL(origin).host}` : realDial
const MODERN = '2026-07-28'
const LEGACY = '2025-06-18'
const supportedVersions = [MODERN, LEGACY]
const serverInfo = { name: 'stand-in-reference', version: '1.0.3' }
const capabilities = { tools: {} }
const prefix = 'io.modelcontextprotocol/'

// A header name (RFC 9110 5.6.2).
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/
function protocolError(code, message, data) {
  return Object.assign(new Error(message), { code, data })
}

function modernRequest(method, meta = {}) {
  if (meta !== null && (typeof meta !== 'object' || Array.isArray(meta))) throw protocolError(-32602, 'invalid params')
  const names = ['protocolVersion', 'clientCapabilities', 'clientInfo', 'logLevel']
  const declared = names.some(name => Object.hasOwn(meta ?? {}, prefix + name))
  if (!declared && method !== 'server/discover') return false
  const version = meta?.[prefix + 'protocolVersion']
  if (typeof version !== 'string' || version.length !== 10 || !/^\d{4}-\d{2}-\d{2}$/.test(version)) throw protocolError(-32602, 'Invalid protocol version metadata')
  if (!supportedVersions.includes(version)) throw protocolError(-32022, 'Unsupported protocol version', { supported: supportedVersions, requested: version })
  const caps = meta[prefix + 'clientCapabilities']
  if (version === MODERN && (!caps || typeof caps !== 'object' || Array.isArray(caps))) throw protocolError(-32602, 'Missing or invalid client capabilities')
  return version === MODERN
}

const TOOLS = [
  {
    name: 'list_keys',
    description: 'The keys you may use: names, where each may go, its limits and how close its value comes to you. Never a value.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'http_request',
    description: 'Call an API with a key you never see. Name the key; the swap point puts it in its place, checks the key\'s rules, and scrubs it from the response.',
    inputSchema: {
      type: 'object', additionalProperties: false, required: ['key', 'url'],
      properties: {
        key: { type: 'string', description: 'A key name from list_keys' },
        url: { type: 'string', description: 'https://host/path?query' },
        method: { type: 'string', default: 'GET' },
        headers: { type: 'object', additionalProperties: { type: 'string' }, description: 'Other headers; never the key\'s own site' },
        body: { type: 'string' },
        reason: { type: 'string', description: 'Why, in your words; shown to the user on an approval card, labelled as yours' },
      },
    },
  },
]

const text = o => [{ type: 'text', text: JSON.stringify(o) }]
const toolError = problem => ({ isError: true, content: text(problem), structuredContent: problem })
const no = (code, status, detail) => toolError({ type: `tag:ivanm.dev,2026-03:stand-in:refusal:${code}`, title: code.replaceAll('-', ' '), status, detail })
const isObject = v => typeof v === 'object' && v !== null && !Array.isArray(v)

async function httpRequest(a, gone) {
  // What the schema says, and nothing else: a body that is not a string would otherwise go out as something the agent did
  // not mean. A null is a member left out.
  a = Object.fromEntries(Object.entries(a).filter(([, v]) => v !== null))
  for (const [n, v] of Object.entries(a)) {
    if (!['key', 'url', 'method', 'headers', 'body', 'reason'].includes(n)) return no('bad-request', 400, 'http_request takes key, url, method, headers, body and reason')
    if (n === 'headers' ? !isObject(v) || !Object.entries(v).every(([h, x]) => TOKEN.test(h) && typeof x === 'string' && !/[\r\n\0]/.test(x)) : typeof v !== 'string') return no('bad-request', 400, n === 'headers' ? 'headers must be an object of strings' : `${n} must be a string`)
  }
  const k = gate.manifest().keys.find(x => x.name === a.key)
  if (!k) return no('unknown-key', 404, 'no key by that name; call list_keys')
  const method = (a.method || 'GET').toUpperCase()
  if (!/^[A-Z]+$/.test(method)) return no('bad-request', 400, 'not an HTTP method')
  // The host and the target as the agent wrote them, not as a URL parser would tidy them: the gate decides on what is
  // written, as it does over HTTP, so `/a/../b` and a port are refused here too.
  const m = /^https:\/\/([^/?#]*)([^#]*)$/i.exec(a.url ?? '')
  if (!m || m[1].includes('@')) return no('bad-host', 400, 'url must be https://host/path, with no userinfo or fragment')
  let target = m[2].startsWith('/') ? m[2] : '/' + m[2]
  const query = target.split(/\?(.*)/s)[1]
  const body = Buffer.from(a.body ?? '')
  if (body.length > gate.maxBody) return no('too-large', 413, `request bodies are taken up to ${gate.maxBody} bytes`)
  const headers = Object.entries(a.headers ?? {})
  if (headers.some(([h]) => /^sti-/i.test(h))) return no('site-shape', 403, 'STI-* headers are set by the swap point, not the tool')
  if (k.site.query && new URLSearchParams(query ?? '').has(k.site.query)) return no('site-shape', 403, `leave out ${k.site.query}=; the swap point adds it`)
  if (k.site.query) target += (query === undefined ? '?' : query === '' ? '' : '&') + `${k.site.query}=${k.site.prefix}${k.handle}`
  // A SigV4 key (section 5.2): the handle stands as the access key id; the swap point signs.
  else if (k.site.basic) headers.push(['Authorization', 'Basic ' + Buffer.from(`${k.site.basic.username}:${k.handle}`).toString('base64')])
  else if (k.site.sigv4) headers.push(['Authorization', `AWS4-HMAC-SHA256 Credential=${k.handle}/${new Date().toISOString().slice(0, 10).replaceAll('-', '')}/${k.site.sigv4.region}/${k.site.sigv4.service}/aws4_request, SignedHeaders=host, Signature=${'0'.repeat(64)}`])
  else headers.push([k.site.header, k.site.template.replace('{secret}', () => k.site.prefix + k.handle)])
  // The same hop rules as the HTTP binding (7.4, before step 1): an upgrade is refused, hop-by-hop headers dropped.
  const hop = forThisHop(headers)
  const d = await gate.decide({ method, host: m[1], path: target, headers: hop.headers, body, reason: a.reason ?? null, upgrade: hop.upgrade, gone })
  if (d.refuse) return toolError(d.refuse.problem)
  let fwd
  try { fwd = await gate.prepare(d.forward) } catch { return no('upstream', 502, 'the token endpoint gave no token for this key; nothing went to the upstream') }
  let up
  try { up = await sendUpstream(fwd, { method, body, dial }) } catch { return no('upstream', 502, 'the upstream could not be reached or did not answer') }
  const seen = {}
  // A body in a coding fetch did not decode is withheld, as over HTTP (7.5).
  const coded = undecoded(up)
  if (coded) { seen.withheld = true; await up.body?.cancel() }
  const out = { status: up.status, headers: responseHeaders(gate, up, d.forward.name, seen), body: coded ? '' : cutFields(Buffer.from(gate.scrubber.forBytes().scrub(Buffer.from(await up.arrayBuffer()).toString('latin1'), seen), 'latin1').toString('utf8'), d.forward.fields, seen) }
  if (coded) out.headers['sti-notice'] = [out.headers['sti-notice'], 'body-withheld'].filter(Boolean).join(', ')
  noticeOf(gate, d.forward, seen)
  return { content: text(out), structuredContent: out }
}

async function handle(msg, modern, gone) {
  const { method, params } = msg
  switch (method) {
    case 'server/discover':
      if (modern) return { supportedVersions, capabilities }
      break
    case 'initialize':
      if (!modern) return { protocolVersion: LEGACY, capabilities: { tools: { listChanged: false } }, serverInfo }
      break
    case 'ping':
      if (!modern) return {}
      break
    case 'tools/list': return { tools: TOOLS }
    case 'tools/call': {
      if (params?.name === 'list_keys') { const keys = gate.manifest().keys; return { content: text({ keys }), structuredContent: { keys } } }
      if (params?.name === 'http_request') return httpRequest(params.arguments ?? {}, gone)
      throw Object.assign(new Error(`unknown tool ${params?.name}`), { code: -32602 })
    }
  }
  throw protocolError(-32601, 'unknown method')
}

const out = o => process.stdout.write(JSON.stringify(o) + '\n')
// The requests being answered, each on its own: a card can be open for minutes, and what comes meanwhile is read. A client
// that cancels one (notifications/cancelled) or closes the input no longer waits for it (section 8).
const live = new Set()
const lines = createInterface({ input: process.stdin })
lines.on('close', () => { for (const c of live) c.gone = true })
lines.on('line', async line => {
  if (!line.trim()) return
  let msg
  try { msg = JSON.parse(line) } catch { return out({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) }
  if (msg?.method === 'notifications/cancelled' && msg.id == null) { for (const c of live) if (c.id === msg.params?.requestId) c.gone = true; return }
  const call = { id: msg?.id, gone: false }
  live.add(call)
  try {
    if (msg?.id == null) return
    const modern = modernRequest(msg.method, msg.params?._meta)
    const result = await handle(msg, modern, () => call.gone)
    if (modern) {
      result.resultType = 'complete'
      result._meta = { [prefix + 'serverInfo']: serverInfo }
    }
    out({ jsonrpc: '2.0', id: msg.id, result })
  } catch (e) { out({ jsonrpc: '2.0', id: msg.id, error: { code: e.code ?? -32603, message: e.code ? e.message : 'internal error', data: e.data } }) } finally { live.delete(call) }
})
