// HTTP binding for the reference swap point: GET /.well-known/asu is the manifest, /<host>/<path> is the
// transparent route an unmodified SDK reaches through its base-URL setting (ASU section 7.1).
import { createServer } from 'node:http'
import { StreamScrub } from './scrub.mjs'

const HOP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'host', 'content-length'])

// `dial(origin)` says where to really connect, so tests can stand in a loopback upstream for https://api.example.
// `relay: true` is a swap point other machines reach: every request must then carry a grant and a proof, so a
// handle alone, stolen from a transcript, does nothing. Without it, only loopback peers are served at all.
// `control(req, body)` answers the conformance harness's `/.asu-test/` routes (test builds only; section 11.1).
// ASU-Reason is percent-encoded UTF-8 (section 8), so any language fits in a header; undecodable means none.
const reason = v => { if (v == null) return null; try { return decodeURIComponent(v) } catch { return null } }
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])
export function serve(gate, { dial = o => o, relay = false, control = null, port = 0 } = {}) {
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const body = Buffer.concat(chunks)
    const send = (status, headers, text) => { res.writeHead(status, headers); res.end(text) }
    if (!relay && !LOOPBACK.has(req.socket.remoteAddress)) return send(403, { 'content-type': 'text/plain' }, 'local swap point: loopback only')
    if (req.url === '/.well-known/asu') return send(200, { 'content-type': 'application/json' }, JSON.stringify(gate.manifest()))
    if (req.url === '/.well-known/asu/statements' && req.method === 'POST') {
      try { return send(200, { 'content-type': 'application/json' }, JSON.stringify({ taken: gate.statement(body.toString('utf8').trim()) })) }
      catch (e) { return send(400, { 'content-type': 'application/problem+json' }, JSON.stringify({ type: 'urn:asu:refusal:bad-statement', title: 'bad statement', status: 400, detail: e.message })) }
    }
    if (control && req.url.startsWith('/.asu-test/')) return control(req, body, send)

    const m = req.url.match(/^\/([^/?#]+)(\/[^#]*)?$/)
    if (!m) return send(404, { 'content-type': 'text/plain' }, 'route is /<host>/<path>')
    const headers = []
    for (let i = 0; i < req.rawHeaders.length; i += 2) if (!HOP.has(req.rawHeaders[i].toLowerCase())) headers.push([req.rawHeaders[i], req.rawHeaders[i + 1]])
    const get = n => headers.find(([h]) => h.toLowerCase() === n)?.[1]
    const remote = get('asu-grant') ? { grant: get('asu-grant'), proof: get('dpop') ?? '' } : null
    if (relay && !remote) {
      const problem = { type: 'urn:asu:refusal:consumer-proof', title: 'consumer proof', status: 401, detail: 'this swap point is a relay: send ASU-Grant and DPoP' }
      return send(401, { 'content-type': 'application/problem+json', 'asu-refusal': 'consumer-proof', 'www-authenticate': 'DPoP algs="ES256"' }, JSON.stringify(problem))
    }
    const d = await gate.decide({ method: req.method, host: m[1], path: m[2] ?? '/', headers: headers.filter(([h]) => h.toLowerCase() !== 'dpop'), body, reason: reason(get('asu-reason')), remote })
    if (d.refuse) {
      const extra = d.refuse.status === 401 ? { 'www-authenticate': 'DPoP algs="ES256"' } : d.refuse.status === 429 ? { 'retry-after': '60' } : {}
      return send(d.refuse.status, { 'content-type': 'application/problem+json', 'asu-refusal': d.refuse.code, ...extra }, JSON.stringify(d.refuse.problem))
    }

    const target = new URL(d.forward.url)
    let up
    try {
      // Redirects are never followed: the next hop could be any host, and the request still carries the secret.
      // The agent does not choose the response encoding: its Accept-Charset and Accept-Encoding are dropped, fetch
      // asks for what it can decode, and the scrub reads the decoded text.
      const headers = d.forward.headers.filter(([h]) => !/^accept-(charset|encoding)$/i.test(h))
      up = await fetch(dial(target.origin) + target.pathname + target.search, { method: req.method, headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : body, redirect: 'manual' })
    } catch { return send(502, { 'content-type': 'text/plain' }, 'upstream unreachable') }
    const out = {}
    up.headers.forEach((v, h) => { if (!HOP.has(h) && h !== 'content-encoding') out[h] = gate.scrubber.scrub(v) })
    if (d.forward.name && (up.status === 401 || up.status === 403)) out['asu-notice'] = `key-rejected ${d.forward.name}`
    // Streamed through the scrub: nothing is buffered beyond the held-back tail. If a value turns up readable, the
    // stream is cut where it stands; nothing that went out held a form.
    res.writeHead(up.status, out)
    const stream = new StreamScrub(gate.scrubber), utf8 = new TextDecoder('utf-8')
    try {
      if (up.body) for await (const chunk of up.body) { const t = stream.push(utf8.decode(chunk, { stream: true })); if (t) res.write(t) }
      res.end(stream.push(utf8.decode()) + stream.end())
    } catch { res.destroy() }
  })
  return new Promise(r => server.listen(port, '127.0.0.1', () => r(server)))
}
