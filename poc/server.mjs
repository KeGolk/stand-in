// HTTP binding for the reference swap point: GET /.well-known/asu is the manifest, /<host>/<path> is the
// transparent route an unmodified SDK reaches through its base-URL setting (ASU section 7.1).
import { createServer } from 'node:http'

const HOP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'host', 'content-length'])

// `dial(origin)` says where to really connect, so tests can stand in a loopback upstream for https://api.example.
// `relay: true` is a swap point other machines reach: every request must then carry a grant and a proof, so a
// handle alone, stolen from a transcript, does nothing. Without it, only loopback peers are served at all.
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])
export function serve(gate, { dial = o => o, relay = false } = {}) {
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const body = Buffer.concat(chunks)
    const send = (status, headers, text) => { res.writeHead(status, headers); res.end(text) }
    if (!relay && !LOOPBACK.has(req.socket.remoteAddress)) return send(403, { 'content-type': 'text/plain' }, 'local swap point: loopback only')
    if (req.url === '/.well-known/asu') return send(200, { 'content-type': 'application/json' }, JSON.stringify(gate.manifest()))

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
    const d = await gate.decide({ method: req.method, host: m[1], path: m[2] ?? '/', headers: headers.filter(([h]) => h.toLowerCase() !== 'dpop'), body, reason: get('asu-reason'), remote })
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
    send(up.status, out, gate.scrubber.scrub(Buffer.from(await up.arrayBuffer()).toString('utf8')))
  })
  return new Promise(r => server.listen(0, '127.0.0.1', () => r(server)))
}
