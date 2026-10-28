// HTTP binding for the reference swap point: GET /.well-known/stand-in is the manifest, /<host>/<path> is the
// transparent route an unmodified SDK reaches through its base-URL setting (Stand-in section 7.1).
import { createServer, STATUS_CODES } from 'node:http'
import { StreamScrub } from './scrub.mjs'
import { refusal } from './gate.mjs'

const HOP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'host', 'content-length'])

// `dial(origin)` says where to really connect, so tests can stand in a loopback upstream for https://api.example.
// `relay: true` is a swap point other machines reach: every request must then carry a grant and a proof, so a
// handle alone, stolen from a transcript, does nothing. Without it, only loopback peers are served at all.
// Sends a forward decision upstream. Redirects are never followed: the next hop could be any host, and the request
// still carries the secret. The agent does not choose the response encoding: its Accept-Charset and Accept-Encoding
// are dropped, fetch asks for what it can decode, and the scrub reads the decoded bytes.
export function sendUpstream(forward, { method, body, dial = o => o }) {
  const target = new URL(forward.url)
  const headers = forward.headers.filter(([h]) => !/^accept-(charset|encoding)$/i.test(h))
  return fetch(dial(target.origin) + target.pathname + target.search, { method, headers, body: ['GET', 'HEAD'].includes(method) ? undefined : body, redirect: 'manual' })
}

// The upstream's headers as the agent may see them: hop-by-hop ones dropped, every value scrubbed, and a notice when
// the upstream rejected the key.
export function responseHeaders(gate, up, name) {
  const out = {}
  // A header whose name holds a form, in any case, is dropped whole: a name cannot carry a `[secret NAME]` mark, and
  // names arrive lowercased, which is all of a hex value.
  up.headers.forEach((v, h) => { if (!HOP.has(h) && h !== 'content-encoding' && !gate.scrubber.holdsAnyCase(h)) out[h] = gate.scrubber.scrub(v) })
  if (name && (up.status === 401 || up.status === 403)) out['sti-notice'] = `key-rejected ${name}`
  return out
}

// `control(req, body)` answers the conformance harness's `/.sti-test/` routes (test builds only; section 11.1).
// STI-Reason is percent-encoded UTF-8 (section 8), so any language fits in a header; undecodable means none.
const reason = v => { if (v == null) return null; try { return decodeURIComponent(v) } catch { return null } }
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])
export function serve(gate, { dial = o => o, relay = false, control = null, port = 0 } = {}) {
  const server = createServer(async (req, res) => {
    // The body is read whole (its hash is in the proof and the receipt), up to the gate's limit. Past it, the rest is
    // read and dropped, so the agent gets the 413 instead of a reset connection.
    const chunks = []
    let size = 0
    for await (const c of req) { size += c.length; if (size <= gate.maxBody) chunks.push(c) }
    const body = Buffer.concat(chunks)
    const send = (status, headers, text) => { res.writeHead(status, headers); res.end(text) }
    if (size > gate.maxBody) {
      const { refuse } = refusal('too-large', `request bodies are taken up to ${gate.maxBody} bytes`)
      return send(413, { 'content-type': 'application/problem+json', 'sti-refusal': 'too-large', connection: 'close' }, JSON.stringify(refuse.problem))
    }
    if (!relay && !LOOPBACK.has(req.socket.remoteAddress)) return send(403, { 'content-type': 'text/plain' }, 'local swap point: loopback only')
    if (req.url === '/.well-known/stand-in') {
      // On a relay the key list is for grant holders only, and only the keys their grant names.
      if (!relay) return send(200, { 'content-type': 'application/json' }, JSON.stringify(gate.manifest()))
      try { return send(200, { 'content-type': 'application/json' }, JSON.stringify(gate.manifestFor({ grant: req.headers['sti-grant'], proof: req.headers.dpop ?? '' }))) }
      catch (e) {
        const { refuse } = refusal('consumer-proof', `this swap point is a relay: the manifest needs STI-Grant and DPoP (${e.message})`)
        return send(401, { 'content-type': 'application/problem+json', 'sti-refusal': 'consumer-proof', 'www-authenticate': 'DPoP algs="ES256"' }, JSON.stringify(refuse.problem))
      }
    }
    if (req.url === '/.well-known/stand-in/statements' && req.method === 'POST') {
      try { return send(200, { 'content-type': 'application/json' }, JSON.stringify({ taken: gate.statement(body.toString('utf8').trim()) })) }
      catch (e) { return send(400, { 'content-type': 'application/problem+json' }, JSON.stringify({ type: 'tag:ivanm.dev,2026:stand-in:refusal:bad-statement', title: 'bad statement', status: 400, detail: e.message })) }
    }
    if (control && req.url.startsWith('/.sti-test/')) return control(req, body, send)

    const m = req.url.match(/^\/([^/?#]+)(\/.*)?$/)
    if (!m) return send(404, { 'content-type': 'text/plain' }, 'route is /<host>/<path>')
    const headers = []
    for (let i = 0; i < req.rawHeaders.length; i += 2) if (!HOP.has(req.rawHeaders[i].toLowerCase())) headers.push([req.rawHeaders[i], req.rawHeaders[i + 1]])
    const get = n => headers.find(([h]) => h.toLowerCase() === n)?.[1]
    const remote = get('sti-grant') ? { grant: get('sti-grant'), proof: get('dpop') ?? '' } : null
    if (relay && !remote) {
      const problem = { type: 'tag:ivanm.dev,2026:stand-in:refusal:consumer-proof', title: 'consumer proof', status: 401, detail: 'this swap point is a relay: send STI-Grant and DPoP' }
      return send(401, { 'content-type': 'application/problem+json', 'sti-refusal': 'consumer-proof', 'www-authenticate': 'DPoP algs="ES256"' }, JSON.stringify(problem))
    }
    const d = await gate.decide({ method: req.method, host: m[1], path: m[2] ?? '/', headers: headers.filter(([h]) => h.toLowerCase() !== 'dpop'), body, reason: reason(get('sti-reason')), remote })
    if (d.refuse) {
      const extra = d.refuse.status === 401 ? { 'www-authenticate': 'DPoP algs="ES256"' } : d.refuse.status === 429 ? { 'retry-after': '60' } : {}
      return send(d.refuse.status, { 'content-type': 'application/problem+json', 'sti-refusal': d.refuse.code, ...extra }, JSON.stringify(d.refuse.problem))
    }

    let up
    try { up = await sendUpstream(d.forward, { method: req.method, body, dial }) } catch {
      const { refuse } = refusal('upstream', 'the upstream did not answer; the receipt says the request was sent')
      return send(502, { 'content-type': 'application/problem+json', 'sti-refusal': 'upstream' }, JSON.stringify(refuse.problem))
    }
    const out = responseHeaders(gate, up, d.forward.name)
    // Streamed through the scrub: nothing is buffered beyond the held-back tail. If a value turns up readable before
    // any of the body went out, the body is withheld (STI-Notice: body-withheld); after, the stream is cut where it
    // stands, and nothing that went out held a form.
    // Read as bytes (section 7.5): one character per byte, so the body leaves exactly as it came, apart from the forms.
    const stream = new StreamScrub(gate.scrubber.forBytes())
    const write = t => { if (!res.headersSent) res.writeHead(up.status, out); if (t) res.write(Buffer.from(t, 'latin1')) }
    try {
      if (up.body) for await (const chunk of up.body) { const t = stream.push(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('latin1')); if (t) write(t) }
      const last = stream.end()
      write(last)
      res.end()
    } catch {
      if (res.headersSent) return res.destroy()
      res.writeHead(up.status, { ...out, 'sti-notice': 'body-withheld', 'content-length': '0' })
      res.end()
    }
  })
  // CONNECT never reaches the request handler in node:http. It is decided like any other request (a receipt, then
  // bad-request), and the connection closes.
  server.on('connect', async (req, socket) => {
    socket.on('error', () => {})
    if (!relay && !LOOPBACK.has(socket.remoteAddress)) return socket.destroy()
    const m = req.url.match(/^\/([^/?#]+)(\/.*)?$/)
    if (!m) return socket.end('HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\ncontent-length: 23\r\nconnection: close\r\n\r\nroute is /<host>/<path>')
    const remote = req.headers['sti-grant'] ? { grant: req.headers['sti-grant'], proof: req.headers.dpop ?? '' } : relay ? { grant: '', proof: '' } : null
    const d = m ? await gate.decide({ method: 'CONNECT', host: m[1], path: m[2] ?? '/', headers: [], body: Buffer.alloc(0), remote }) : null
    const problem = JSON.stringify(d?.refuse?.problem ?? refusal('bad-request', 'CONNECT is not forwarded').refuse.problem)
    const status = d?.refuse?.status ?? 400
    socket.end(`HTTP/1.1 ${status} ${STATUS_CODES[status]}\r\ncontent-type: application/problem+json\r\nsti-refusal: ${d?.refuse?.code ?? 'bad-request'}\r\ncontent-length: ${Buffer.byteLength(problem)}\r\nconnection: close\r\n\r\n${problem}`)
  })
  return new Promise(r => server.listen(port, '127.0.0.1', () => r(server)))
}
