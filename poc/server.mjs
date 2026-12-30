// HTTP binding for the reference swap point: GET /.well-known/stand-in is the manifest, /<host>/<path> is the
// transparent route an unmodified SDK reaches through its base-URL setting (Stand-in section 7.1).
import { createServer, STATUS_CODES } from 'node:http'
import { isUtf8 } from 'node:buffer'
import dns from 'node:dns'
import { lookup as dnsLookup } from 'node:dns/promises'
import { isIP } from 'node:net'
import { StreamScrub, FieldCut, QUEUE } from './scrub.mjs'
import { refusal, normalizeHost } from './gate.mjs'
import { fieldText } from './dpop.mjs'

function isPublicIPv4(ip) {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b, c] = parts
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  if (a === 100 && b >= 64 && b <= 127) return false // CGNAT
  if (a === 169 && b === 254) return false // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false
  if (a === 192 && b === 88 && c === 99) return false // the old 6to4 relays (RFC 7526)
  if (a === 198 && (b === 18 || b === 19)) return false
  if (a === 198 && b === 51 && c === 100) return false
  if (a === 203 && b === 0 && c === 113) return false
  return true
}

export function isPublicIP(raw) {
  let addr = String(raw ?? '').trim().replace(/^\[|\]$/g, '').toLowerCase()
  if (!addr || addr.includes('%')) return false
  const ver = isIP(addr)
  if (ver === 4) return isPublicIPv4(addr)
  if (ver !== 6) return false
  // The canonical form (RFC 5952, as the URL parser writes it) turns every spelling of an IPv4-mapped address,
  // ::ffff:127.0.0.1, ::ffff:7f00:1 or 0:0:0:0:0:ffff:7f00:1, into one, as Go's netip Unmap does.
  try { addr = new URL(`http://[${addr}]/`).hostname.slice(1, -1) } catch { return false }
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(addr)
  if (mapped) {
    const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16)
    return isPublicIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`)
  }
  // Every public IPv6 address today is in 2000::/3, so only that is taken: loopback, private, link-local, multicast,
  // NAT64, IPv4-compatible (`::7f00:1`) and whatever is set aside next are outside it. Not from inside it: 6to4 (2002::)
  // and Teredo (2001::), which carry an IPv4 address, 127.0.0.1 too, the rest of the protocol block 2001::/23, and
  // documentation.
  const [a, b] = addr.split('::')[0].split(':').map(x => parseInt(x || '0', 16)).concat(0, 0)
  if (a < 0x2000 || a > 0x3fff) return false
  if (a === 0x2002 || a === 0x2001 && (b < 0x200 || b === 0xdb8) || a === 0x3fff && b < 0x1000) return false
  return true
}

// Real egress (section 7.7): the swap point connects to the named host itself. Callers pass `realDial` (or no dial
// at all); a test upstream passes its own dial, and only then is a loopback or private upstream reached.
const DEFAULT_DIAL = o => o
export const realDial = DEFAULT_DIAL

// RT-09: a host that resolves to a public address when checked and to a private one when connected (DNS rebinding)
// must not get through. fetch connects through node:dns lookup, so in real egress that lookup is wrapped once, and
// every address it hands to a connection is checked first: the address connected to is the address checked.
export function guardEgressLookup(d = dns) {
  if (d.lookup.stiEgressGuard) return
  const orig = d.lookup
  const guarded = function (host, opts, cb) {
    if (typeof opts === 'function') { cb = opts; opts = {} } else if (typeof opts === 'number') opts = { family: opts }
    return orig.call(d, host, opts ?? {}, (err, address, family) => {
      if (err) return cb(err)
      const list = Array.isArray(address) ? address : [{ address, family }]
      if (!list.length || list.some(a => !isPublicIP(a.address))) {
        const e = new Error('egress refused: non-public address'); e.code = 'ESTINONPUBLIC'; return cb(e)
      }
      cb(null, address, family)
    })
  }
  guarded.stiEgressGuard = true
  d.lookup = guarded
}

export async function assertPublicHost(hostname, lookup = dnsLookup) {
  const host = hostname.replace(/^\[|\]$/g, '')
  if (isIP(host)) {
    if (!isPublicIP(host)) throw new Error('egress refused: non-public address')
    return
  }
  const res = await lookup(host, { all: true })
  if (!res.length || res.some(r => !isPublicIP(r.address))) throw new Error('egress refused: non-public address')
}

// Hop-by-hop: for this hop, never sent on (RFC 9110 7.6.1). `expect` too: fetch refuses to send it, and Node has
// already answered 100 Continue.
// The response codings the swap point decodes, one at a time (7.5); a body in any other is withheld.
const DECODED = new Set(['', 'identity', 'gzip', 'x-gzip', 'deflate'])
export const undecoded = up => { const ce = up.headers.get('content-encoding'); return ce !== null && !DECODED.has(fieldText(ce)) }
const HOP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'host', 'content-length', 'expect'])

// `dial(origin)` says where to really connect, so tests can stand in a loopback upstream for https://api.example.
// `relay: true` is a swap point other machines reach: every request must then carry a grant and a proof, so a
// handle alone, stolen from a transcript, does nothing. Without it, only loopback peers are served at all.
// Sends a forward decision upstream. Redirects are never followed: the next hop could be any host, and the request
// still carries the secret. The agent does not choose the response encoding: its Accept-Charset and Accept-Encoding
// are dropped, fetch asks for what it can decode, and the scrub reads the decoded bytes.
export async function sendUpstream(forward, { method, body, dial = DEFAULT_DIAL }) {
  const target = new URL(forward.url)
  if (dial === DEFAULT_DIAL) { guardEgressLookup(); await assertPublicHost(target.hostname) }
  // Proxy-Authorization is for this hop: it is searched for handles (7.4 step 3) and never sent on.
  const headers = forward.headers.filter(([h]) => !/^(accept-(charset|encoding)|proxy-authorization)$/i.test(h))
  return fetch(dial(target.origin) + target.pathname + target.search, { method, headers, body: ['GET', 'HEAD'].includes(method) ? undefined : body, redirect: 'manual' })
}

// A minted site's token request (section 5.2): a POST to the token endpoint, never redirected, answered within 15
// seconds and in at most 64 KiB, or it fails.
export const tokenPost = (dial = DEFAULT_DIAL) => async (url, { headers, body }) => {
  const u = new URL(url)
  if (dial === DEFAULT_DIAL) { guardEgressLookup(); await assertPublicHost(u.hostname) }
  const all = headers.some(([h]) => h.toLowerCase() === 'accept') ? headers : [['Accept', 'application/json'], ...headers]
  const r = await fetch(dial(u.origin) + u.pathname + u.search, { method: 'POST', headers: all, body, redirect: 'manual', signal: AbortSignal.timeout(15000) })
  const b = Buffer.from(await r.arrayBuffer())
  // Valid UTF-8 or no answer: decoders replace bad bytes in different ways, and a refresh token read from them goes back.
  return { status: r.status, text: b.length <= 65536 && isUtf8(b) ? b.toString('utf8') : '' }
}

// Response headers that hand the agent a credential of its own (section 7.5): a session cookie, or a token header
// such as OpenStack's X-Subject-Token. With one the agent could call the upstream again with nothing bounding or
// recording it, through the swap point or around it.
export const CREDENTIAL_HEADER = /^(?:set-cookie2?|authorization|authentication-info)$|token|secret|session|passw|api-?key|api_key/i

// The upstream's headers as the agent may see them: hop-by-hop ones dropped, credential headers dropped, every value
// scrubbed, and notices: `key-rejected NAME` when the upstream rejected the key, `credential-withheld` when a header
// was dropped or a value held a credential. `seen` collects what the scrub found, as Scrubber.scrub's.
export function responseHeaders(gate, up, name, seen = {}) {
  const out = {}
  const notices = []
  // A header whose name holds a form, in any case, is dropped whole: a name cannot carry a `[secret NAME]` mark, and
  // names arrive lowercased, which is all of a hex value.
  up.headers.forEach((v, h) => {
    if (HOP.has(h) || h === 'content-encoding' || h.startsWith('sti-')) return
    if (gate.scrubber.holdsAnyCase(h)) { seen.value = true; return }
    if (CREDENTIAL_HEADER.test(h)) { seen.credential = true; return }
    // A header value that had to be withheld counts as a reflected value, not a withheld body.
    const hs = {}
    // fetch gives a header's bytes, one character each.
    out[h] = gate.scrubber.forBytes().scrub(v, hs)
    if (hs.value || hs.withheld) seen.value = true
    if (hs.credential) seen.credential = true
  })
  // fetch joins several Set-Cookie headers into one entry, and getSetCookie() lists them; both are dropped above.
  if (name && (up.status === 401 || up.status === 403)) notices.push(`key-rejected ${name}`)
  if (seen.credential) notices.push('credential-withheld')
  if (notices.length) out['sti-notice'] = notices.join(', ')
  return out
}

// After the response: a receipt line when the scrub found something (section 9), so a reflection or a minted key is
// on record and not only in what the agent saw. `of` is the forward receipt's `n`.
export function noticeOf(gate, forward, seen) {
  const notices = [seen.value && 'value-reflected', seen.credential && 'credential-withheld', seen.withheld && 'body-withheld'].filter(Boolean)
  if (notices.length) { try { gate.notice({ of: forward.receipt, name: forward.name, notices }) } catch { /* the response already went */ } }
}

// `control(req, body)` answers the conformance harness's `/.sti-test/` routes (test builds only; section 11.1).
// STI-Reason is percent-encoded UTF-8 (section 8), so any language fits in a header; undecodable means none.
const reason = v => { if (v == null) return null; try { return decodeURIComponent(v) } catch { return null } }
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])
// Section 7.1: a browser is a loopback peer too, and it sends what any web page asks it to. So a local swap point answers
// a request only when its Host is this swap point's own address (a page can point a name of its own at 127.0.0.1, but
// then the Host is that name: DNS rebinding) and nothing says another web page sent it: an Origin is its own address, or
// there is none and Sec-Fetch-Site, which browsers add to every request, does not name another site either. Programs
// send neither. `names` are the other names it is reached by (`local_names`), each with its port when it is another one.
export const localNames = v => {
  if (v === undefined) return []
  if (!Array.isArray(v) || v.length > 16 || !v.every(n => typeof n === 'string' && normalizeHost(n) === n && !n.endsWith(':443'))) throw new Error('local_names is a list of up to 16 host names in lower case, each with a port when it is not this swap point\'s')
  return v
}
export const NOT_OWN = 'this swap point answers programs on this machine at 127.0.0.1, localhost or [::1] with its own port, and no web page (local_names adds a name)\n'
export function forItself(rawHeaders, port, names = []) {
  const all = n => { const out = []; for (let i = 0; i < rawHeaders.length; i += 2) if (rawHeaders[i].toLowerCase() === n) out.push(rawHeaders[i + 1].toLowerCase()); return out }
  const own = h => ['127.0.0.1', 'localhost', '[::1]', ...names].some(n => { const a = /:\d+$/.test(n) ? n : `${n}:${port}`; return h === a || a.endsWith(':80') && h === a.slice(0, -3) })
  const hosts = all('host'), origins = all('origin')
  if (hosts.length !== 1 || !own(hosts[0])) return false
  return origins.length ? origins.every(o => o.startsWith('http://') && own(o.slice(7))) : all('sec-fetch-site').every(s => s === 'same-origin' || s === 'none')
}
// The headers the decision reads, from [name, value] pairs as the request gave them (7.4, before step 1): whether it
// asks to change protocol (an Upgrade or HTTP2-Settings header, or `upgrade` listed in Connection), then the hop-by-hop ones and every one a Connection header names dropped. Proxy-Authorization
// is kept to be searched (step 3); it is never sent on. The HTTP binding and http_request (MCP) both use it.
export function forThisHop(pairs) {
  const named = new Set(pairs.flatMap(([h, v]) => /^connection$/i.test(h) ? String(v).split(',').map(fieldText) : []))
  const upgrade = named.has('upgrade') || pairs.some(([h]) => /^(?:upgrade|http2-settings)$/i.test(h))
  const headers = pairs.filter(([h]) => { const n = h.toLowerCase(); return n === 'proxy-authorization' || !HOP.has(n) && !named.has(n) })
  return { headers, upgrade }
}
export function serve(gate, { dial = DEFAULT_DIAL, relay = false, control = null, port = 0, names = [] } = {}) {
  // Origin-form targets only (RFC 9112 3.2.1): another form names its own destination, and gets 404 below. A relay's
  // requests each carry a proof for its public URL, which no web page can make.
  // An STI-Grant header, an empty one too, makes a request remote, and so does a relay (7.4 step 4). Neither header twice.
  const remoteOf = headers => {
    const all = n => headers.filter(([h]) => h.toLowerCase() === n).map(([, v]) => v), one = l => l.length === 1 ? l[0] : ''
    const grants = all('sti-grant')
    return grants.length || relay ? { grant: one(grants), proof: one(all('dpop')) } : null
  }
  const pairsOf = req => { const out = []; for (let i = 0; i < req.rawHeaders.length; i += 2) out.push([req.rawHeaders[i], req.rawHeaders[i + 1]]); return out }
  const foreign = req => !relay && req.url.startsWith('/') && !forItself(req.rawHeaders, req.socket.localPort, names)
  // One request of a connection at a time, as the answers go out: node:http hands over the next one while the first still
  // waits, and stops reading a connection whose answers pile up, so it would not see that the client left (section 8).
  const turn = new WeakMap()
  const server = createServer(async (req, res) => {
    const before = turn.get(req.socket)
    turn.set(req.socket, new Promise(r => res.once('close', r)))
    // The body is read whole (its hash is in the proof and the receipt), up to the gate's limit. Past it, the rest is
    // read and dropped, so the agent gets the 413 instead of a reset connection.
    const chunks = []
    let size = 0
    for await (const c of req) { size += c.length; if (size <= gate.maxBody) chunks.push(c) }
    const body = Buffer.concat(chunks)
    await before
    const send = (status, headers, text) => { res.writeHead(status, headers); res.end(text) }
    if (size > gate.maxBody) {
      const { refuse } = refusal('too-large', `request bodies are taken up to ${gate.maxBody} bytes`)
      return send(413, { 'content-type': 'application/problem+json', 'sti-refusal': 'too-large', connection: 'close' }, JSON.stringify(refuse.problem))
    }
    if (!relay && !LOOPBACK.has(req.socket.remoteAddress)) return send(403, { 'content-type': 'text/plain' }, 'local swap point: loopback only')
    if (foreign(req)) return send(403, { 'content-type': 'text/plain' }, NOT_OWN)
    // Routes of the swap point's own are found by path; the query is no part of the name (on a relay the proof binds it).
    const [route, query] = [req.url.split('?', 1)[0], req.url.slice(req.url.split('?', 1)[0].length)]
    const only = allow => send(405, { 'content-type': 'text/plain', allow }, `this path takes ${allow}`)
    if (route === '/.well-known/stand-in') {
      // On a relay the key list is for grant holders only, and only the keys their grant names.
      if (!relay) return req.method === 'GET' || req.method === 'HEAD' ? send(200, { 'content-type': 'application/json' }, JSON.stringify(gate.manifest())) : only('GET, HEAD')
      try {
        if (req.method !== 'GET' || body.length) throw new Error('a GET with no body')
        return send(200, { 'content-type': 'application/json' }, JSON.stringify(gate.manifestFor({ ...remoteOf(pairsOf(req)), query, contentType: req.headers['content-type'] ?? '' })))
      } catch (e) {
        const { refuse } = refusal('consumer-proof', gate.scrubber.receiptText(`this swap point is a relay: the manifest needs STI-Grant and DPoP (${e.message})`))
        return send(401, { 'content-type': 'application/problem+json', 'sti-refusal': 'consumer-proof', 'www-authenticate': 'DPoP algs="ES256"' }, JSON.stringify(refuse.problem))
      }
    }
    if (route === '/.well-known/stand-in/statements') {
      if (req.method !== 'POST') return only('POST')
      try { return send(200, { 'content-type': 'application/json' }, JSON.stringify({ taken: gate.statement(body.toString('utf8').trim()) })) }
      catch (e) {
        const { status, code, problem } = refusal(e.code === 'audit-failed' ? e.code : 'bad-statement', gate.scrubber.receiptText(e.message)).refuse
        return send(status, { 'content-type': 'application/problem+json', 'sti-refusal': code }, JSON.stringify(problem))
      }
    }
    if (control && route.startsWith('/.sti-test/') && req.method === 'POST') return control(req, body, send)
    if (/^\/\.(?:well-known|sti-test)\//.test(route)) return send(404, { 'content-type': 'text/plain' }, 'no such path')

    const m = req.url.match(/^\/([^/?#]+)(\/.*)?$/)
    if (!m) return send(404, { 'content-type': 'text/plain' }, 'route is /<host>/<path>')
    // The headers the decision reads are the ones that go on: hop-by-hop ones, and every one Connection names, are
    // dropped first (7.4 step 1). Proxy-Authorization is kept to be searched (step 3); it is never sent on.
    const { headers, upgrade } = forThisHop(pairsOf(req))
    const why = headers.find(([h]) => h.toLowerCase() === 'sti-reason')?.[1]
    const d = await gate.decide({ method: req.method, host: m[1], path: m[2] ?? '/', headers, body, reason: reason(why), remote: remoteOf(headers), upgrade, gone: () => req.socket.destroyed })
    if (d.refuse) {
      const extra = d.refuse.status === 401 ? { 'www-authenticate': 'DPoP algs="ES256"' } : d.refuse.status === 429 ? { 'retry-after': String(d.refuse.retry ?? 60) } : {}
      return send(d.refuse.status, { 'content-type': 'application/problem+json', 'sti-refusal': d.refuse.code, ...extra }, JSON.stringify(d.refuse.problem))
    }

    let fwd
    try { fwd = await gate.prepare(d.forward) } catch {
      const { refuse } = refusal('upstream', 'the token endpoint gave no token for this key; nothing went to the upstream')
      return send(502, { 'content-type': 'application/problem+json', 'sti-refusal': 'upstream' }, JSON.stringify(refuse.problem))
    }
    let up
    try { up = await sendUpstream(fwd, { method: req.method, body, dial }) } catch {
      const { refuse } = refusal('upstream', 'the upstream could not be reached or did not answer')
      return send(502, { 'content-type': 'application/problem+json', 'sti-refusal': 'upstream' }, JSON.stringify(refuse.problem))
    }
    const seen = {}
    const out = responseHeaders(gate, up, d.forward.name, seen)
    // Streamed through the scrub: nothing is buffered beyond the held-back tail. If a value turns up readable before
    // any of the body went out, the body is withheld (STI-Notice: body-withheld); after, the stream is cut where it
    // stands, and nothing that went out held a form.
    // Read as bytes (section 7.5): one character per byte, so the body leaves exactly as it came, apart from the forms.
    const stream = new StreamScrub(gate.scrubber.forBytes())
    // A key's withheld fields are cut after the scrub, from what it releases (section 7.5).
    const fields = d.forward.fields?.length ? new FieldCut(d.forward.fields) : null
    const pass = t => fields ? fields.push(t) : t
    // Waits once QUEUE bytes are unread: a long run of NUL is held as a count, and can be more than fits in memory.
    const write = async t => {
      if (!res.headersSent) res.writeHead(up.status, out)
      if (!t || res.write(Buffer.from(t, 'latin1')) || res.writableLength < QUEUE) return
      await new Promise((ok, left) => {
        const done = f => () => { res.off('drain', drained); res.off('close', closed); f() }, drained = done(ok), closed = done(() => left(new Error('the consumer left')))
        res.on('drain', drained); res.on('close', closed)
        if (res.destroyed) closed()
      })
    }
    try {
      // The scrub reads bytes as fetch decoded them. A coding it does not decode (zstd, a list, a second header, a
      // name it does not know) leaves the value compressed where no form matches: withheld (7.5).
      if (undecoded(up)) { stream.seen.withheld = true; throw new Error('a body in a coding the scrub cannot read') }
      if (up.body) for await (const chunk of up.body) for (const piece of stream.pieces(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('latin1'))) { const t = pass(piece); if (t) await write(t) }
      for (const piece of stream.rest()) { const t = pass(piece); if (t) await write(t) }
      await write(fields ? fields.end() : '')
      res.end()
    } catch {
      if (res.headersSent) res.destroy()
      else {
        res.writeHead(up.status, { ...out, 'sti-notice': [out['sti-notice'], 'body-withheld'].filter(Boolean).join(', '), 'content-length': '0' })
        res.end()
      }
    } finally {
      noticeOf(gate, d.forward, { ...seen, ...stream.seen, ...(fields?.seen.credential ? { credential: true } : {}) })
    }
  })
  // An upgrade (WebSocket, h2c) would turn the connection into a stream no rule or scrub sees into, and CONNECT a
  // tunnel. node:http hands both here, not to the request handler (a bare `Upgrade` header without `Connection:
  // upgrade` reaches the handler above). Each is decided like any other request (a receipt, then bad-request), and
  // the connection closes.
  const refuseRaw = (what, upgrade) => async (req, socket) => {
    socket.on('error', () => {})
    if (!relay && !LOOPBACK.has(socket.remoteAddress)) return socket.destroy()
    if (foreign(req)) return socket.end(`HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: ${NOT_OWN.length}\r\nconnection: close\r\n\r\n${NOT_OWN}`)
    const m = !/^\/\.(?:well-known|sti-test)\//.test(req.url) && req.url.match(/^\/([^/?#]+)(\/.*)?$/)
    if (!m) return socket.end('HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\ncontent-length: 23\r\nconnection: close\r\n\r\nroute is /<host>/<path>')
    const d = await gate.decide({ method: upgrade ? req.method : 'CONNECT', host: m[1], path: m[2] ?? '/', headers: [], body: Buffer.alloc(0), remote: remoteOf(forThisHop(pairsOf(req)).headers), ...(upgrade ? { upgrade } : {}) })
    const problem = JSON.stringify(d.refuse?.problem ?? refusal('bad-request', `${what} is not forwarded`).refuse.problem)
    const status = d.refuse?.status ?? 400
    socket.end(`HTTP/1.1 ${status} ${STATUS_CODES[status]}\r\ncontent-type: application/problem+json\r\nsti-refusal: ${d.refuse?.code ?? 'bad-request'}\r\ncontent-length: ${Buffer.byteLength(problem)}\r\nconnection: close\r\n\r\n${problem}`)
  }
  server.on('upgrade', refuseRaw('an upgrade', true))
  server.on('connect', refuseRaw('CONNECT', false))
  return new Promise(r => server.listen(port, '127.0.0.1', () => r(server)))
}
