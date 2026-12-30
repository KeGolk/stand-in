// Regression cases for the second research round (2026-10-29): what comes back from a key that can make keys, and
// what a request may not turn into. Each failed against commit 7b00747. Credential-shaped strings are built at run
// time, so this file holds none for a secret scanner to flag, and none goes into an assertion message.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { setup, truthy } from './helpers.mjs'
import { serve } from '../server.mjs'
import { Scrubber, StreamScrub, Union, SHAPES, WITHHELD } from '../scrub.mjs'

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const run = n => [...randomBytes(n)].map(b => ALNUM[b % 62]).join('')
const hex = n => randomBytes(n).toString('hex').slice(0, n)
// One of each shape section 7.5 lists, as an upstream that mints keys would hand them back.
const minted = () => [
  'gh' + 'p_' + run(36), 'gh' + 's_' + run(36), 'github' + '_pat_' + run(22) + '_' + run(59), 'gl' + 'pat-' + run(20),
  'xo' + 'xb-' + run(12) + '-' + run(24), 'sk' + '-proj-' + run(40), 'sk' + '-ant-api03-' + run(40), 'sk' + '-' + run(48),
  'sk' + '_live_' + run(24), 'rk' + '_test_' + run(24), 'wh' + 'sec_' + run(32), 'AI' + 'za' + run(35), 'ya' + '29.' + run(40),
  'np' + 'm_' + run(36), 'h' + 'f_' + run(34), 'do' + 'p_v1_' + hex(64),
  // Round 3 shapes.
  'sk' + '-or-v1-' + hex(64), 'gs' + 'k_' + run(52), 'xa' + 'pp-1-' + run(30), 'sh' + 'pat_' + hex(32), 'S' + 'G.' + run(22) + '.' + run(43),
  'li' + 'n_api_' + run(40), 'gl' + 'rt-' + run(20), 'gl' + 'sa_' + run(32) + '_' + hex(8), 'dc' + 'kr_pat_' + run(27), 'py' + 'pi-AgEIcHlwaS5vcmc' + run(70),
  'fi' + 'gd_' + run(40), 'r' + '8_' + run(37), 'xa' + 'i-' + run(80), 'pp' + 'lx-' + run(48), 'AT' + 'ATT3' + run(180), 'PM' + 'AK-' + hex(24) + '-' + hex(34),
  'd' + 'p.pt.' + run(43), 'pu' + 'l-' + hex(40), 'sn' + 'tryu_' + hex(64), 'da' + 'pi' + hex(32), 'do' + 'o_v1_' + hex(64), 'nf' + 'p_' + run(36),
  'sb' + 'p_' + hex(40), 's' + 'k.eyJ' + run(60), 'sq' + '0atp-' + run(22), 'hv' + 's.' + run(90), 'sk' + '-None-' + run(40),
]
const PEM_HEAD = '-----BEGIN ' + 'RSA PRIVATE' + ' KEY-----'

// A loopback upstream that answers every request with `body` and `headers`, in pieces of `piece` bytes when given.
async function upstream(body, headers = {}, piece = 0) {
  const up = createServer((q, s) => {
    q.resume()
    q.on('end', async () => {
      s.writeHead(200, { 'content-type': 'application/json', ...headers })
      const b = Buffer.from(body)
      if (!piece) return s.end(b)
      for (let i = 0; i < b.length; i += piece) { s.write(b.subarray(i, i + piece)); await new Promise(r => setImmediate(r)) }
      s.end()
    })
  })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  return up
}

async function through(gate, up, init = {}) {
  const server = await serve(gate, { dial: () => `http://127.0.0.1:${up.address().port}` })
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api.openai.com/v1/keys`, init)
    return { status: res.status, headers: res.headers, refusal: res.headers.get('sti-refusal'), text: await res.text() }
  } finally { server.close() }
}
const auth = handle => ({ headers: { authorization: `Bearer ${handle('OPENAI_API_KEY')}` } })
const receipts = gate => readFileSync(gate.receipts.path, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))

test('E1 a credential a key mints comes back as [credential], buffered', () => {
  const s = new Scrubber([{ name: 'K', value: 'pv_' + run(30) }])
  const toks = minted()
  const out = s.scrub(JSON.stringify({ keys: toks }))
  const kept = toks.filter(t => out.includes(t))
  assert.equal(kept.length, 0, `${kept.length} of ${toks.length} minted credentials came back`)
  assert.equal(out.split('[credential]').length - 1, toks.length)
})

test('E1 ordinary text with the prefixes in it is left alone', () => {
  const s = new Scrubber([{ name: 'K', value: 'pv_' + run(30) }])
  const text = 'sk-learn tutorial, ghp_short, AIza, the hf_hub library, npm_config_cache, xoxb-, SG. Singapore, dapi docs, lin_api_ guide, hvs.example.com, tskey-auth-k1, xai-sdk, dp.pt.br, sk.eyJ, PMAK-1, r8_x'
  assert.equal(s.scrub(text), text)
})

test('E1 minted credentials are withheld from a streamed body, a byte at a time', async () => {
  const { gate, handle } = setup()
  const toks = minted(), up = await upstream(JSON.stringify({ keys: toks }), {}, 1)
  try {
    const r = await through(gate, up, auth(handle))
    assert.equal(r.status, 200)
    const kept = toks.filter(t => r.text.includes(t))
    assert.equal(kept.length, 0, `${kept.length} of ${toks.length} minted credentials came back`)
  } finally { up.close() }
})

test('E1 a credential split across stream pieces at every offset is still caught', () => {
  const s = new Scrubber([{ name: 'K', value: 'pv_' + run(30) }]).forBytes()
  const t = 'gl' + 'pat-' + run(24), body = `{"token":"${t}","x":"${'y'.repeat(300)}"}`
  for (let cut = 1; cut < body.length; cut += 7) {
    const st = new StreamScrub(s)
    const out = st.push(body.slice(0, cut)) + st.push(body.slice(cut)) + st.end()
    truthy(!out.includes(t), `the credential came back with a cut at ${cut}`)
  }
})

test('E1 a key with a short value still holds back enough for the longest credential', () => {
  const s = new Scrubber([{ name: 'K', value: run(8) }]).forBytes()
  const t = 'sk' + '-proj-' + run(200), body = `{"token":"${t}"}`
  const st = new StreamScrub(s)
  let out = ''
  for (const c of body) out += st.push(c)
  out += st.end()
  truthy(![0, 60, 120, 160].some(i => out.includes(t.slice(i, i + 40))), 'part of the credential streamed out')
})

test('E2 a private key in a response withholds the body', async () => {
  const { gate, handle } = setup()
  const body = JSON.stringify({ key: `${PEM_HEAD}\n${randomBytes(600).toString('base64')}\n-----END RSA PRIVATE KEY-----\n` })
  for (const piece of [0, 3]) {
    const up = await upstream(body, {}, piece)
    try {
      const r = await through(gate, up, auth(handle))
      truthy(!r.text.includes('PRIVATE KEY'), `a private key came back (pieces of ${piece})`)
    } finally { up.close() }
  }
})

test('E2b a private key inside base64 (Google privateKeyData, a Kubernetes tls.key) is withheld, whole and streamed', () => {
  const pem = `${PEM_HEAD}\n${randomBytes(600).toString('base64')}\n-----END RSA PRIVATE KEY-----\n`
  const s = new Scrubber([{ name: 'K', value: run(8) }]).forBytes()
  for (const [what, inner] of [['key file', JSON.stringify({ type: 'service_account', private_key: pem })], ['PEM', pem]]) {
    for (const pad of ['', 'x', 'xy']) for (const enc of ['base64', 'base64url']) {
      const b64 = Buffer.from(pad + inner).toString(enc), body = JSON.stringify({ privateKeyData: b64 })
      truthy(!s.scrub(body).includes(b64.slice(-80, -16)), `${what} in ${enc}, offset ${pad.length}: came back`)
      const st = new StreamScrub(s)
      let out = '', cut = false
      try { for (let i = 0; i < body.length; i += 7) out += st.push(body.slice(i, i + 7)); out += st.end() } catch { cut = true }
      truthy(cut && !out.includes(b64.slice(-80, -16)), `${what} in ${enc}, offset ${pad.length}: streamed out`)
    }
  }
})

test('E2c a credential with a JSON escape inside it is withheld, whole and streamed; a plain one is still marked', () => {
  const s = new Scrubber([{ name: 'K', value: run(8) }]).forBytes()
  const sentry = 'sntrys_' + run(10) + '/' + run(30) + '+' + run(20), gh = 'gh' + 'p_' + run(36)
  for (const body of [`{"t":"${sentry.replaceAll('/', '\\/')}"}`, `{"t":"${sentry.replaceAll('+', '\\u002B')}"}`, `{"t":"gh\\u0070${gh.slice(3)}"}`, `{"t":"gh&#112;${gh.slice(3)}"}`]) {
    truthy(s.scrub(body) === WITHHELD, `came back: ${body.slice(0, 14)}`)
    const st = new StreamScrub(s)
    let cut = false
    try { for (let i = 0; i < body.length; i += 5) st.push(body.slice(i, i + 5)); st.end() } catch { cut = true }
    truthy(cut, `streamed out: ${body.slice(0, 14)}`)
  }
  truthy(s.scrub(`{"t":"${gh}","p":"a\\/b"}`) === '{"t":"[credential]","p":"a\\/b"}', 'a plain credential beside an escape is not marked alone')
})

test('E3 session cookies and token headers from the upstream are dropped, with a notice', async () => {
  const { gate, handle } = setup()
  const tok = run(40)
  const up = await upstream('{}', { 'set-cookie': `session=${tok}; HttpOnly`, 'x-subject-token': tok, 'x-auth-token': tok, 'x-session-id': tok, 'x-api-key': tok, 'x-request-id': 'r1' })
  try {
    const r = await through(gate, up, auth(handle))
    const seen = [...r.headers].filter(([, v]) => v.includes(tok)).map(([h]) => h)
    assert.deepEqual(seen, [])
    assert.equal(r.headers.get('x-request-id'), 'r1')
    assert.match(r.headers.get('sti-notice') ?? '', /credential-withheld/)
  } finally { up.close() }
})

test('E4 a request asking to upgrade the connection is refused with bad-request, and written down', async () => {
  const { gate, handle } = setup()
  let reached = 0
  const up = createServer((q, s) => { reached++; s.end('{}') })
  up.on('upgrade', (q, sock) => { reached++; sock.end('HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n') })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  const server = await serve(gate, { dial: () => `http://127.0.0.1:${up.address().port}` })
  try {
    for (const extra of ['upgrade: websocket\r\nconnection: upgrade\r\n', 'upgrade: h2c\r\nconnection: upgrade, http2-settings\r\nhttp2-settings: AAMAAABkAAQAAP__\r\n', 'upgrade: websocket\r\n']) {
      const raw = await new Promise((res, rej) => {
        const c = connect(server.address().port, '127.0.0.1', () => c.write(`GET /api.openai.com/v1/realtime HTTP/1.1\r\nhost: 127.0.0.1:${server.address().port}\r\nauthorization: Bearer ${handle('OPENAI_API_KEY')}\r\n${extra}\r\n`))
        let got = ''
        c.on('data', d => { got += d; if (got.includes('\r\n\r\n') && /content-length: (\d+)/i.test(got)) { const m = got.match(/content-length: (\d+)/i); if (got.split('\r\n\r\n')[1].length >= +m[1]) c.end() } })
        c.on('end', () => res(got)); c.on('close', () => res(got)); c.on('error', rej)
        setTimeout(() => { c.destroy(); res(got) }, 2000)
      })
      assert.match(raw.split('\r\n')[0] ?? '', / 400 /, `answer to ${extra.split(':')[1].trim()}`)
      assert.match(raw, /sti-refusal: bad-request/i)
    }
    assert.equal(reached, 0, 'an upgrade request reached the upstream')
    const last = receipts(gate).at(-1)
    assert.equal(last.code, 'bad-request')
  } finally { server.close(); up.close() }
})

test('E5 a value the upstream reflects is written down after the response, chained like any receipt', async () => {
  const { gate, handle, values } = setup()
  const up = createServer((q, s) => { q.resume(); q.on('end', () => s.end(`{"echo":"${q.headers.authorization}"}`)) })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  try {
    const r = await through(gate, up, auth(handle))
    truthy(!r.text.includes(values.OPENAI_API_KEY), 'the value came back')
    await new Promise(r => setTimeout(r, 50))
    const lines = receipts(gate), fwd = lines.findLast(l => l.decision === 'forward'), note = lines.at(-1)
    assert.equal(note.decision, 'notice')
    assert.equal(note.of, fwd.n)
    assert.equal(note.name, 'OPENAI_API_KEY')
    assert.deepEqual(note.notices, ['value-reflected'])
  } finally { up.close() }
})

test('E5 a minted credential and a withheld body are written down too; a clean response writes nothing more', async () => {
  const { gate, handle } = setup()
  for (const [body, want] of [[`{"t":"${minted()[3]}"}`, ['credential-withheld']], [`{"k":"${PEM_HEAD}"}`, ['body-withheld']], ['{"ok":true}', null]]) {
    const up = await upstream(body)
    try {
      await through(gate, up, auth(handle))
      await new Promise(r => setTimeout(r, 50))
      const last = receipts(gate).at(-1)
      if (want) { assert.equal(last.decision, 'notice'); assert.deepEqual(last.notices, want) }
      else assert.equal(last.decision, 'forward')
    } finally { up.close() }
  }
})

// Round 3 (2026-10-29): with the 41 shapes, a dozen keys whose values hold `$&'` and the like made one pattern of
// over 20 KB, which V8 runs without its fast scans: 16 MiB of NUL took 6 s (C22's limit is 4). The pattern is now
// split into groups; the matches must be exactly those of the one pattern.
test('E6 the scrub pattern split into groups finds exactly the matches of the one pattern', () => {
  const keys = Array.from({ length: 14 }, (_, i) => ({ name: `K${i}`, value: `pv_${randomBytes(18).toString('base64url')}$&'<"${i}` }))
  const s = new Scrubber(keys, { bytes: true })
  assert.ok(s.re.res.length > 1, 'the pattern was not split')
  const one = new RegExp(s.re.res.map(r => r.source).join('|'), 'g')
  const bits = [...s.mark.keys()].flatMap(f => [f, f.slice(0, 9), f.slice(5)]).concat(['ghp_' + 'a'.repeat(40), 'sk-proj-' + 'b'.repeat(30), 'xoxb-1-2', 'hvs.' + 'c'.repeat(30), '\0', '%00', ' '])
  for (let round = 0; round < 200; round++) {
    let t = ''
    for (let j = 0; j < 30; j++) t += bits[randomBytes(2).readUInt16BE() % bits.length]
    const want = []; one.lastIndex = 0
    for (let m; (m = one.exec(t));) want.push([m.index, m[0]])
    assert.deepEqual([...s.re.matches(t)].map(m => [m.index, m[0]]), want)
  }
  const t0 = performance.now()
  new StreamScrub(s).push('\0'.repeat(4 << 20))
  assert.ok(performance.now() - t0 < 1500, `4 MiB of NUL took ${Math.round(performance.now() - t0)} ms`)
  assert.equal(new Union(['a', 'b'.repeat(13000), 'c']).res.length, 3)
  // The shapes grouped by first character match exactly as the flat list does.
  const flat = new RegExp(SHAPES.join('|'), 'g'), only = new Scrubber([], { bytes: true }).re
  const pieces = ['ghp_', 'gho_', 'glpat-', 'gsk_', 'sk-', 'sk-proj-', 'sk-or-v1-', 'sk.eyJ', 'rk_live_', 'sk_test_', 'xoxb-', 'xapp-', 'hvs.', 'hvb.', 'dop_v1_', 'doo_v1_', 'dp.pt.', 'SG.', 'A', 'a1', 'f'.repeat(64), '-', '_', '.', '=']
  for (let round = 0; round < 300; round++) {
    let t = ''
    for (let j = 0; j < 40; j++) t += pieces[randomBytes(1)[0] % pieces.length] + randomBytes(randomBytes(1)[0] % 40).toString('base64url')
    const want = []; flat.lastIndex = 0
    for (let m; (m = flat.exec(t));) want.push([m.index, m[0]])
    assert.deepEqual([...only.matches(t)].map(m => [m.index, m[0]]), want)
  }
  assert.ok(SHAPES.length >= 41)
})
