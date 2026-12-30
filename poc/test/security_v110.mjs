import test from 'node:test'
import assert from 'node:assert/strict'
import { Scrubber, StreamScrub, WITHHELD } from '../scrub.mjs'
import { listedRefusal } from '../runner.mjs'
import { assertPublicHost, isPublicIP } from '../server.mjs'

test('v1.1: composed base64 encodings are caught by buffered and streamed scrub', () => {
  // Base64 of 0x3F 0x3F 0x3E ('??>') produces 'Pz8+'; 0xFF/0xFE produces '/' and '+'.
  const val = 'hp_sec_???___>>>___99887766_v11!'
  const b64 = Buffer.from(val, 'utf8').toString('base64')
  assert.ok(b64.includes('+') || b64.includes('='))
  // Pick a second value guaranteed to emit '/' in standard base64 (ASCII '~?' -> fn8, '??' -> Pz8, '?_?' -> P18/, etc.)
  const valSlash = 'hp_sec_~~~///>>>_?_99887766_v11!'
  const b64Slash = Buffer.from(valSlash, 'utf8').toString('base64')
  assert.ok(b64Slash.includes('/') && b64Slash.includes('+'), `expected / and + in ${b64Slash}`)
  const sc = new Scrubber([{ name: 'API_KEY', value: valSlash }])
  const cases = [
    ['json_escaped_b64_slash', `{"d":"${b64Slash.replaceAll('/', '\\/')}"}`],
    ['url_encoded_b64', `q=${encodeURIComponent(b64Slash)}`],
    ['mime_wrapped_b64', `${b64Slash.slice(0, 12)}\r\n${b64Slash.slice(12, 24)}\r\n${b64Slash.slice(24)}`],
    ['json_escaped_mime_b64', `{"d":"${b64Slash.slice(0, 12)}\\r\\n${b64Slash.slice(12)}"}`],
  ]
  for (const [name, body] of cases) {
    assert.equal(sc.scrub(body), WITHHELD, `${name} bypassed buffered scrub`)
    const st = new StreamScrub(sc.forBytes())
    assert.throws(() => {
      st.push(Buffer.from(body, 'utf8').toString('latin1'))
      st.end()
    }, `${name} bypassed stream scrub`)
  }
})

test('v1.1: egress SSRF guard rejects non-public and dual-record DNS rebinding IPs', async () => {
  for (const ip of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1',
    // An IPv4 address inside an IPv6 one (6to4, Teredo, IPv4-compatible), and what is set aside (2026-12-22).
    '192.88.99.1', '192.0.0.8', '2002:7f00:1::', '2002:808:808::1', '2001:0:7f00:1::1', '2001:2::1', '2001:10::1', '2001:1ff::1', '2001:db8::1', '3fff::1', '3fff:fff::1', '5f00::1', '::7f00:1', '::808:808', '64:ff9b::808:808', '64:ff9b:1::1', '100::1', '100:0:0:1::1', 'fec0::1', 'ff02::1', '4000::1', '1fff::1']) {
    assert.equal(isPublicIP(ip), false, `${ip} must not be public`)
  }
  for (const ip of ['1.1.1.1', '8.8.8.8', '2606:4700:4700::1111', '2001:200::1', '2001:4860:4860::8888', '2003::1', '2a00:1450:4001::1', '3ffe::1', '192.88.98.1']) {
    assert.equal(isPublicIP(ip), true, `${ip} must be public`)
  }
  await assert.rejects(() => assertPublicHost('127.0.0.1'))
  await assert.rejects(() => assertPublicHost('rebind.example', async () => [{ address: '1.1.1.1' }, { address: '127.0.0.1' }]))
  await assert.doesNotReject(() => assertPublicHost('public.example', async () => [{ address: '1.1.1.1' }]))
})

test('v1.1: sqlite3 tracks -screenwidth/-key and blocks -interactive', () => {
  assert.ok(listedRefusal('sqlite3', ['app.db', '-screenwidth', '80'], '/tmp'))
  assert.ok(listedRefusal('sqlite3', ['app.db', '-key', 'secret'], '/tmp'))
  assert.ok(listedRefusal('sqlite3', ['app.db', '-interactive', 'select 1;'], '/tmp'))
  assert.equal(listedRefusal('sqlite3', ['-screenwidth', '80', 'app.db', 'select 1;'], '/tmp'), null)
})

test('v1.0.1: real egress guards the connection itself, not only a lookup before it (RT-09)', async () => {
  const { guardEgressLookup, sendUpstream, realDial } = await import('../server.mjs')
  // Every spelling of an IPv4-mapped loopback is the loopback (Go's netip Unmap does the same).
  for (const ip of ['::ffff:7f00:1', '0:0:0:0:0:ffff:7f00:1', '[::ffff:a00:1]', '::FFFF:127.0.0.1']) assert.equal(isPublicIP(ip), false, ip)
  assert.equal(isPublicIP('::ffff:808:808'), true)
  // A resolver that answers public first and private on the connection's own lookup (DNS rebinding).
  let calls = 0
  const fake = { lookup: (host, opts, cb) => { calls++; const a = calls === 1 ? '1.1.1.1' : '127.0.0.1'; opts?.all ? cb(null, [{ address: a, family: 4 }]) : cb(null, a, 4) } }
  guardEgressLookup(fake)
  guardEgressLookup(fake) // once only
  const got = await new Promise(r => fake.lookup('rebind.example', {}, (e, a) => r(e ?? a)))
  assert.equal(got, '1.1.1.1')
  const second = await new Promise(r => fake.lookup('rebind.example', { all: true }, (e, a) => r(e ?? a)))
  assert.ok(second instanceof Error && /non-public/.test(second.message), 'the connection-time lookup must refuse the private answer')
  // The real entry points use realDial, so the guard runs: a loopback target is refused before any connection.
  await assert.rejects(() => sendUpstream({ url: 'https://127.0.0.1:1/x', headers: [] }, { method: 'GET', dial: realDial }), /non-public/)
})
