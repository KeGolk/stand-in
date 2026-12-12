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
  for (const ip of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1']) {
    assert.equal(isPublicIP(ip), false, `${ip} must not be public`)
  }
  for (const ip of ['1.1.1.1', '8.8.8.8', '2606:4700:4700::1111']) {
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
