// Real egress (section 7.7): with no harness upstream the swap point reaches the real hosts. Its start stops while
// the environment sets a trust root, a proxy or a TLS setting, and a host that answers in the clear gets no request.
// Values are planted and never printed. The first two failed against commit 3594d5f; the third guards what fetch
// already does.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setup, truthy, dir, plant } from './helpers.mjs'
import { serve } from '../server.mjs'
import { EGRESS_ENV, egressReady } from '../config.mjs'

const here = fileURLToPath(new URL('..', import.meta.url))
const clean = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !EGRESS_ENV.includes(k)))

test('the start stops while a variable sets a trust root, a proxy or a TLS setting', () => {
  for (const v of EGRESS_ENV) assert.throws(() => egressReady({ [v]: '' }), e => e.message.startsWith(`${v} is set`), v)
  egressReady({ HTTPS_PROXY: 'http://127.0.0.1:9', PATH: '/usr/bin' })   // the control: proxies Node's fetch never reads
})

// Starts the HTTP binding with a config that has no upstream; resolves with its exit code and output, or 'listening'.
function start(env) {
  const d = dir(), p = join(d, 'cfg.json')
  writeFileSync(p, JSON.stringify({ standin_harness: 1, audience: 'https://a.gate.example', receipts: { path: join(d, 'r.jsonl') },
    keys: [{ name: 'REAL_KEY', value: plant(), locations: ['https://api.real.example'] }] }))
  return new Promise(resolve => {
    const c = spawn(process.execPath, [join(here, 'standin-gate.mjs'), '--config', p], { env, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = '', err = ''
    c.stdout.on('data', b => { out += b; if (out.includes('listening')) { c.kill(); resolve({ listening: true }) } })
    c.stderr.on('data', b => { err += b })
    c.on('exit', code => resolve({ code, err }))
  })
}

test('the HTTP binding with no upstream refuses to start with SSL_CERT_FILE set, and starts without it', async () => {
  const r = await start({ ...clean(), SSL_CERT_FILE: '/dev/null' })
  truthy(r.code === 2 && r.err.includes('refusing to start: SSL_CERT_FILE is set'), `exit ${r.code}`)
  const ok = await start(clean())
  truthy(ok.listening, `a clean environment: exit ${ok.code}`)
})

test('a host that answers in the clear gets no request and nothing of the value', async () => {
  const got = []
  const plain = createServer(s => { s.on('data', b => got.push(b)); s.on('error', () => {}); setTimeout(() => s.destroy(), 2000) })
  await new Promise(r => plain.listen(0, '127.0.0.1', r))
  const host = `localhost:${plain.address().port}`
  const v = plant()
  const { gate, handle } = setup({ keys: [{ name: 'REAL_KEY', value: v, locations: [`https://${host}`] }] })
  const server = await serve(gate, { dial: o => o, port: 0 })
  try {
    const r = await fetch(`http://127.0.0.1:${server.address().port}/${host}/v1/items`, { headers: { authorization: `Bearer ${handle('REAL_KEY')}` } })
    await r.text()
    const seen = Buffer.concat(got)
    truthy(r.status === 502, `got ${r.status}`)
    truthy(!seen.includes('GET /') && !seen.includes('Bearer'), 'a request went in the clear')
    truthy(!seen.includes(v), 'the value went in the clear')
  } finally { server.close(); plain.close() }
})
