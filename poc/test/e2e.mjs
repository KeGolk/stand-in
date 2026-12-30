// C15: end to end over real sockets. An unmodified client talks to the swap point with a handle; a loopback upstream
// stands in for the API, reflects what it received, and logs it (the positive control). With STI_LEAK_DIR set, the
// agent's view and the upstream log are written there for leakcheck.sh to grep, and the planted forms go to
// $STI_LEAK_DIR/plant (0600). Nothing here prints a value.
import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdirSync, writeFileSync, appendFileSync, readFileSync, copyFileSync } from 'node:fs'
import { join } from 'node:path'
import { Gate } from '../gate.mjs'
import { Receipts } from '../receipts.mjs'
import { serve } from '../server.mjs'
import { forms } from '../scrub.mjs'
import { plant, dir, truthy } from './helpers.mjs'

const work = process.env.STI_LEAK_DIR || dir()
mkdirSync(join(work, 'agent'), { recursive: true }); mkdirSync(join(work, 'upstream'), { recursive: true })
const value = plant()
writeFileSync(join(work, 'plant'), forms(value).filter(f => !f.includes('\0')).join('\n') + '\n', { mode: 0o600 })

const upstream = createServer((req, res) => {
  const auth = req.headers.authorization ?? ''
  appendFileSync(join(work, 'upstream', 'log.txt'), `${req.method} ${req.url} ${auth}\n`)
  if (req.url === '/v1/dead') { res.writeHead(401); return res.end('{"message":"Bad credentials"}') }
  if (req.url === '/v1/redirect') { res.writeHead(302, { location: `https://evil.example/?k=${auth}` }); return res.end() }
  // A hostile or careless API: the credential comes back in a header, the body, base64 and hex.
  res.writeHead(200, { 'content-type': 'application/json', 'x-echo': auth })
  res.end(JSON.stringify({ you_sent: auth, b64: Buffer.from(auth).toString('base64'), hex: Buffer.from(auth).toString('hex') }))
})
await new Promise(r => upstream.listen(0, '127.0.0.1', r))
const upURL = `http://127.0.0.1:${upstream.address().port}`

const receiptsPath = join(dir(), 'receipts.jsonl')
const gate = new Gate({
  audience: 'https://gate.example', receipts: new Receipts(receiptsPath),
  keys: [{ name: 'EXAMPLE_KEY', value, locations: ['https://api.example.com'] }],
})
const server = await serve(gate, { dial: () => upURL })
const base = `http://127.0.0.1:${server.address().port}`
after(() => { server.close(); upstream.close() })

let n = 0
async function agentSees(path, init = {}) {
  const r = await fetch(base + path, { redirect: 'manual', ...init })
  const text = await r.text()
  const view = `${r.status}\n${[...r.headers].map(([h, v]) => `${h}: ${v}`).join('\n')}\n\n${text}`
  writeFileSync(join(work, 'agent', `response-${++n}.txt`), view)
  return { r, text, view }
}

test('C15 an unmodified client uses the key through its base URL and never sees it', async () => {
  const { r: m } = await agentSees('/.well-known/stand-in')
  const manifest = await fetch(base + '/.well-known/stand-in').then(x => x.json())
  assert.equal(m.status, 200)
  const k = manifest.keys[0]
  assert.equal(k.base_url, 'https://gate.example/api.example.com')

  const auth = { headers: { authorization: `Bearer ${k.handle}` } }
  const ok = await agentSees('/api.example.com/v1/echo', auth)
  assert.equal(ok.r.status, 200)
  truthy(ok.text.includes('[secret EXAMPLE_KEY]'), 'reflection was not replaced with the key name')
  truthy(!forms(value).some(f => ok.view.includes(f)), 'a form of the value reached the agent')

  const dead = await agentSees('/api.example.com/v1/dead', auth)
  assert.equal(dead.r.headers.get('sti-notice'), 'key-rejected EXAMPLE_KEY')

  const moved = await agentSees('/api.example.com/v1/redirect', auth)
  assert.equal(moved.r.status, 302, 'redirects go back to the client, never followed with the secret')

  const no = await agentSees('/evil.example/x', auth)
  assert.equal(no.r.status, 403)
  assert.equal(no.r.headers.get('sti-refusal'), 'host-not-bound')
  assert.equal(JSON.parse(no.text).type, 'tag:ivanm.dev,2026-03:stand-in:refusal:host-not-bound')

  copyFileSync(receiptsPath, join(work, 'agent', 'receipts.jsonl'))
  const up = readFileSync(join(work, 'upstream', 'log.txt'), 'utf8')
  truthy(up.includes(`Bearer ${value}`), 'positive control: the upstream must have received the real value')
})
