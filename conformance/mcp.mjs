#!/usr/bin/env node
// Conformance for the MCP binding (Stand-in section 7.3):
//   node mcp.mjs                                  the Node reference (../poc/mcp.mjs)
//   node mcp.mjs -- ./my-mcp-server --config {config}
// Speaks newline-delimited JSON-RPC over the server's stdio, with the same recording upstream as run.mjs, and ends
// with a leak check over every tool result and the server's stderr. Never prints a value.
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { writeFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import { Upstream, scratch, leaks, plant } from './harness.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const dash = process.argv.indexOf('--')
const command = dash >= 0 ? process.argv.slice(dash + 1) : ['node', join(here, '..', 'poc', 'mcp.mjs'), '--config', '{config}']
const work = scratch(), up = await new Upstream().start()
const keys = [
  { name: 'GITHUB_TOKEN', value: plant(), locations: ['https://api.github.com'], actions: ['GET'], paths: ['/repos/'] },
  { name: 'MAPS_KEY', value: plant(), locations: ['https://maps.example.com'], site: { query: 'key' } },
]
const config = { standin_harness: 1, audience: 'https://mcp.gate.example', upstream: up.url, receipts: { path: join(work.dir, 'receipts.jsonl'), key_hex: randomBytes(32).toString('hex') }, keys }
const cfgPath = join(work.dir, 'config.json')
writeFileSync(cfgPath, JSON.stringify(config), { mode: 0o600 })
const child = spawn(command[0], command.slice(1).map(a => a.replaceAll('{config}', cfgPath)), { stdio: ['pipe', 'pipe', 'pipe'] })
let stderr = ''
child.stderr.on('data', d => { stderr += d })
// If the server dies, say so with its exit status and how much it wrote to stderr; never the stderr itself, which a
// broken server might fill with a value.
let exited = null
child.on('exit', (code, signal) => { exited = signal ?? code; console.log(`the server exited (${exited}) after ${stderr.length} bytes on stderr`) })
const waiting = new Map(), seen = []
let next = 1
createInterface({ input: child.stdout }).on('line', l => { seen.push(l); try { const m = JSON.parse(l); waiting.get(m.id)?.(m); waiting.delete(m.id) } catch { /* judged below */ } })
const rpc = (method, params) => new Promise((resolve, reject) => {
  const id = next++
  waiting.set(id, resolve)
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
  setTimeout(() => reject(new Error(`${method} got no answer in 10 s`)), 10000)
})
const call = (name, args) => rpc('tools/call', { name, arguments: args }).then(m => m.result)

class Failed extends Error {}
let controlSeen = false   // the positive control: the upstream really got the value
const check = (c, msg) => { if (!c) throw new Failed(msg) }
const cases = [
  ['M1', 'initialize and tools/list name list_keys and http_request, with input schemas', async () => {
    const init = await rpc('initialize', { protocolVersion: '2026-07-28', capabilities: {}, clientInfo: { name: 'stand-in-conformance', version: '1' } })
    check(init.result?.capabilities?.tools, 'no tools capability')
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n')
    const tools = (await rpc('tools/list', {})).result?.tools ?? []
    for (const n of ['list_keys', 'http_request']) check(tools.some(t => t.name === n && t.inputSchema?.type === 'object'), `${n} missing or without a schema`)
  }],
  ['M2', 'list_keys gives every key with its handle, site and locations, and no value', async () => {
    const r = await call('list_keys', {})
    const ks = r.structuredContent?.keys ?? []
    check(ks.length === 2 && ks.every(k => k.handle && k.site && k.locations), 'keys missing or incomplete')
  }],
  ['M3', 'http_request puts the value only in the key\'s site upstream, and the result holds none', async () => {
    up.clear()
    const r = await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/kegolk/x', reason: 'test' })
    check(!r.isError && r.structuredContent?.status === 200, `got ${r.isError ? r.structuredContent?.type : r.structuredContent?.status}`)
    const hs = up.seen[0]?.headers ?? []
    check(hs.some((h, i) => i % 2 === 0 && h.toLowerCase() === 'authorization' && hs[i + 1] === `Bearer ${keys[0].value}`), 'the upstream did not get the value in the site')
    controlSeen = true
    const q = await call('http_request', { key: 'MAPS_KEY', url: 'https://maps.example.com/v1/geo?q=paris' })
    check(!q.isError && new URLSearchParams(up.seen.at(-1).target.split('?')[1]).get('key') === keys[1].value, 'the query site was not filled')
  }],
  ['M4', 'refusals are tool errors carrying the problem object', async () => {
    for (const [args, code] of [
      [{ key: 'GITHUB_TOKEN', url: 'https://evil.example/x' }, 'host-not-bound'],
      [{ key: 'GITHUB_TOKEN', url: 'https://api.github.com/orgs/x' }, 'out-of-scope'],
      [{ key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/x', method: 'DELETE' }, 'out-of-scope'],
      [{ key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/x', headers: { 'x-http-method-override': 'DELETE' } }, 'method-override'],
      [{ key: 'GITHUB_TOKEN', url: 'https://api.openai.com/v1/models' }, 'host-not-bound'],
      [{ key: 'MAPS_KEY', url: 'https://maps.example.com/v1/geo?key=mine' }, 'site-shape'],
    ]) {
      up.clear()
      const r = await call('http_request', args)
      check(r.isError && r.structuredContent?.type === `tag:ivanm.dev,2026:stand-in:refusal:${code}`, `expected ${code}, got ${r.isError ? r.structuredContent?.type : 'a result'}`)
      check(up.seen.length === 0, `${code}: something reached the upstream`)
    }
    const handleElsewhere = await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/x', headers: { 'x-copy': (await call('list_keys', {})).structuredContent.keys[0].handle } })
    check(handleElsewhere.isError, 'a handle the agent put in another header went out')
  }],
  ['M5', 'a reflecting upstream does not get the value back to the agent through a tool result', async () => {
    for (const form of ['plain', 'json', 'base64-1', 'hex', 'header', 'half-entities']) {
      const r = await call('http_request', { key: 'GITHUB_TOKEN', url: `https://api.github.com/repos/kegolk/reflect?form=${form}` })
      check(!leaks(JSON.stringify(r), [keys[0].value]), `${form}: the tool result held the value`)
    }
  }],
]

let pass = 0, fail = 0
for (const [id, title, fn] of cases) {
  try { await fn(); pass++; console.log(`ok      ${id}  ${title}`) }
  catch (e) { fail++; console.log(`not ok  ${id}  ${title}\n        ${e instanceof Failed ? e.message : 'error: ' + String(e.message).slice(0, 200)}`) }
}
child.kill(); up.stop()
await new Promise(r => setTimeout(r, 100))
const values = keys.map(k => k.value)
const leak = seen.some(l => leaks(l, values)) || leaks(stderr, values) || leaks((() => { try { return work.read(config.receipts.path).toString() } catch { return '' } })(), values)
const control = controlSeen
console.log(`\nleak check: ${seen.length} lines from the server, stderr and receipts, hits ${leak ? 'FOUND' : 0}; positive control ${control ? 'found' : 'MISSING'}`)
work.remove()
const ok = fail === 0 && !leak && control
console.log(`${pass} passed, ${fail} failed; ${ok ? 'CONFORMS' : 'DOES NOT CONFORM'}`)
process.exit(ok ? 0 : 1)
