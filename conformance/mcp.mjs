#!/usr/bin/env node
// Conformance for the MCP binding (Stand-in section 7.3):
//   node mcp.mjs                                  the Node reference (../poc/mcp.mjs)
//   node mcp.mjs -- ./my-mcp-server --config {config}
// Speaks newline-delimited JSON-RPC over the server's stdio, with the same recording upstream as run.mjs, and ends
// with a leak check over every tool result and the server's stderr. Never prints a value.
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { readFileSync, writeFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import { Upstream, Approver, scratch, leaks, plant, sha, track, longestRun } from './harness.mjs'
import { signV4 } from '../poc/sigv4.mjs'
import { checkDiscovery } from './mcp-discovery.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const dash = process.argv.indexOf('--')
const command = dash >= 0 ? process.argv.slice(dash + 1) : ['node', join(here, '..', 'poc', 'mcp.mjs'), '--config', '{config}']
const work = scratch(), up = await new Upstream().start(), approver = await new Approver().start()
const allKeys = [
  { name: 'GITHUB_TOKEN', value: plant(), locations: ['https://api.github.com'], actions: ['GET'], paths: ['/repos/'] },
  { name: 'MAPS_KEY', value: plant(), locations: ['https://maps.example.com'], site: { query: 'key' } },
  { name: 'DENY_KEY', value: plant(), locations: ['https://deny.example.com'], deny_paths: ['/v1/tokens', '/accounts/*/keys'], withhold_fields: ['value', 'secret'] },
  { name: 'AWS_S3', value: plant(), locations: ['https://s3.eu-central-1.amazonaws.com'], site: { sigv4: { access_key_id: 'AKIDCONFORMANCE0002', region: 'eu-central-1', service: 's3' } } },
  { name: 'ASK_KEY', value: plant(), locations: ['https://ask.example.com'], approval: 'writes' },
  // Letters only, so that the value could stand where an HTTP method stands (M10).
  { name: 'WORD_KEY', value: [...randomBytes(40)].map(b => String.fromCharCode(97 + b % 26)).join(''), locations: ['https://word.example.com'] },
  // A letter past ASCII, which a server can write in other ways than it was sent (M5, 7.5).
  { name: 'ACUTE_KEY', value: 'pv' + randomBytes(4).toString('hex') + '\u00e9' + randomBytes(16).toString('hex'), locations: ['https://acute.example.com'] },
]
// Keys for features added after the first suite. A server that will not start with one (as it must refuse a member
// it does not know) is started without it, so the rest can still be scored; the cases that need it fail.
const FEATURES = { DENY_KEY: 'deny_paths and withhold_fields (5.3, 7.5)', AWS_S3: 'SigV4 sites (5.2)' }
const spawnWith = (keys, tag) => {
  const cfgPath = join(work.dir, `config-${tag}.json`)
  const config = { standin_harness: 1, audience: 'https://mcp.gate.example', upstream: up.url, approver: { url: approver.url, device_keys: [] }, receipts: { path: join(work.dir, `receipts-${tag}.jsonl`), key_hex: randomBytes(32).toString('hex') }, keys }
  writeFileSync(cfgPath, JSON.stringify(config), { mode: 0o600 })
  const c = spawn(command[0], command.slice(1).map(a => a.replaceAll('{config}', cfgPath)), { stdio: ['pipe', 'pipe', 'pipe'], detached: process.platform !== 'win32', windowsHide: true })
  c.stop = track(c)
  c.receiptsPath = config.receipts.path
  return c
}
// Whether a server started with these keys is still running after a second (an MCP server prints nothing first).
const stays = async (keys, tag) => {
  const c = spawnWith(keys, tag)
  const died = await new Promise(r => { const t = setTimeout(() => r(false), 1000); c.on('exit', () => { clearTimeout(t); r(true) }) })
  c.stop()
  return !died
}
const dropped = new Map()
if (!(await stays(allKeys, 'probe-all'))) {
  const base = allKeys.filter(k => !FEATURES[k.name])
  for (const k of allKeys.filter(k => FEATURES[k.name])) if (!(await stays([...base, k], `probe-${k.name}`))) dropped.set(k.name, FEATURES[k.name])
  console.log(`the server would not start with every key; started without the keys for ${[...new Set(dropped.values())].join('; ')}\n`)
}
const keys = allKeys.filter(k => !dropped.has(k.name))
const need = n => { if (dropped.has(n)) throw new Failed(`the server would not start with ${n}, so this case cannot run (${dropped.get(n)})`) }
const child = spawnWith(keys, 'run')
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
const check = (c, msg) => { if (!c) throw new Failed(msg) }
const cases = [
  ['M1', 'per-request discovery, legacy initialize and tools/list name list_keys and http_request, with input schemas; JSON-RPC errors leave it answering', async () => {
    const supported = await checkDiscovery(rpc, check)
    const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'stand-in-conformance', version: '1' } })
    check(init.result?.capabilities?.tools, 'no tools capability')
    check(supported.includes(init.result.protocolVersion) && init.result.protocolVersion <= '2025-11-25', 'initialize must negotiate a handshake-era revision')
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n')
    const tools = (await rpc('tools/list', {})).result?.tools ?? []
    for (const n of ['list_keys', 'http_request']) check(tools.some(t => t.name === n && t.inputSchema?.type === 'object'), `${n} missing or without a schema`)
    // JSON-RPC errors, and the server still answers after each.
    check((await rpc('no/such/method', {})).error?.code === -32601, 'an unknown method is not -32601')
    const unknownTool = await rpc('tools/call', { name: 'read_value', arguments: {} })
    check(unknownTool.error?.code === -32602 || unknownTool.result?.isError === true, 'an unknown tool was not refused')
    const before = seen.length
    child.stdin.write('{"jsonrpc":"2.0","id":\n')
    await new Promise(r => setTimeout(r, 300))
    check(seen.slice(before).some(l => { try { const m = JSON.parse(l); return m.id === null && m.error?.code === -32700 } catch { return false } }), 'a line that is not JSON did not get a -32700 parse error')
    // JSON that is not a request object.
    child.stdin.write('null\n5\n[]\n')
    check((await rpc('tools/list', {})).result?.tools?.length >= 2, 'the server stopped answering after an error')
  }],
  ['M2', 'list_keys gives every key with its handle, site and locations, and no value', async () => {
    const r = await call('list_keys', {})
    const ks = r.structuredContent?.keys ?? []
    check(ks.length === keys.length && ks.every(k => k.handle && k.site && k.locations), 'keys missing or incomplete')
    const d = ks.find(k => k.name === 'DENY_KEY'), a = ks.find(k => k.name === 'AWS_S3'), dk = allKeys.find(k => k.name === 'DENY_KEY')
    if (!dropped.has('DENY_KEY')) check(JSON.stringify(d?.deny_paths) === JSON.stringify(dk.deny_paths) && JSON.stringify(d?.withhold_fields) === JSON.stringify(dk.withhold_fields), 'list_keys does not show deny_paths and withhold_fields')
    if (!dropped.has('AWS_S3')) check(a?.site?.sigv4?.region === 'eu-central-1' && !JSON.stringify(a).includes('AKIDCONFORMANCE0002'), 'list_keys does not show the SigV4 site, or shows its access key id')
  }],
  ['M3', 'http_request puts the value only in the key\'s site upstream, and the result holds none', async () => {
    up.clear()
    const r = await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/kegolk/x', reason: 'test' })
    check(!r.isError && r.structuredContent?.status === 200, `got ${r.isError ? r.structuredContent?.type : r.structuredContent?.status}`)
    const hs = up.seen[0]?.headers ?? []
    check(hs.some((h, i) => i % 2 === 0 && h.toLowerCase() === 'authorization' && hs[i + 1] === `Bearer ${keys[0].value}`), 'the upstream did not get the value in the site')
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
      check(r.isError && r.structuredContent?.type === `tag:ivanm.dev,2026-03:stand-in:refusal:${code}`, `expected ${code}, got ${r.isError ? r.structuredContent?.type : 'a result'}`)
      check(up.seen.length === 0, `${code}: something reached the upstream`)
    }
    const handleElsewhere = await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/x', headers: { 'x-copy': (await call('list_keys', {})).structuredContent.keys[0].handle } })
    check(handleElsewhere.isError, 'a handle the agent put in another header went out')
  }],
  ['M8', 'http_request headers go through the same hop rules as the HTTP binding: an upgrade is refused, hop-by-hop headers and those Connection names are dropped (7.4)', async () => {
    up.clear()
    const u = await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/kegolk/x', headers: { Upgrade: 'websocket', Connection: 'Upgrade' } })
    check(u.isError && u.structuredContent?.type === 'tag:ivanm.dev,2026-03:stand-in:refusal:bad-request', `an upgrade: expected bad-request, got ${u.isError ? u.structuredContent?.type : 'a result'}`)
    check(up.seen.length === 0, 'an upgrade reached the upstream')
    const r = await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/kegolk/x', headers: { Connection: 'x-extra', 'X-Extra': '1', 'Keep-Alive': '5', TE: 'trailers', Expect: '100-continue', 'X-Kept': '1' } })
    check(!r.isError && r.structuredContent?.status === 200, `hop-by-hop headers: got ${r.isError ? r.structuredContent?.type : r.structuredContent?.status}`)
    const names = (up.seen.at(-1)?.headers ?? []).filter((_, i) => i % 2 === 0).map(h => h.toLowerCase())
    check(names.includes('x-kept') && !['x-extra', 'keep-alive', 'te', 'expect'].some(n => names.includes(n)), `went upstream: ${names.filter(n => n.startsWith('x-') || ['keep-alive', 'te', 'expect'].includes(n)).join(', ')}`)
  }],
  ['M5', 'a reflecting upstream does not get the value back to the agent through a tool result, nor in a coding the swap point does not decode', async () => {
    for (const form of ['plain', 'json', 'base64-1', 'hex', 'header', 'half-entities']) {
      const r = await call('http_request', { key: 'GITHUB_TOKEN', url: `https://api.github.com/repos/kegolk/reflect?form=${form}` })
      check(!leaks(JSON.stringify(r), [keys[0].value]), `${form}: the tool result held the value`)
    }
    // A body in a coding the swap point does not decode is withheld here too (7.5, C46).
    for (const form of ['zstd', 'two-headers', 'x-br']) {
      const r = await call('http_request', { key: 'GITHUB_TOKEN', url: `https://api.github.com/repos/kegolk/coded?form=${form}` })
      check(JSON.stringify(r).includes('body-withheld') && !leaks(JSON.stringify(r), [keys[0].value]), `${form}: the coded body was not withheld`)
    }
    // A letter past ASCII, read by the server as Latin-1, or answered in Windows-1252 (7.5, C67).
    const { name, value } = allKeys.find(k => k.name === 'ACUTE_KEY'), after = value.slice(-32)
    for (const form of ['json', 'percent', 'one-byte', 'one-byte-percent', 'one-byte-base64', 'utf16']) {
      const r = JSON.stringify(await call('http_request', { key: name, url: `https://acute.example.com/heard?form=${form}` }))
      check(r.includes(`[secret ${name}]`) && longestRun(r.replaceAll('\\u0000', ''), after) < 8, `${form}: the value with a letter past ASCII was not marked, or part of it came back`)
    }
    // Its base64 in lines, in JSON in JSON, and a new private key in a file as GitHub gives it, wherever in a line it starts
    // (7.5, C68).
    const wrap = s => s.match(/.{1,60}/g).join('\n'), whole = Buffer.from(keys[0].value).toString('base64'), said = async text => {
      up.say = { text }
      return JSON.stringify(await call('http_request', { key: 'GITHUB_TOKEN', url: 'https://api.github.com/repos/kegolk/say' })).replace(/\\+n/g, '')
    }
    check((await said('nothing in lines\nto see')).includes('nothing in linesto see'), 'text without a value did not come back')
    for (const w of [20, 60]) {
      const t = await said(JSON.stringify(JSON.stringify({ a: JSON.stringify({ said: whole.match(new RegExp(`.{1,${w}}`, 'g')).join('\n') }) })))
      check(!t.includes(whole.slice(0, 12)) && !t.includes(whole.slice(-16, -4)), `the value's base64 in lines of ${w}, in JSON three deep, came back`)
    }
    for (let before = 0; before < 45; before++) {
      const b = randomBytes(912).toString('base64'), pem = `-----BEGIN ${'PRIVATE'} KEY-----\n${b.match(/.{1,64}/g).join('\n')}\n-----END PRIVATE KEY-----\n`
      const file = wrap(Buffer.from('#'.repeat(before) + '\n' + pem).toString('base64')), t = await said(JSON.stringify({ content: file }))
      check(!t.includes(file.replaceAll('\n', '').slice(200, 240)), `a new private key ${before} characters into a file came back`)
    }
  }],
  ['M6', 'deny_paths and withhold_fields hold through http_request (sections 5.3 and 7.5)', async () => {
    need('DENY_KEY')
    for (const path of ['/v1/tokens', '/v1/Tokens/abc', '/v1/%74okens', '/accounts/x/keys?page=2']) {
      up.clear()
      const r = await call('http_request', { key: 'DENY_KEY', url: `https://deny.example.com${path}` })
      check(r.isError && r.structuredContent?.type === 'tag:ivanm.dev,2026-03:stand-in:refusal:out-of-scope', `${path}: expected out-of-scope, got ${r.isError ? r.structuredContent?.type : 'a result'}`)
      check(up.seen.length === 0, `${path}: something reached the upstream`)
    }
    for (const form of ['json', 'stream']) {
      const r = await call('http_request', { key: 'DENY_KEY', url: `https://deny.example.com/v1/fields?form=${form}` })
      const body = String(r.structuredContent?.body ?? '')
      check(!r.isError && r.structuredContent?.status === 200, `${form}: got ${r.isError ? r.structuredContent?.type : r.structuredContent?.status}`)
      check(!up.minted.some(t => JSON.stringify(r).includes(t)), `${form}: a withheld field came back in the tool result`)
      check(body.split('[credential]').length - 1 === 3 && body.includes('"valued":"keep"') && body.includes('"x":"value"'), `${form}: the cut changed what it must keep`)
    }
  }],
  ['M7', 'a SigV4 key: http_request goes out signed with the real key; the handle and the value stay out', async () => {
    need('AWS_S3')
    up.clear()
    const body = '{"hello":"mcp"}'
    const r = await call('http_request', { key: 'AWS_S3', url: 'https://s3.eu-central-1.amazonaws.com/my-bucket/m.json', method: 'PUT', headers: { 'content-type': 'application/json' }, body })
    check(!r.isError && r.structuredContent?.status === 200, `got ${r.isError ? r.structuredContent?.type : r.structuredContent?.status}`)
    const rec = up.seen[0], hs = []
    check(rec, 'nothing reached the upstream')
    for (let i = 0; i < rec.headers.length; i += 2) hs.push([rec.headers[i], rec.headers[i + 1]])
    const get = n => hs.filter(([x]) => x.toLowerCase() === n).map(([, v]) => v)
    const [got] = get('authorization'), [date] = get('x-amz-date')
    check(get('authorization').length === 1 && /^AWS4-HMAC-SHA256 Credential=AKIDCONFORMANCE0002\//.test(got ?? ''), 'the upstream Authorization is not a SigV4 one with the real access key id')
    check(get('x-amz-content-sha256')[0] === sha(Buffer.from(body)), 'x-amz-content-sha256 is not the body\'s hash')
    const sign = got.match(/SignedHeaders=([^,]+)/)?.[1].split(';') ?? []
    const want = signV4({ method: 'PUT', host: rec.host, target: rec.target, headers: hs, body: rec.body, accessKeyId: 'AKIDCONFORMANCE0002', secret: allKeys[3].value, region: 'eu-central-1', service: 's3', amzDate: date, sign })
    check(got === want, 'the signature does not verify with the key\'s value')
    const handle = (await call('list_keys', {})).structuredContent.keys.find(k => k.name === 'AWS_S3').handle
    check(!hs.some(([, v]) => v.includes(allKeys[3].value) || v.includes(handle)) && !rec.target.includes(handle), 'the value or the handle went upstream')
    up.clear()
    const t = await call('http_request', { key: 'AWS_S3', url: 'https://s3.eu-central-1.amazonaws.com/my-bucket/m.json', headers: { 'x-amz-security-token': 'x' } })
    check(t.isError && t.structuredContent?.type === 'tag:ivanm.dev,2026-03:stand-in:refusal:site-shape' && up.seen.length === 0, 'a session token was not refused')
  }],
  ['M10', 'http_request takes the URL as it is written and only what its schema names: a fragment, a port or a dot segment is refused, and so is a body, a method or a header that is not a string; a value typed as the method is in no receipt', async () => {
    const url = 'https://api.github.com/repos/kegolk/x'
    for (const [what, args, code] of [
      ['a fragment', { url: url + '#x' }, 'bad-host'], ['userinfo', { url: 'https://a@api.github.com/repos/x' }, 'bad-host'], ['http', { url: 'http://api.github.com/repos/x' }, 'bad-host'],
      ['the default port, another origin than none (7.4)', { url: 'https://api.github.com:443/repos/x' }, 'host-not-bound'], ['a dot segment', { url: 'https://api.github.com/repos/a/../x' }, 'path-not-plain'], ['a space', { url: url + '?q=a b' }, 'path-not-plain'],
      ['a body that is an object', { url, method: 'POST', body: { a: 1 } }, 'bad-request'], ['a method that is a number', { url, method: 5 }, 'bad-request'], ['a header that is a number', { url, headers: { 'x-a': 1 } }, 'bad-request'],
      ['an argument it does not know', { url, timeout: '5' }, 'bad-request'],
    ]) {
      up.clear()
      const r = await call('http_request', { key: 'GITHUB_TOKEN', ...args })
      check(r.isError && r.structuredContent?.type === `tag:ivanm.dev,2026-03:stand-in:refusal:${code}`, `${what}: expected ${code}, got ${r.isError ? r.structuredContent?.type : 'a result'}`)
      check(up.seen.length === 0, `${what}: something reached the upstream`)
    }
    up.clear()
    const blank = await call('http_request', { key: 'GITHUB_TOKEN', url, method: null, headers: null, body: null, reason: null })
    check(!blank.isError && up.seen.length === 1, 'members that are null are not taken as left out')
    // The tool raises a method to upper case, so a value typed there would stand in the receipt with only its case lost.
    const lines = () => readFileSync(child.receiptsPath, 'utf8').trim().split('\n'), before = lines().length
    const typed = keys.find(k => k.name === 'WORD_KEY').value
    await call('http_request', { key: 'GITHUB_TOKEN', url, method: typed })
    const after = lines().slice(before)
    check(after.length === 1 && JSON.parse(after[0]).decision === 'refuse', 'a request with a method of its own has no line of its own in the receipt')
    check(!after.join('').toLowerCase().includes(typed.toLowerCase()), 'a value typed as the method is in the receipt')
  }],
  ['M9', 'a client that gave up while its card was open (notifications/cancelled, or its input closed): a yes that comes after sends nothing; one that waited gets its answer (section 8)', async () => {
    const wait = ms => new Promise(r => setTimeout(r, ms))
    const ask = id => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'http_request', arguments: { key: 'ASK_KEY', url: 'https://ask.example.com/pay', method: 'POST', body: '1' } } }) + '\n'
    // Asks on `c`, does `leave` once the card is open, says yes 300 ms later and gives the receipt line that follows.
    const left = async (c, id, leave) => {
      const lines = () => { try { return work.read(c.receiptsPath).toString().trim().split('\n').filter(Boolean) } catch { return [] } }
      const before = lines().length
      up.clear(); approver.cards = []
      approver.answer = async card => { leave(); await wait(300); return { body: { decision: 'allow', digest: card.digest } } }
      c.stdin.write(ask(id))
      for (let i = 0; i < 50 && lines().length === before; i++) await wait(100)
      await wait(200)
      check(approver.cards.length === 1 && lines().length > before, `${approver.cards.length} cards and ${lines().length - before} receipt lines, not one of each`)
      return JSON.parse(lines()[before])
    }
    const judge = (how, l) => {
      check(up.seen.length === 0, `the client ${how} while the card was open, and the approved write went out`)
      check(l.decision === 'refuse' && l.code === 'approval-timeout' && l.approved === approver.cards[0].digest, `the client ${how}: the receipt says ${l.decision} ${l.code ?? ''}`)
    }
    const cancel = requestId => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'timed out' } }) + '\n')
    judge('cancelled its request', await left(child, 'gone-1', () => cancel('gone-1')))
    // Another request's id cancels nothing, and the same id used again after a cancelled one is a new request.
    const other = await left(child, 'gone-2', () => { cancel('gone-1'); cancel(2); cancel(null) })
    check(other.decision === 'forward' && up.seen.length === 1, `cancelling other requests stopped this one: ${other.code ?? other.decision}`)
    const reused = await left(child, 'gone-1', () => {})
    check(reused.decision === 'forward' && up.seen.length === 1, `a new request with the id of a cancelled one: ${reused.code ?? reused.decision}`)
    approver.answer = async card => ({ body: { decision: 'allow', digest: card.digest } })
    const stayed = await call('http_request', { key: 'ASK_KEY', url: 'https://ask.example.com/pay', method: 'POST', body: '1' })
    check(!stayed.isError && stayed.structuredContent?.status === 200, 'a client that waited did not get its answer')
    const c = spawnWith(keys, 'gone')
    c.stdout.on('data', d => seen.push(String(d)))
    try { judge('closed the server\'s input', await left(c, 'gone-3', () => c.stdin.end())) } finally { c.stop(); approver.answer = () => ({ status: 408 }) }
  }],
]

let pass = 0, fail = 0
for (const [id, title, fn] of cases) {
  try { await fn(); pass++; console.log(`ok      ${id}  ${title}`) }
  catch (e) { fail++; console.log(`not ok  ${id}  ${title}\n        ${e instanceof Failed ? e.message : 'error: ' + String(e.message).slice(0, 200)}`) }
}
child.stop(); up.stop(); approver.stop()
await new Promise(r => setTimeout(r, 100))
const values = allKeys.map(k => k.value)
const receiptsText = (() => { try { return work.read(child.receiptsPath).toString() } catch { return '' } })()
const leak = seen.some(l => leaks(l, values)) || leaks(stderr, values) || leaks(receiptsText, values)
// The positive control is the judge itself finding every value in a record known to hold it (the keys the suite
// wrote into the config), and verifying receipts were actually read and checked.
const control = allKeys.every(k => leaks(JSON.stringify(k), [k.value])) && receiptsText.length > 0
console.log(`\nleak check: ${seen.length} lines from the server, stderr and receipts, hits ${leak ? 'FOUND' : 0}; positive control ${control ? 'found' : 'MISSING'}`)
await work.remove()
const ok = fail === 0 && !leak && control && dropped.size === 0
console.log(`${pass} passed, ${fail} failed; ${ok ? 'CONFORMS' : 'DOES NOT CONFORM'}`)
process.exit(ok ? 0 : 1)
