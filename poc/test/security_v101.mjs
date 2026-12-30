// Failing-first regression tests for Stand-in v1.0.1 security hardening fixes
// (CRIT-08, HIGH-02, HIGH-03, HIGH-04, HIGH-09, HIGH-10, HIGH-13).
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, chmodSync, rmSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { execFileSync, spawn } from 'node:child_process'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { createHash, randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { Gate, plainPath } from '../gate.mjs'
import { denied } from '../grant.mjs'
import { Receipts, verify } from '../receipts.mjs'
import { decodedView } from '../scrub.mjs'
import { responseHeaders } from '../server.mjs'
import { fromConfig } from '../config.mjs'
import { decideRun, listedRefusal, runPolicy } from '../runner.mjs'
import { newKey } from '../jose.mjs'
import { issue } from '../grant.mjs'
import { prove } from '../dpop.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const sha256 = b => createHash('sha256').update(b).digest('hex')

describe('Stand-in v1.0.1 security hardening', () => {
  it('CRIT-08: decideRun omits symlink directory from PATH (no sibling hijack)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sti-v101-path-'))
    try {
      const realDir = join(dir, 'real')
      const linkDir = join(dir, 'untrusted')
      mkdirSync(realDir)
      mkdirSync(linkDir)
      const bin = join(realDir, 'deploytool')
      writeFileSync(bin, '#!/bin/sh\necho ok\n')
      chmodSync(bin, 0o755)
      const realBin = realpathSync(bin)
      const link = join(linkDir, 'deploytool')
      symlinkSync(realBin, link)
      const pin = `sha256:${sha256(readFileSync(realBin))}`
      const keys = runPolicy({ keys: [{ name: 'DEPLOY_KEY', value: 'v101-secret-value-1234', programs: [{ path: realBin, pin }] }] })
      const d = decideRun(keys, { names: ['DEPLOY_KEY'], argv: [link, 'status'], env: { PATH: '/usr/bin:/bin' }, cwd: dir })
      assert.ok(!d.refuse, `unexpected refusal: ${JSON.stringify(d.refuse)}`)
      const dirs = d.env.PATH.split(':')
      assert.ok(dirs.includes(dirname(realBin)), 'PATH must include real program directory')
      assert.ok(!dirs.includes(linkDir) && !dirs.includes(realpathSync(linkDir)), `PATH must NOT include untrusted symlink directory: ${d.env.PATH}`)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('CRIT-08: gh short-flag clustering (-iq) cannot bypass --jq env check', () => {
    assert.ok(listedRefusal('gh', ['api', '/user', '-iq', '$ENV.GH_TOKEN'], '/tmp'), 'gh -iq $ENV must be refused')
    assert.ok(listedRefusal('gh', ['api', '/user', '-iq$ENV.GH_TOKEN'], '/tmp'), 'gh -iq$ENV attached must be refused')
    assert.ok(listedRefusal('gh', ['api', '/user', '-iXq', 'env'], '/tmp'), 'gh -iXq env must be refused')
    assert.equal(listedRefusal('gh', ['api', '/user', '-iq', '.login'], '/tmp'), null, 'benign -iq .login allowed')
  })

  it('CRIT-08: mysql refuses --loose-* options and \\G/\\g statement terminators', () => {
    assert.ok(listedRefusal('mysql', ['-e', 'select 1', '--loose-pager=sh'], '/tmp'), '--loose-pager must be refused')
    assert.ok(listedRefusal('mysql', ['-e', 'select 1', '--loose_plugin_dir=/tmp'], '/tmp'), '--loose_plugin_dir must be refused')
    assert.ok(listedRefusal('mysql', ['-e', 'select 1', '--loose-pag=sh'], '/tmp'), '--loose-pag prefix must be refused')
    assert.ok(listedRefusal('mysql', ['-e', 'select 1\\G system id'], '/tmp'), '\\G system must be refused')
    assert.ok(listedRefusal('mysql', ['-e', 'select 1\\g system id'], '/tmp'), '\\g system must be refused')
    assert.equal(listedRefusal('mysql', ['-e', 'select 1\\G'], '/tmp'), null, 'benign \\G allowed')
  })

  it('CRIT-08: psql refuses GNU getopt_long prefixes (--fil, --out=|), /dev/stdin, FIFOs, and oversized -f files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sti-v101-psql-'))
    try {
      const evil = join(dir, 'evil.sql')
      writeFileSync(evil, '\\! id\n')
      assert.ok(listedRefusal('psql', [`--fil=${evil}`], dir), '--fil=evil.sql must be checked and refused')
      assert.ok(listedRefusal('psql', ['--fil', evil], dir), '--fil evil.sql must be checked and refused')
      assert.ok(listedRefusal('psql', ['-c', 'select 1', '--out=|sh'], dir), '--out=|sh must be refused')
      assert.ok(listedRefusal('psql', ['-c', 'select 1', '--o=|sh'], dir), '--o=|sh must be refused')
      assert.ok(listedRefusal('psql', ['-f', '/dev/stdin'], dir), '/dev/stdin must be refused')
      assert.ok(listedRefusal('psql', ['-f', '/dev/fd/0'], dir), '/dev/fd/0 must be refused')
      const fifo = join(dir, 'pipe.sql')
      execFileSync('mkfifo', [fifo])
      assert.ok(listedRefusal('psql', ['-f', fifo], dir), 'FIFO to psql -f must be refused without hanging')
      const huge = join(dir, 'huge.sql')
      writeFileSync(huge, 'SELECT 1;\n'.repeat(120_000)) // > 1 MiB
      assert.ok(listedRefusal('psql', ['-f', huge], dir), 'oversized >1 MiB file to psql -f must be refused')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('CRIT-08: sqlite3 counts value-taking options properly (no interactive drop)', () => {
    assert.ok(listedRefusal('sqlite3', ['-separator', ',', 'app.db'], '/tmp'), '-separator x app.db must be refused (no SQL)')
    assert.ok(listedRefusal('sqlite3', ['-nullvalue', 'NULL', 'app.db'], '/tmp'), '-nullvalue x app.db must be refused')
    assert.ok(listedRefusal('sqlite3', ['-lookaside', '100', '100', 'app.db'], '/tmp'), '-lookaside N M app.db must be refused')
    assert.equal(listedRefusal('sqlite3', ['-separator', ',', 'app.db', 'select 1'], '/tmp'), null, '-separator x app.db SQL allowed')
    assert.ok(listedRefusal('sqlite3', ['-separator', ',', 'app.db', '.shell id'], '/tmp'), 'dot command after -separator refused')
  })

  it('HIGH-02: duplicate Content-Type headers are refused with bad-request', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sti-v101-ct-'))
    try {
      const receipts = new Receipts(join(dir, 'r.jsonl'), { key: randomBytes(32) })
      const custodian = { id: 'https://cust.example', ...newKey() }
      const holder = newKey()
      const gate = new Gate({
        audience: 'https://gate.example', anchor: { id: custodian.id, jwk: custodian.jwk }, receipts,
        keys: [{ name: 'API_KEY', value: 'v101-secret-value-1234', locations: ['https://api.example'] }],
      })
      const h = gate.manifest().keys[0].handle
      const r1 = await gate.decide({
        method: 'POST', host: 'api.example', path: '/v1/items', body: Buffer.from('{"a":1}'),
        headers: [['Authorization', `Bearer ${h}`], ['Content-Type', 'application/json'], ['Content-Type', 'text/plain']],
      })
      assert.equal(r1.refuse?.code, 'bad-request', 'local duplicate Content-Type must be refused')

      const chain = issue({ custodian, audience: 'https://gate.example', holder: holder.jwk, agent: 'a', details: [{ identifier: 'API_KEY', locations: ['https://api.example'] }] })
      const proof = prove({ key: holder, method: 'POST', url: 'https://gate.example/api.example/v1/items', chain, body: Buffer.from('{"a":1}'), contentType: 'application/json' })
      const r2 = await gate.decide({
        method: 'POST', host: 'api.example', path: '/v1/items', body: Buffer.from('{"a":1}'),
        headers: [['Authorization', `Bearer ${h}`], ['Content-Type', 'application/json'], ['Content-Type', 'application/x-www-form-urlencoded']],
        remote: { grant: chain, proof },
      })
      assert.equal(r2.refuse?.code, 'bad-request', 'remote duplicate Content-Type must be refused before rqh')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('HIGH-03: plainPath refuses %3b/%3B and readSegment splits ; after percent-decoding', () => {
    assert.equal(plainPath('/v1/..%3b/admin'), false, '%3b dot bypass must fail plainPath')
    assert.equal(plainPath('/v1/tokens%3Bfoo'), false, '%3B must fail plainPath')
    assert.equal(denied('/v1/tokens%3Bfoo', ['/v1/tokens']), true, 'denied() must match /v1/tokens%3Bfoo')
    assert.equal(denied('/v1/tokens%3bbar', ['/v1/tokens']), true, 'denied() must match /v1/tokens%3bbar')
  })

  it('HIGH-09/10/13: fromConfig checks falsy upstream and forwards max_body; decodedView decodes \\0; responseHeaders strips STI-*', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sti-v101-cfg-'))
    try {
      const cfgPath = join(dir, 'c.json')
      writeFileSync(cfgPath, JSON.stringify({
        standin_harness: 1, audience: 'https://g.example', upstream: null, max_body: 2 << 20,
        receipts: { path: join(dir, 'r.jsonl'), key_hex: randomBytes(32).toString('hex') },
        keys: [{ name: 'K1', value: 'v101-secret-value-1234', locations: ['https://api.example'] }],
      }))
      assert.throws(() => fromConfig(cfgPath, { NODE_TLS_REJECT_UNAUTHORIZED: '0' }), /NODE_TLS_REJECT_UNAUTHORIZED/, 'upstream: null must still invoke egressReady')
      const { gate } = fromConfig(cfgPath, {})
      assert.equal(gate.maxBody, 2 << 20, 'max_body from config must be passed to Gate')

      assert.equal(decodedView('abc\\0def'), 'abcdef', 'decodedView must decode JS \\0 escape')

      const fakeUp = { status: 200, headers: new Headers({ 'x-ok': '1', 'sti-notice': 'spoofed', 'sti-refusal': 'fake' }) }
      const out = responseHeaders(gate, fakeUp, 'K1', {})
      assert.equal(out['sti-notice'], undefined, 'upstream STI-Notice must be stripped')
      assert.equal(out['sti-refusal'], undefined, 'upstream STI-Refusal must be stripped')
      assert.equal(out['x-ok'], '1')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('HIGH-10: Receipts truncates back to previous size on failed sync', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sti-v101-rcpt-'))
    try {
      const p = join(dir, 'r.jsonl')
      const key = randomBytes(32)
      const r = new Receipts(p, { key, sync: true })
      r.write({ decision: 'forward', method: 'GET', host: 'api.example', path: '/a' })
      const sizeBefore = statSync(p).size
      const headBefore = r.head()
      // Force sync failure by overriding sync hook / fd behavior via an invalid sync error on a real subclass/mock:
      // Test the public hook: if _sync throws, file must be truncated back to sizeBefore!
      r._fsync = () => { throw new Error('EIO simulated') }
      assert.throws(() => r.write({ decision: 'forward', method: 'GET', host: 'api.example', path: '/b' }), /EIO/)
      assert.equal(statSync(p).size, sizeBefore, 'file must be truncated back to pre-write size after failed sync')
      assert.deepEqual(r.head(), headBefore)
      assert.equal(verify(readFileSync(p, 'utf8'), { key, head: headBefore }), -1, 'receipt chain must still verify cleanly')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('HIGH-04: Node MCP binding rejects invalid method and STI-* headers', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sti-v101-mcp-'))
    try {
      const cfgPath = join(dir, 'c.json')
      writeFileSync(cfgPath, JSON.stringify({
        standin_harness: 1, audience: 'https://g.example', upstream: 'http://127.0.0.1:9',
        receipts: { path: join(dir, 'r.jsonl'), key_hex: randomBytes(32).toString('hex') },
        keys: [{ name: 'K1', value: 'v101-secret-value-1234', locations: ['https://api.example'] }],
      }))
      const child = spawn(process.execPath, [join(here, '..', 'mcp.mjs'), '--config', cfgPath], { stdio: ['pipe', 'pipe', 'pipe'] })
      const replies = []
      const done = new Promise(resolve => {
        let buf = ''
        child.stdout.on('data', d => {
          buf += d.toString()
          for (const line of buf.split('\n')) {
            if (line.trim()) replies.push(JSON.parse(line))
          }
          buf = buf.endsWith('\n') ? '' : buf.slice(buf.lastIndexOf('\n') + 1)
          if (replies.length >= 2) resolve()
        })
      })
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'http_request', arguments: { key: 'K1', url: 'https://api.example/x', method: 'GET 1' } } }) + '\n')
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'http_request', arguments: { key: 'K1', url: 'https://api.example/x', headers: { 'STI-Reason': 'spoof' } } } }) + '\n')
      await done
      child.kill()
      assert.equal(replies[0].result?.isError, true)
      assert.equal(replies[0].result?.structuredContent?.type, 'tag:ivanm.dev,2026-03:stand-in:refusal:bad-request')
      assert.equal(replies[1].result?.isError, true)
      assert.equal(replies[1].result?.structuredContent?.type, 'tag:ivanm.dev,2026-03:stand-in:refusal:site-shape')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
})
