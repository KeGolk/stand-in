#!/usr/bin/env node
// The harness stops what it started on every way out: a normal end, a thrown error, SIGTERM, SIGINT and SIGHUP. The
// stand-in IUT here ignores SIGTERM and starts a child of its own that ignores it too, as a wrapper around a gate may
// (Hushporter's `hushporter gate` once did). A stop while the suite runs on must end both too. Exits 0 when nothing is
// left running.
//   node conformance/test/orphans.mjs
import { spawn } from 'node:child_process'
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'standin-orphans-'))
const iut = join(dir, 'iut.mjs'), driver = join(dir, 'driver.mjs')
writeFileSync(iut, `import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
process.on('SIGTERM', () => {})
const g = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: 'ignore' })
writeFileSync(process.argv[2], JSON.stringify([process.pid, g.pid]))
console.log('listening http://127.0.0.1:1')
setInterval(() => {}, 1000)
`)
writeFileSync(driver, `import { launch, scratch } from ${JSON.stringify(join(here, '..', 'harness.mjs'))}
const [mode, pids] = process.argv.slice(2)
const w = scratch()
const i = await launch([process.execPath, ${JSON.stringify(iut)}, pids], {}, w.dir)
if (mode === 'stop') i.stop()
console.log('launched')
if (mode === 'normal') process.exit(0)
if (mode === 'throw') throw new Error('a case broke')
if (mode === 'reject') await Promise.reject(new Error('a case broke'))
setInterval(() => {}, 1000)
`)
const alive = pid => { try { process.kill(pid, 0); return true } catch { return false } }
const sleep = ms => new Promise(r => setTimeout(r, ms))
let bad = 0
for (const mode of ['stop', 'normal', 'throw', 'reject', 'SIGTERM', 'SIGINT', 'SIGHUP']) {
  const pids = join(dir, `${mode}.json`)
  const d = spawn(process.execPath, [driver, /^SIG/.test(mode) ? 'wait' : mode, pids], { stdio: ['ignore', 'pipe', 'ignore'] })
  const ended = new Promise(r => d.on('exit', r))
  await new Promise(r => d.stdout.on('data', b => { if (String(b).includes('launched')) r() }))
  if (/^SIG/.test(mode)) d.kill(mode)
  if (mode !== 'stop') await ended
  const left = []
  for (let i = 0; i < 50; i++) {
    left.length = 0
    if (existsSync(pids)) for (const p of JSON.parse(readFileSync(pids, 'utf8'))) if (alive(p)) left.push(p)
    if (!left.length) break
    await sleep(100)
  }
  if (mode === 'stop') { d.kill('SIGKILL'); await ended }
  console.log(`${left.length ? 'not ok' : 'ok    '}  ${mode}: ${left.length ? `${left.length} of the IUT's processes still running 5 s after ${mode === 'stop' ? 'the stop' : 'the suite ended'}` : 'nothing left running'}`)
  if (left.length) { bad++; for (const p of left) try { process.kill(p, 'SIGKILL') } catch {} }
}
rmSync(dir, { recursive: true, force: true })
process.exit(bad ? 1 : 0)
