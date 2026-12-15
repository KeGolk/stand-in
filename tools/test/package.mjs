// tools/package.mjs: release archives with nothing of the machine that made them, the same bytes on every run, and
// a binary that rebuilds bit for bit from the commit. The 1.0.0 archives (made with macOS tar and zip) failed the
// check: AppleDouble `._` files, pax headers with extended attributes, the maker's owner and group names, and zip
// extra fields with owner ids.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gunzipSync } from 'node:zlib'
import { tar, untar, gz, zip, unzip, problems, build } from '../package.mjs'

const repo = resolve(fileURLToPath(new URL('../..', import.meta.url)))
const sha = b => createHash('sha256').update(b).digest('hex')
const files = [{ name: 'standin-go', data: Buffer.from('#!binary\n'), exec: true }, { name: 'LICENSE', data: Buffer.from('L\n') }]

test('a clean archive passes the check and reads back as written', () => {
  const t = gz(tar('stand-in-9.9.9-linux-amd64', files, 1797000000))
  assert.deepEqual(problems('stand-in-9.9.9-linux-amd64.tar.gz', t), [])
  const e = untar(gunzipSync(t))
  assert.deepEqual(e.map(x => [x.name, x.mode, x.uid, x.gid, x.uname, x.gname, x.mtime]), [
    ['stand-in-9.9.9-linux-amd64/', 0o755, 0, 0, '', '', 1797000000],
    ['stand-in-9.9.9-linux-amd64/standin-go', 0o755, 0, 0, '', '', 1797000000],
    ['stand-in-9.9.9-linux-amd64/LICENSE', 0o644, 0, 0, '', '', 1797000000]])
  assert.equal(e[1].data.toString(), '#!binary\n')
  const z = zip('stand-in-9.9.9-windows-amd64', files, 1797000000)
  assert.deepEqual(problems('stand-in-9.9.9-windows-amd64.zip', z), [])
  assert.deepEqual(unzip(z).map(x => [x.name, x.mode.toString(8), x.data.toString()]), [
    ['stand-in-9.9.9-windows-amd64/', '40755', ''], ['stand-in-9.9.9-windows-amd64/standin-go', '100755', '#!binary\n'],
    ['stand-in-9.9.9-windows-amd64/LICENSE', '100644', 'L\n']])
})

test('the check names what a macOS-made archive carries', () => {
  // The shape of the 1.0.0 archives: a pax header, an AppleDouble file, and the maker's owner, here a made-up one.
  const raw = tar('stand-in-9.9.9-linux-amd64', [{ name: '._standin-go', data: Buffer.alloc(163) }, ...files], 1797000000)
  const h = raw.subarray(0, 512)
  h.write('someone\0', 265, 'latin1'); h.write('0000765\0', 108, 'latin1'); h[156] = 'x'.charCodeAt(0)
  let sum = 0; h.fill(0x20, 148, 156); for (const c of h) sum += c
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1')
  const p = problems('stand-in-9.9.9-linux-amd64.tar.gz', gz(raw))
  assert.ok(p.some(l => l.startsWith('pax header')), 'pax header')
  assert.ok(p.some(l => l.endsWith('an AppleDouble file')), 'AppleDouble')
  assert.ok(p.some(l => l.includes('not 0/0 with no names')), 'owner')
  // A zip made on a Mac: an extra field (here an empty "UT" times field) on the last central entry.
  const z = zip('stand-in-9.9.9-windows-amd64', files, 1797000000)
  const c = z.lastIndexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])), nl = z.readUInt16LE(c + 28), end = z.length - 22
  const mac = Buffer.concat([z.subarray(0, c + 46 + nl), Buffer.from([0x55, 0x54, 0, 0]), z.subarray(c + 46 + nl)])
  mac.writeUInt16LE(4, c + 30); mac.writeUInt32LE(z.readUInt32LE(end + 12) + 4, end + 4 + 12)
  assert.deepEqual(problems('stand-in-9.9.9-windows-amd64.zip', mac), ['stand-in-9.9.9-windows-amd64/LICENSE: 4 bytes of extra fields (owner ids, times of the machine)'])
  assert.equal(problems('stand-in-9.9.9-windows-amd64.zip', zip('other-name', files, 1797000000)).length, 3, 'outside the top folder')
  assert.deepEqual(problems('x.tar', Buffer.alloc(0)), ['neither .tar.gz nor .zip'])
})

test('two builds give the same bytes, and the binary rebuilds from the commit', () => {
  const a = mkdtempSync(join(tmpdir(), 'pkg-a-')), b = mkdtempSync(join(tmpdir(), 'pkg-b-')), w = mkdtempSync(join(tmpdir(), 'pkg-w-'))
  try {
    const only = ['linux/amd64', 'windows/arm64']
    const ra = build({ version: '9.9.9', out: a, only }), rb = build({ version: '9.9.9', out: b, only })
    assert.equal(ra.rev, rb.rev)
    for (const f of ['stand-in-9.9.9-linux-amd64.tar.gz', 'stand-in-9.9.9-windows-arm64.zip', 'SHA256SUMS'])
      assert.equal(sha(readFileSync(join(a, f))), sha(readFileSync(join(b, f))), f)
    assert.deepEqual(problems('stand-in-9.9.9-linux-amd64.tar.gz', readFileSync(join(a, 'stand-in-9.9.9-linux-amd64.tar.gz'))), [])
    // A build of its own, in a fresh worktree of the same commit, with the release flags.
    execFileSync('git', ['-C', repo, 'worktree', 'add', '--detach', '--quiet', join(w, 't'), ra.rev])
    const env = { ...process.env, CGO_ENABLED: '0', GOOS: 'linux', GOARCH: 'amd64', GOFLAGS: '' }
    delete env.GODEBUG
    const prefix = execFileSync('git', ['-C', repo, 'rev-parse', '--show-prefix'], { encoding: 'utf8' }).trim()
    execFileSync('go', ['build', '-trimpath', '-ldflags=-s -w', '-o', join(w, 'sgo'), '.'], { cwd: join(w, 't', prefix, 'impl-go'), env })
    const bin = untar(gunzipSync(readFileSync(join(a, 'stand-in-9.9.9-linux-amd64.tar.gz')))).find(e => e.name.endsWith('/standin-go'))
    assert.equal(sha(bin.data), sha(readFileSync(join(w, 'sgo'))), 'the archived binary is not the commit rebuilt')
    assert.match(readFileSync(join(a, 'SHA256SUMS'), 'utf8'), /^[0-9a-f]{64} {2}stand-in-9\.9\.9-linux-amd64\.tar\.gz\n[0-9a-f]{64} {2}stand-in-9\.9\.9-windows-arm64\.zip\n$/)
    assert.throws(() => build({ version: '1.0', out: a, only }), /MAJOR\.MINOR\.PATCH/)
  } finally {
    try { execFileSync('git', ['-C', repo, 'worktree', 'remove', '--force', join(w, 't')]) } catch {}
    for (const d of [a, b, w]) rmSync(d, { recursive: true, force: true })
  }
})
