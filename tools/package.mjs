#!/usr/bin/env node
// Builds the Go swap point's release archives from a commit, the same bytes on every run, with nothing of the
// machine that made them in them: no AppleDouble `._` files, no extended attributes or pax headers, owner and group
// 0 with no names, modes 0755 and 0644, and every time set to the commit's. Then checks them, and writes SHA256SUMS.
//
//   node tools/package.mjs --version 1.0.1 --out DIR [--ref REF] [--only linux/amd64,...]
//   node tools/package.mjs --check FILE...        # says what in a .tar.gz or .zip is not clean; exit 1 if anything
//
// The binary is built in a fresh worktree of REF (default HEAD) with -trimpath -ldflags="-s -w" CGO_ENABLED=0, so it
// carries REF's revision and rebuilds bit for bit. The archive holds the binary, LICENSE, NOTICE, README.md and
// SPEC.md as committed at REF. gzip and deflate output can differ between Node builds (zlib versions); what is
// inside is the same, and --check compares that.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, basename, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync, gunzipSync, deflateRawSync, inflateRawSync, crc32 } from 'node:zlib'

const repo = resolve(fileURLToPath(new URL('..', import.meta.url)))
export const TARGETS = ['darwin/amd64', 'darwin/arm64', 'linux/amd64', 'linux/arm64', 'windows/amd64', 'windows/arm64']
const DOCS = ['LICENSE', 'NOTICE', 'README.md', 'SPEC.md']

// --- tar (ustar) -------------------------------------------------------------------------------------------------

function header(name, mode, size, mtime, type) {
  const h = Buffer.alloc(512)
  const put = (s, off, len) => { const b = Buffer.from(s, 'ascii'); if (b.length > len) throw new Error(`tar: ${s} too long`); b.copy(h, off) }
  const oct = (n, off, len) => put(n.toString(8).padStart(len - 1, '0'), off, len - 1)
  put(name, 0, 100); oct(mode, 100, 8); oct(0, 108, 8); oct(0, 116, 8); oct(size, 124, 12); oct(mtime, 136, 12)
  h.fill(0x20, 148, 156); put(type, 156, 1); put('ustar\0', 257, 6); put('00', 263, 2)
  oct(0, 329, 8); oct(0, 337, 8)
  let sum = 0; for (const c of h) sum += c
  put(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8)
  return h
}

export function tar(top, files, mtime) {
  const parts = [header(`${top}/`, 0o755, 0, mtime, '5')]
  for (const f of files) {
    parts.push(header(`${top}/${f.name}`, f.exec ? 0o755 : 0o644, f.data.length, mtime, '0'), f.data)
    const pad = (512 - f.data.length % 512) % 512
    if (pad) parts.push(Buffer.alloc(pad))
  }
  parts.push(Buffer.alloc(1024))
  return Buffer.concat(parts)
}

// gzip with no name and no time, and the OS byte fixed (zlib writes the build machine's).
export const gz = b => { const g = gzipSync(b, { level: 9 }); g[9] = 255; return g }

export function untar(buf) {
  const out = []
  for (let o = 0; o + 512 <= buf.length;) {
    const h = buf.subarray(o, o + 512)
    if (h.every(c => c === 0)) break
    const str = (a, b) => h.subarray(a, b).toString('latin1').replace(/\0[\s\S]*$/, '')
    const num = (a, b) => parseInt(str(a, b).trim() || '0', 8)
    const prefix = str(345, 500), name = (prefix ? prefix + '/' : '') + str(0, 100)
    const size = num(124, 136)
    out.push({ name, mode: num(100, 108), uid: num(108, 116), gid: num(116, 124), uname: str(265, 297), gname: str(297, 329),
      mtime: num(136, 148), type: str(156, 157) || '0', magic: str(257, 263), data: buf.subarray(o + 512, o + 512 + size) })
    o += 512 + Math.ceil(size / 512) * 512
  }
  return out
}

// --- zip ---------------------------------------------------------------------------------------------------------

function dosTime(sec) {
  const d = new Date(sec * 1000)
  return { time: (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1),
    date: ((d.getUTCFullYear() - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate() }
}

export function zip(top, files, mtime) {
  const { time, date } = dosTime(mtime)
  const locals = [], central = []
  let off = 0
  const entries = [{ name: `${top}/`, data: Buffer.alloc(0), dir: true }, ...files.map(f => ({ ...f, name: `${top}/${f.name}` }))]
  for (const e of entries) {
    const name = Buffer.from(e.name, 'ascii')
    const body = e.dir ? Buffer.alloc(0) : deflateRawSync(e.data, { level: 9 })
    const method = e.dir ? 0 : 8, crc = e.dir ? 0 : crc32(e.data)
    const l = Buffer.alloc(30)
    l.writeUInt32LE(0x04034b50, 0); l.writeUInt16LE(20, 4); l.writeUInt16LE(0, 6); l.writeUInt16LE(method, 8)
    l.writeUInt16LE(time, 10); l.writeUInt16LE(date, 12); l.writeUInt32LE(crc, 14)
    l.writeUInt32LE(body.length, 18); l.writeUInt32LE(e.data.length, 22); l.writeUInt16LE(name.length, 26); l.writeUInt16LE(0, 28)
    const c = Buffer.alloc(46)
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE((3 << 8) | 20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0, 8)
    c.writeUInt16LE(method, 10); c.writeUInt16LE(time, 12); c.writeUInt16LE(date, 14); c.writeUInt32LE(crc, 16)
    c.writeUInt32LE(body.length, 20); c.writeUInt32LE(e.data.length, 24); c.writeUInt16LE(name.length, 28)
    const mode = e.dir ? 0o40755 : e.exec ? 0o100755 : 0o100644
    c.writeUInt32LE(((mode << 16) | (e.dir ? 0x10 : 0)) >>> 0, 38); c.writeUInt32LE(off, 42)
    locals.push(l, name, body); central.push(c, name)
    off += 30 + name.length + body.length
  }
  const cd = Buffer.concat(central)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16)
  return Buffer.concat([...locals, cd, end])
}

export function unzip(buf) {
  const e = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]))
  if (e < 0) throw new Error('not a zip')
  const n = buf.readUInt16LE(e + 10)
  let o = buf.readUInt32LE(e + 16)
  const out = []
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(o) !== 0x02014b50) throw new Error('bad central directory')
    const method = buf.readUInt16LE(o + 10), csize = buf.readUInt32LE(o + 20)
    const nl = buf.readUInt16LE(o + 28), xl = buf.readUInt16LE(o + 30), kl = buf.readUInt16LE(o + 32)
    const name = buf.subarray(o + 46, o + 46 + nl).toString('utf8'), lo = buf.readUInt32LE(o + 42)
    const lnl = buf.readUInt16LE(lo + 26), lxl = buf.readUInt16LE(lo + 28)
    const raw = buf.subarray(lo + 30 + lnl + lxl, lo + 30 + lnl + lxl + csize)
    out.push({ name, extra: xl + lxl, comment: kl, mode: buf.readUInt32LE(o + 38) >>> 16,
      data: method === 8 ? inflateRawSync(raw) : Buffer.from(raw) })
    o += 46 + nl + xl + kl
  }
  return out
}

// --- the check ---------------------------------------------------------------------------------------------------

// What in an archive is not clean, one line each; empty when it is. Names are the archive's own; nothing in the
// files is printed.
export function problems(file, buf = readFileSync(file)) {
  const p = []
  const top = basename(file).replace(/\.(tar\.gz|zip)$/, '')
  if (file.endsWith('.tar.gz')) {
    for (const e of untar(gunzipSync(buf))) {
      if (e.type === 'x' || e.type === 'g') p.push(`pax header (type ${e.type}): extended attributes or names of the machine that made it`)
      else if (!['0', '5'].includes(e.type)) p.push(`${e.name}: entry type ${e.type}, only files and folders`)
      if (/(^|\/)\._/.test(e.name)) p.push(`${e.name}: an AppleDouble file`)
      if (e.uid || e.gid || e.uname || e.gname) p.push(`${e.name}: owner ${e.uname || e.uid}/${e.gname || e.gid}, not 0/0 with no names`)
      if (e.magic !== 'ustar') p.push(`${e.name}: not a ustar header`)
      if (e.type !== 'x' && e.type !== 'g' && e.name !== `${top}/` && !e.name.startsWith(`${top}/`)) p.push(`${e.name}: outside ${top}/`)
    }
  } else if (file.endsWith('.zip')) {
    for (const e of unzip(buf)) {
      if (/(^|\/)(\._|__MACOSX\/)/.test(e.name)) p.push(`${e.name}: AppleDouble or __MACOSX`)
      if (e.extra) p.push(`${e.name}: ${e.extra} bytes of extra fields (owner ids, times of the machine)`)
      if (e.name !== `${top}/` && !e.name.startsWith(`${top}/`)) p.push(`${e.name}: outside ${top}/`)
    }
  } else p.push('neither .tar.gz nor .zip')
  return p
}

// --- building ----------------------------------------------------------------------------------------------------

const git = (...a) => execFileSync('git', ['-C', repo, ...a], { encoding: 'buffer', maxBuffer: 1 << 28 })

export function build({ version, out, ref = 'HEAD', only = TARGETS }) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`version ${version}: want MAJOR.MINOR.PATCH`)
  const rev = git('rev-parse', '--verify', `${ref}^{commit}`).toString().trim()
  const mtime = Number(git('show', '-s', '--format=%ct', rev).toString().trim())
  // Where this folder sits in its repository: the root here, protocol/ in Hushporter's copy.
  const prefix = git('rev-parse', '--show-prefix').toString().trim()
  const docs = DOCS.map(name => ({ name, data: git('show', `${rev}:${prefix}${name}`) }))
  const wt = mkdtempSync(join(tmpdir(), 'standin-package-'))
  mkdirSync(out, { recursive: true })
  const made = []
  try {
    git('worktree', 'add', '--detach', '--quiet', wt, rev)
    for (const t of only) {
      const [os, arch] = t.split('/')
      if (!TARGETS.includes(t)) throw new Error(`target ${t}: not one of ${TARGETS.join(', ')}`)
      const exe = os === 'windows' ? 'standin-go.exe' : 'standin-go'
      const bin = join(wt, prefix, 'impl-go', exe)
      const env = { ...process.env, CGO_ENABLED: '0', GOOS: os, GOARCH: arch, GOFLAGS: '' }
      delete env.GODEBUG
      execFileSync('go', ['build', '-trimpath', '-ldflags=-s -w', '-o', bin, '.'], { cwd: join(wt, prefix, 'impl-go'), env, stdio: ['ignore', 'ignore', 'inherit'] })
      const top = `stand-in-${version}-${os}-${arch}`
      const files = [{ name: exe, data: readFileSync(bin), exec: true }, ...docs]
      const name = os === 'windows' ? `${top}.zip` : `${top}.tar.gz`
      const data = os === 'windows' ? zip(top, files, mtime) : gz(tar(top, files, mtime))
      const bad = problems(name, data)
      if (bad.length) throw new Error(`${name} is not clean: ${bad.join('; ')}`)
      writeFileSync(join(out, name), data)
      made.push(name)
      rmSync(bin)
    }
  } finally {
    try { git('worktree', 'remove', '--force', wt) } catch { rmSync(wt, { recursive: true, force: true }) }
  }
  const sums = [...made].sort()
    .map(f => `${createHash('sha256').update(readFileSync(join(out, f))).digest('hex')}  ${f}\n`).join('')
  writeFileSync(join(out, 'SHA256SUMS'), sums)
  return { rev, made }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2)
  const opt = k => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1] }
  if (args[0] === '--check') {
    let bad = 0
    for (const f of args.slice(1)) {
      const p = problems(f)
      console.log(`${basename(f)}: ${p.length ? 'NOT clean' : 'clean'}`)
      for (const line of [...new Set(p)].slice(0, 20)) console.log(`  ${line}`)
      if (p.length) bad = 1
    }
    process.exit(args.length > 1 ? bad : 2)
  }
  const version = opt('--version'), out = opt('--out')
  if (!version || !out) { console.error('usage: node tools/package.mjs --version X.Y.Z --out DIR [--ref REF] [--only os/arch,...]\n       node tools/package.mjs --check FILE...'); process.exit(2) }
  const r = build({ version, out: resolve(out), ref: opt('--ref'), only: opt('--only')?.split(',') })
  console.log(`built ${r.made.length} archives from ${r.rev.slice(0, 12)} into ${out}; SHA256SUMS written`)
}
