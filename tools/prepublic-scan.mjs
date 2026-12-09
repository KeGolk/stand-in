#!/usr/bin/env node
// Pre-publish scan: looks for secrets and private data in a git repository before it goes public.
// It never prints a matched value: findings name the rule, the file and the commit only.
//
//   node tools/prepublic-scan.mjs [--tree] [--terms FILE] [REPO]
//   node tools/prepublic-scan.mjs --selftest
//
// Default: every commit on every branch (git log --all). --tree: only the files of HEAD.
// Private words (your email, legal name, client and employer names, home folder) never live in the repository: put
// one regular expression per line in FILE (default $PREPUBLIC_TERMS or ~/.config/prepublic/terms.txt; # starts a
// comment). Findings name a term by its line number in that file.
// Needs git, Node 22 and gitleaks (brew install gitleaks). Exits 0 when clean, 1 on any finding, 2 on a setup error.
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, readFileSync, mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir, homedir, userInfo } from 'node:os'
import { randomBytes } from 'node:crypto'

const args = process.argv.slice(2)
if (args.includes('--selftest')) process.exit(selftest())
const tree = args.includes('--tree')
const ti = args.indexOf('--terms')
const termsFile = ti >= 0 ? args[ti + 1] : (process.env.PREPUBLIC_TERMS || join(homedir(), '.config/prepublic/terms.txt'))
const repo = args.filter((a, i) => !a.startsWith('--') && !(ti >= 0 && i === ti + 1))[0] || '.'
process.exit(scan(repo, termsFile, tree, line => console.log(line)))

function scan(repo, termsFile, tree, out) {
  const git = (...a) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8', maxBuffer: 1 << 30 })
  try { git('rev-parse', '--git-dir') } catch { out(`setup: ${repo} is not a git repository`); return 2 }
  if (!existsSync(termsFile)) { out(`setup: no terms file at ${termsFile} (one regular expression per line)`); return 2 }
  const terms = []
  readFileSync(termsFile, 'utf8').split('\n').forEach((l, i) => {
    const t = l.trim()
    if (t && !t.startsWith('#')) terms.push({ n: i + 1, re: new RegExp(t, 'i') })
  })
  if (!terms.length) { out(`setup: ${termsFile} has no terms`); return 2 }
  // Built-in rules that need no private words: the home folder of the account running the scan (/Users/NAME or
  // /home/NAME), and a link to a private Claude artifact, project or chat. Other home folders are test placeholders.
  const me = userInfo().username.replace(/[^A-Za-z0-9._-]/g, '')
  const builtin = [
    ...(me ? [{ n: 'home-path', re: new RegExp(`/(?:Users|home)/${me.replace(/\./g, '\\.')}(?:/|\\b)`) }] : []),
    { n: 'private-claude-link', re: /claude\.ai\/(?:code\/(?!session_)|artifact\/|project\/|chat\/)/ }, // the Claude-Session commit trailer is attribution
  ]
  let findings = 0
  const report = (kind, file, commit) => { findings++; out(`FINDING ${kind}  ${file}${commit ? '  ' + commit : ''}`) }

  // 1. gitleaks: known key and token shapes. Its own .gitleaks.toml and .gitleaksignore apply.
  const gl = spawnSync('gitleaks', ['version'], { encoding: 'utf8' })
  if (gl.error) { out('setup: gitleaks not found (brew install gitleaks)'); return 2 }
  const dir = mkdtempSync(join(tmpdir(), 'prepublic-'))
  try {
    const rep = join(dir, 'gl.json')
    const a = tree ? ['dir', repo] : ['git', repo, '--log-opts=--all']
    const r = spawnSync('gitleaks', [...a, '--redact=100', '--no-banner', '--exit-code', '0', '-f', 'json', '-r', rep], { encoding: 'utf8' })
    if (r.status !== 0 || !existsSync(rep)) { out('setup: gitleaks failed'); return 2 }
    const seen = new Set()
    for (const f of JSON.parse(readFileSync(rep, 'utf8'))) {
      const k = `${f.RuleID} ${f.File} ${(f.Commit || '').slice(0, 8)}`
      if (!seen.has(k)) { seen.add(k); report(`gitleaks:${f.RuleID}`, f.File, (f.Commit || '').slice(0, 8)) }
    }
  } finally { rmSync(dir, { recursive: true, force: true }) }

  // 2. Author and committer addresses: anything but a noreply address is named by its domain only.
  if (!tree) {
    const mails = new Map()
    for (const m of git('log', '--all', '--format=%ae%n%ce').split('\n').filter(Boolean)) mails.set(m, (mails.get(m) || 0) + 1)
    for (const [m, c] of mails) {
      if (/(^|[.+@])noreply\b|users\.noreply\.github\.com$|\[bot\]@/.test(m)) continue
      report(`author-address @${m.split('@')[1] || '?'} on ${c} commit lines`, '(commit metadata)', '')
    }
  }

  // 3. Private words and built-in rules over every added line (or every file of HEAD) and every commit message.
  const rules = [...terms.map(t => ({ name: `term line ${t.n}`, re: t.re })), ...builtin.map(b => ({ name: b.n, re: b.re }))]
  const hit = new Set()
  const check = (text, file, commit) => {
    for (const r of rules) {
      if (r.re.test(text)) {
        const k = `${r.name}|${file}|${commit}`
        if (!hit.has(k)) { hit.add(k); report(r.name, file, commit) }
      }
    }
  }
  if (tree) {
    for (const file of git('ls-files', '-z').split('\0').filter(Boolean)) {
      check(file, file, '')
      const p = join(repo, file)
      let body
      try { body = readFileSync(p) } catch { continue }
      if (body.includes(0)) continue // binary
      for (const line of body.toString('utf8').split('\n')) check(line, file, '')
    }
  } else {
    let commit = '', file = ''
    const log = git('log', '--all', '-p', '-U0', '--no-color', '--no-ext-diff', '--format=@@C %h%n%B%n@@E')
    let inMsg = false
    for (const line of log.split('\n')) {
      if (line.startsWith('@@C ')) { commit = line.slice(4); inMsg = true; continue }
      if (inMsg) { if (line === '@@E') inMsg = false; else check(line, '(commit message)', commit); continue }
      if (line.startsWith('+++ b/')) { file = line.slice(6); check(file, file, commit); continue }
      if (line.startsWith('+') && !line.startsWith('+++')) check(line, file, commit)
    }
  }
  out(findings ? `${findings} finding(s). Values are not shown; open the file at that commit to judge each one.` : 'clean')
  return findings ? 1 : 0
}

// Positive control: a planted random value and the scanning account's home path must be found, and the value must not appear in
// the scan's own output. Negative control: the same repository without them is clean.
function selftest() {
  const dir = mkdtempSync(join(tmpdir(), 'prepublic-self-'))
  try {
    const value = 'pv' + randomBytes(12).toString('hex')
    const home = userInfo().username
    const repo = join(dir, 'r'); mkdirSync(repo)
    const g = (...a) => execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { stdio: 'pipe' })
    g('init', '-q')
    writeFileSync(join(repo, 'a.txt'), 'nothing to see\n'); g('add', '.'); g('commit', '-qm', 'clean')
    const terms = join(dir, 'terms.txt'); writeFileSync(terms, `# test term\n${value}\n`)
    let lines = []
    const clean = scan(repo, terms, false, l => lines.push(l))
    if (clean !== 0) { console.log('selftest FAIL: clean repo not clean'); lines.forEach(l => console.log('  ' + l)); return 1 }
    writeFileSync(join(repo, 'b.txt'), `x ${value} y\npath /Users/${home}/Projects\n`); g('add', '.'); g('commit', '-qm', 'plant')
    g('rm', '-q', 'b.txt'); g('commit', '-qm', 'remove')
    lines = []
    const dirty = scan(repo, terms, false, l => lines.push(l))
    const all = lines.join('\n')
    const ok = dirty === 1 && /term line 2\s+b\.txt/.test(all) && /home-path\s+b\.txt/.test(all) && !all.includes(value) && !all.includes('/Users/' + home)
    lines = []
    const treeNow = scan(repo, terms, true, l => lines.push(l))
    if (!ok || treeNow !== 0) { console.log('selftest FAIL'); return 1 }
    console.log('selftest pass: planted value and home path found in history, neither printed; clean repo and clean tree pass')
    return 0
  } finally { rmSync(dir, { recursive: true, force: true }) }
}
