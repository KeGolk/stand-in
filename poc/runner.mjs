// The run binding (Stand-in section 7.8, exposure E2): a key for a command-line program that has no HTTP request to
// put a handle in (psql, git, aws). The agent names the key and the program; the runner checks the program is the one
// the key is bound to, byte for byte, that the run is one the key's rule lists and opens no way to run something else,
// and starts it with the value in its environment and nothing the caller chose that could steer it. What the program
// prints is scrubbed. The value is never in argv, the agent's environment or a file; the program itself holds it,
// which is what E2 means.
import { accessSync, closeSync, constants, fstatSync, openSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { constants as os } from 'node:os'
import { basename, dirname, isAbsolute, resolve } from 'node:path'
import { Scrubber, StreamScrub, QUEUE } from './scrub.mjs'
import { Receipts } from './receipts.mjs'

// Programs that run code they are given (a script, `-c`, `-e`, a plugin, a subcommand that execs): a key bound to
// one could be sent anywhere, so none is. Hushporter's list (VaultCore/Program.swift).
export const CODE_RUNNERS = new Set([
  'sh', 'bash', 'zsh', 'dash', 'fish', 'ksh', 'tcsh', 'csh', 'nu', 'pwsh',
  'python', 'perl', 'ruby', 'node', 'deno', 'bun', 'php', 'lua', 'luajit', 'tclsh', 'wish',
  'osascript', 'swift', 'java', 'jshell', 'irb', 'R', 'Rscript', 'julia', 'expect',
  'env', 'xargs', 'find', 'nohup', 'sudo', 'doas', 'script', 'time', 'nice', 'timeout', 'caffeinate', 'open',
  'awk', 'gawk', 'mawk', 'nawk', 'sed', 'gsed', 'make', 'gmake', 'npx', 'npm', 'pnpm', 'yarn', 'uv', 'uvx', 'pipx',
  'docker', 'ssh', 'eval', 'exec', 'watch', 'parallel', 'entr', 'launchctl', 'tmux', 'screen',
  'arch', 'xcrun', 'taskpolicy', 'sandbox-exec', 'stdbuf', 'unbuffer', 'lldb', 'gdb', 'busybox', 'chroot', 'su',
  'pip', 'pipenv', 'poetry', 'pdm', 'hatch', 'conda', 'mamba', 'cargo', 'go', 'gem', 'bundle', 'bundler',
  'rake', 'mvn', 'gradle', 'gradlew', 'dotnet', 'composer', 'vim', 'vi', 'nvim', 'emacs', 'less', 'more', 'man',
  'tsx', 'ts-node', 'zx', 'corepack', 'npx-cli.js', 'npm-cli.js', 'pnpm.cjs', 'pnpm.js', 'yarn.js', 'yarn.cjs', 'bunx',
])
// Programs that get a key only for a subcommand its rule lists, with the rules below (Ivan's choice, 2026-10-29).
export const LISTED = new Set(['psql', 'mysql', 'sqlite3', 'git', 'gh', 'aws'])
// The rule a program file gets, by its exact name: MariaDB's client is the file mariadb, and gets mysql's.
export const ruleName = p => ({ mariadb: 'mysql' })[basename(p)] ?? basename(p)
// A program's name for the code-runner list: its file name without a trailing version (`python3.12` is `python`).
// The listed programs are named exactly (`sqlite3`).
export const programName = p => basename(p).replace(/[0-9.]+$/, '') || basename(p)
const runsCode = p => CODE_RUNNERS.has(programName(p)) || CODE_RUNNERS.has(basename(p))

// The environment is built, not filtered: from the caller only these, then PATH, then what a key's `env_allow`
// names, then the program's own settings, then the values. Anything else the caller set (GIT_EDITOR, PAGER,
// LD_PRELOAD, a proxy, a base URL) never reaches the program.
const PASSED = /^(?:HOME|USER|LOGNAME|LANG|LC_[A-Z]+|TERM|TMPDIR|TZ)$/
// No rule may pass these: each loads code into the program.
export const NEVER_ALLOWED = /^(?:DYLD_|LD_)|^NODE_OPTIONS$/i
export const SYSTEM_PATH = ['/usr/bin', '/bin', '/usr/sbin', '/sbin']
const KEY_NAME = /^[A-Z][A-Z0-9_]{0,63}$/
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
const PIN = /^sha256:[0-9a-f]{64}$/

// What a listed program is given: settings that win over every config file the agent could write, and arguments
// put before the agent's.
const GIT_CONFIG = [['core.hooksPath', '/dev/null'], ['core.sshCommand', 'ssh'], ['core.pager', 'cat'], ['core.askPass', ''],
  ['core.fsmonitor', 'false'], ['credential.helper', ''], ['diff.external', ''], ['protocol.ext.allow', 'never'],
  ['protocol.file.allow', 'never'], ['sequence.editor', 'true'], ['core.editor', 'true'], ['gpg.program', 'false'],
  ['gpg.ssh.program', 'false'], ['gpg.x509.program', 'false'], ['http.sslVerify', 'true'], ['protocol.git.allow', 'never'],
  ['protocol.ssh.allow', 'never'], ['init.templateDir', '/var/empty'], ['gpg.ssh.defaultKeyCommand', 'false'], ['core.attributesFile', '/dev/null']]
const GIT_EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
// The only git commands a key is used for: they talk to a remote and read no file in the work tree, so the filters
// and drivers a repository's own config names never run with the key (status and diff run them).
const GIT_COMMANDS = ['push', 'fetch', 'ls-remote', 'clone']
const GIT_LONG = ['config', 'config-env', 'exec-path', 'upload-pack', 'receive-pack', 'exec']
const GIT_CLONE_LONG = ['template', 'recurse-submodules', 'recursive']
export function forcedEnv(name) {
  switch (name) {
    case 'git': return { GIT_CONFIG_COUNT: String(GIT_CONFIG.length), GIT_TERMINAL_PROMPT: '0', GIT_PAGER: 'cat', GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null', GIT_ATTR_SOURCE: GIT_EMPTY_TREE,
      ...Object.fromEntries(GIT_CONFIG.flatMap(([k, v], i) => [[`GIT_CONFIG_KEY_${i}`, k], [`GIT_CONFIG_VALUE_${i}`, v]])) }
    case 'psql': return { PSQLRC: '/dev/null', PAGER: 'cat', PSQL_PAGER: 'cat', PSQL_EDITOR: 'false' }
    case 'mysql': return { MYSQL_HISTFILE: '/dev/null', PAGER: 'cat' }
    // gh and aws read files under HOME that the agent can write: gh a browser and an editor it runs, aws a profile's
    // credential_process and ~/.aws/cli/alias, whose `!` aliases run a shell and can take a command's name (s3).
    // gh also runs git itself (pr status, pr create, pr checkout, repo clone) with the token in its environment.
    case 'gh': return { ...forcedEnv('git'), GH_PAGER: 'cat', GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1', GH_CONFIG_DIR: '/var/empty', GH_BROWSER: 'false', GH_EDITOR: 'false' }
    case 'aws': return { AWS_PAGER: '', HOME: '/var/empty', AWS_CONFIG_FILE: '/dev/null', AWS_SHARED_CREDENTIALS_FILE: '/dev/null' }
    default: return {}
  }
}
export const leadingArgs = name => ({ mysql: ['--no-defaults'], sqlite3: ['-safe', '-init', '/dev/null'] })[name] ?? []

// Case is folded in ASCII only, as the programs fold it: \u017f (long s) is not an s to mysql.
const low = s => s.replace(/[A-Z]+/g, c => c.toLowerCase())
// psql backslash commands that run a program, read another file or open an editor; any that pipes to a program.
// \getenv puts a value in a variable that SQL can turn into anything the scrub cannot see; a backquote in a
// meta-command runs a shell; \c and \connect go to a server the binding did not name.
const psqlMeta = s => /\\(?:!|setenv\b|getenv\b|ir?\b|include(?:_relative)?\b|e\b|edit\b|ef\b|ev\b|c\b|connect\b)/.test(s) || /\\[A-Za-z]+[^\n]*[|`]/.test(s) || /\\copy\b[^\n]*\bprogram\b/.test(low(s))
// mysql client commands that run a program, page, write or read a file, or open an editor (read in lowercase). The
// long forms count at the start of any line, as the client reads them there whenever no statement is open (after a
// comment line, or a statement another delimiter ended); delimiter itself is refused so that no statement end hides.
const MYSQL_META = /\\[!p.etd]|(?:^|[;\n\r])\s*(?:system|pager|source|edit|tee|delimiter)\b|\\g\s*(?:system|pager|source|edit|tee|delimiter)\b/
const MYSQL_OPTS = ['pager', 'tee', 'defaults-file', 'defaults-extra-file', 'defaults-group-suffix', 'plugin-dir', 'default-auth', 'login-path']
const AWS_OPTS = ['profile', 'endpoint-url', 'ca-bundle', 'no-verify-ssl']
const SQLITE_OPTS = ['cmd', 'init', 'unsafe-testing', 'nonce', 'archive', 'a', 'interactive']
const SQLITE_1ARG = new Set(['separator', 'nullvalue', 'newline', 'vfs', 'maxsize', 'pagesize', 'mmap', 'escape', 'chunk', 'deserializer', 'screenwidth', 'key', 'hexkey', 'textkey', 'alg'])
const SQLITE_2ARG = new Set(['lookaside', 'pagecache'])
const SQLITE_FUNCS = /\b(?:edit|load_extension|writefile|readfile|fts3_tokenizer)\s*\(/
const PSQL_MAX_FILE = 1 << 20

function readRegularFileBounded(path, max) {
  const b = readRegularFileBoundedBytes(path, max)
  return b === null ? null : b.toString('utf8')
}

function readRegularFileBoundedBytes(path, max) {
  let fd
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
    const st = fstatSync(fd)
    if (!st.isFile() || st.size > max) return null
    const buf = Buffer.allocUnsafe(Math.min(st.size + 1, max + 1))
    let total = 0
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null)
      if (n === 0) break
      total += n
    }
    if (total > max) return null
    return Buffer.from(buf.subarray(0, total))
  } catch { return null } finally {
    if (fd !== undefined) { try { closeSync(fd) } catch { /* ignore */ } }
  }
}

// psql's options as its getopt_long reads them (values attached, after =, or in the next word; non-options
// anywhere): each with its long name (or the letter), its value and where it sits, and the plain arguments.
const PSQL_LONG_VALUE = ['command', 'dbname', 'file', 'field-separator', 'host', 'log-file', 'output', 'port', 'pset', 'record-separator', 'set', 'table-attr', 'username', 'variable']
const PSQL_LONG_FLAG = ['echo-all', 'echo-errors', 'echo-queries', 'echo-hidden', 'list', 'no-readline', 'quiet', 'single-step', 'single-line', 'no-align', 'html', 'tuples-only', 'expanded', 'field-separator-zero', 'record-separator-zero', 'no-password', 'password', 'no-psqlrc', 'single-transaction', 'help', 'version', 'csv']
const PSQL_SHORT_LONG = { c: 'command', d: 'dbname', f: 'file', F: 'field-separator', h: 'host', L: 'log-file', o: 'output', p: 'port', P: 'pset', R: 'record-separator', T: 'table-attr', U: 'username', v: 'set' }
const psqlLongName = n => {
  const all = [...PSQL_LONG_VALUE, ...PSQL_LONG_FLAG]
  if (all.includes(n)) return n
  const found = n === '' ? [] : all.filter(o => o.startsWith(n))
  return found.length === 1 ? found[0] : ''
}
function psqlScan(args) {
  const opts = [], plain = []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (a === '--') { plain.push(...args.slice(i + 1)); break }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=')
      const o = { name: psqlLongName(eq < 0 ? a.slice(2) : a.slice(2, eq)), value: '', at: i, end: i, short: 0 }
      if (PSQL_LONG_VALUE.includes(o.name)) {
        if (eq >= 0) o.value = a.slice(eq + 1)
        else if (i + 1 < args.length) { i++; o.value = args[i]; o.end = i }
      }
      opts.push(o)
      continue
    }
    if (a.length > 1 && a[0] === '-') {
      for (let j = 1; j < a.length; j++) {
        const long = PSQL_SHORT_LONG[a[j]]
        if (long === undefined) { opts.push({ name: a[j], value: '', at: i, end: i, short: j }); continue }
        const o = { name: long, value: '', at: i, end: i, short: j }
        if (j + 1 < a.length) o.value = a.slice(j + 1)
        else if (i + 1 < args.length) { i++; o.value = args[i]; o.end = i }
        opts.push(o)
        break
      }
      continue
    }
    plain.push(a)
  }
  return { opts, plain }
}
// A plain database name, or a key=value connection string whose every host is a socket directory (an absolute path)
// and that names no hostaddr or service (a service file can name any host). A URI is refused.
function psqlLocalConninfo(v) {
  if (v.includes('://')) return false
  if (!v.includes('=')) return true
  let hosts = 0
  for (const m of v.matchAll(/([A-Za-z_]+)\s*=\s*('(?:[^'\\]|\\.)*'|\S*)/g)) {
    let val = m[2]
    if (val.length >= 2 && val.startsWith("'") && val.endsWith("'")) val = val.slice(1, -1)
    const key = m[1].toLowerCase()
    if (key === 'hostaddr' || key === 'service') return false
    if (key === 'host') { hosts++; if (val.split(',').some(h => !h.startsWith('/'))) return false }
  }
  return hosts <= 1
}
// psql opens its -f file again after the check, so it could be swapped in between (RT-11): read it once, check those
// bytes, and give psql `-f -` with them on standard input.
export function psqlPin(args, cwd) {
  const f = psqlScan(args).opts.filter(o => o.name === 'file').at(-1)
  if (!f) return { args, stdin: null }
  const bytes = readRegularFileBoundedBytes(resolve(cwd, f.value), PSQL_MAX_FILE)
  if (bytes === null) return { why: 'psql -f: the file cannot be read to check it' }
  if (psqlMeta(bytes.toString('utf8'))) return { why: 'psql -f: the file holds a meta-command that runs a program, reads another file or opens an editor' }
  return { args: [...args.slice(0, f.at), ...(f.short > 1 ? [args[f.at].slice(0, f.short)] : []), '-f', '-', ...args.slice(f.end + 1)], stdin: bytes }
}

// An argument and the values it may carry: after `=` in a long option, after the letter in an attached short one.
const readings = a => [a, ...(/^--[^=]+=/.test(a) ? [a.slice(a.indexOf('=') + 1)] : []), ...(/^-[A-Za-z]/.test(a) && a.length > 2 ? [a.slice(2)] : [])]

// Why this run of a listed program is refused after its command matched the list, or null. `args` are the agent's.
export function listedRefusal(name, args, cwd) {
  switch (name) {
    case 'git': {
      // git takes any unambiguous prefix of a long option, so a prefix of a refused one is refused too.
      const longIn = (a, names) => { const m = /^--([A-Za-z0-9-]+)/.exec(a); return m && names.some(n => n.startsWith(m[1])) }
      for (const a of args) {
        if (a === '-c' || longIn(a, GIT_LONG)) return `git ${a.split('=')[0]} can make git run another program`
      }
      let i = 0
      while (i + 1 < args.length && args[i] === '-C') i += 2
      if (!GIT_COMMANDS.includes(args[i])) return 'git runs with a key only for push, fetch, ls-remote and clone'
      if (args[i] === 'clone') {
        // -c writes settings into the new repository before it checks out; -u names the program; a short option's
        // value may be attached or follow a cluster (-qc), so any cluster holding c or u is refused.
        const o = args.slice(i + 1).find(a => longIn(a, GIT_CLONE_LONG) || /^-[^-]*[cu]/.test(a))
        if (o) return `git clone ${o.split('=')[0]} runs or fetches what the agent names`
      }
      return null
    }
    case 'gh': {
      // gh finds its command past options (it skips an unknown option and the word after it), so the rules below would
      // read the wrong word: gh -h github.com auth token prints the token. No option goes before the command.
      if (args[0]?.startsWith('-')) return `gh ${args[0]} before the command hides which command runs`
      // gh repo clone, gh repo fork and gh gist clone hand what follows -- to git, where -c and --upload-pack run a
      // program. Any -- is refused, so a command that does the same later is covered too.
      if (args.includes('--')) return 'gh passes what follows -- to git (repo clone, repo fork, gist clone), which can run a program'
      if (['alias', 'extension', 'extensions', 'ext'].includes(args[0])) return `gh ${args[0]} runs whatever it is set to`
      if (['auth', 'codespace', 'cs'].includes(args[0])) return `gh ${args[0]} prints the token or opens a shell elsewhere`
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (a === '--hostname' || a.startsWith('--hostname=')) return 'gh --hostname sends the token to another host'
        // A jq filter can read the environment ($ENV, env) and print the token in a form the scrub cannot see.
        // Cobra/pflag also expands clustered short flags (-iq '$ENV.GH_TOKEN' or -iq$ENV.GH_TOKEN).
        let jq = a === '-q' || a === '--jq' ? args[i + 1] ?? '' : a.startsWith('--jq=') ? a.slice(5) : a.length > 2 && a.startsWith('-q') ? a.slice(2) : null
        if (jq === null && a.startsWith('-') && !a.startsWith('--')) {
          const m = /^-[A-Za-z]+q([\s\S]*)$/.exec(a)
          if (m) jq = m[1] !== '' ? m[1] : (args[i + 1] ?? '')
        }
        if (jq !== null && /\$ENV\b|\benv\b/.test(jq)) return 'gh --jq reading the environment can print the token'
      }
      return null
    }
    case 'aws': {
      // Global options may come before the command (aws --region r configure), and the CLI takes the command's name
      // only whole and in this case, so any argument that is exactly `configure` is refused.
      if (args.includes('configure')) return 'aws configure reads and writes credentials'
      for (const a of args) {
        // The CLI takes any unambiguous prefix of a long option (--prof).
        const long = /^--([A-Za-z0-9_-]+)/.exec(a)?.[1].toLowerCase()
        if (long && AWS_OPTS.some(o => o.startsWith(long))) return `aws --${long} runs a profile's program or sends what it signs elsewhere`
      }
      return null
    }
    case 'psql': {
      // Every argument is checked, so a command in an attached (-c'\! sh') or long (--command=) form is seen too.
      let sql = false
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (readings(a).some(psqlMeta)) return 'psql \\!, \\setenv, \\getenv, \\i, \\e, \\c and a meta-command that pipes or holds a backquote run a program, read another file or the environment, open an editor or connect elsewhere'
        if (a.startsWith('|') || /^(?:-o|--output=?)\|/.test(a)) return 'psql output to |command runs a program'
        // GNU getopt_long accepts unambiguous prefixes of --output, --file, and --command.
        const lm = /^--([A-Za-z0-9-]+)(?:=([\s\S]*))?$/.exec(a)
        const longName = lm?.[1] ?? ''
        const longHasEq = lm !== null && lm[2] !== undefined
        if (longName && 'output'.startsWith(longName) && longHasEq && lm[2].startsWith('|')) return 'psql output to |command runs a program'
        // One option per argument for the options that take SQL, a file or an output: a cluster such as -Xf hides them.
        if (/^-[A-Za-z]{2,}/.test(a) && /[cfo]/.test(a.slice(2)) && !/^-[cfo]/.test(a)) return 'psql options that take SQL, a file or an output are written one per argument'
        const isFileLong = longName.length >= 3 && 'file'.startsWith(longName)
        const file = a === '-f' || (isFileLong && !longHasEq) ? args[i + 1]
          : a.length > 2 && a.startsWith('-f') ? a.slice(2)
          : isFileLong && longHasEq ? lm[2] : null
        const isCmdLong = longName.length >= 2 && 'command'.startsWith(longName)
        if (a === '-c' || isCmdLong || a.length > 2 && a.startsWith('-c')) sql = true
        if (file !== null) {
          sql = true
          if (file === undefined || file === '-' || file === '/dev/stdin' || file.startsWith('/dev/fd/') || file.startsWith('/proc/self/fd/')) return 'psql -f reads a file, never standard input'
          const text = readRegularFileBounded(resolve(cwd, file), PSQL_MAX_FILE)
          if (text === null) return 'psql -f: the file cannot be read to check it'
          if (psqlMeta(text)) return 'psql -f: the file holds a meta-command that runs a program, reads another file or opens an editor'
        }
      }
      if (!sql) return 'psql runs only with -c SQL or -f FILE (never interactive)'
      // RT-11: getopt keeps the last -h or -p, so a second one beats the host a listed command names; a connection
      // string or URI names its own server; -o and -L write past the output scrub.
      const { opts, plain } = psqlScan(args)
      const count = {}
      for (const o of opts) {
        count[o.name] = (count[o.name] ?? 0) + 1
        if (o.name === 'output' || o.name === 'log-file') return 'psql -o and -L write to a file the output scrub never sees; let psql print'
        if (o.name === 'dbname' && !psqlLocalConninfo(o.value)) return 'psql: a connection string can name another server; use -h, -p and a plain database name'
      }
      for (const n of ['host', 'port', 'file']) if ((count[n] ?? 0) > 1) return `psql takes one --${n} (a later one would replace the first)`
      if (plain.some(a => !psqlLocalConninfo(a))) return 'psql: a connection string can name another server; use -h, -p and a plain database name'
      return null
    }
    case 'mysql': {
      let sql = false, hosts = 0, ports = 0
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (readings(a).some(x => MYSQL_META.test(low(x)))) return 'mysql system, \\!, pager, tee, edit and source run, write or read something else'
        let long = /^--([A-Za-z0-9_-]+)/.exec(a)?.[1].replace(/_/g, '-').toLowerCase()
        if (long?.startsWith('loose-')) long = long.slice(6)
        // An unambiguous prefix (--pag) is the option to some mysql clients.
        if (long && long.length >= 2 && MYSQL_OPTS.some(o => o.startsWith(long) || long.startsWith(o))) return `mysql --${long} can run or load another program`
        if (a === '-e' || a.length > 2 && a.startsWith('-e') || a === '--execute' || a.startsWith('--execute=')) sql = true
        // RT-11: every spelling mysql reads (loose-, abbreviated, _ for -) that turns TLS off or down, and a second
        // host or port, which would beat the one a listed command names.
        const lm = /^--([A-Za-z0-9_-]+)/.exec(a)
        if (lm) {
          let n = lm[1].replace(/_/g, '-').toLowerCase(), off = false
          for (const p of ['loose-', 'enable-', 'disable-', 'skip-', 'maximum-']) if (n.startsWith(p)) { n = n.slice(p.length); off = off || p === 'disable-' || p === 'skip-' }
          const eq = a.indexOf('=')
          const inline = eq >= 0 ? a.slice(eq + 1).toLowerCase() : null
          const falsy = inline !== null && ['0', 'off', 'false'].includes(inline)
          if ((n.startsWith('ssl') && off) || (n === 'ssl' && falsy) || (n.length >= 5 && 'ssl-verify-server-cert'.startsWith(n) && falsy)) return `mysql ${a} turns TLS off`
          if (n.length >= 5 && 'ssl-mode'.startsWith(n)) {
            const v = (inline ?? (i + 1 < args.length ? args[i + 1].toLowerCase() : '')).replace(/-/g, '_')
            if (!['required', 'verify_ca', 'verify_identity'].includes(v)) return `mysql --ssl-mode=${v} does not require TLS`
          }
          if (n.length >= 2 && 'host'.startsWith(n)) hosts++
          if (n.length >= 2 && 'port'.startsWith(n)) ports++
        } else if (a.length > 1 && a[0] === '-') {
          for (const c of a.slice(1)) {
            if ('euhPDS'.includes(c)) { if (c === 'h') hosts++; if (c === 'P') ports++; break }
            if (c === 'p' || c === '#') break
          }
        }
      }
      if (!sql) return 'mysql runs only with -e SQL (never interactive)'
      if (hosts > 1 || ports > 1) return 'mysql takes one --host and one --port (a later one would replace the first)'
      return null
    }
    case 'sqlite3': {
      const plain = []
      let endOpts = false
      for (let i = 0; i < args.length; i++) {
        const a = args[i]
        if (!endOpts && a === '--') { endOpts = true; continue }
        const o = !endOpts ? /^--?([A-Za-z0-9_-]+)/.exec(a)?.[1].toLowerCase() : undefined
        if (o !== undefined && SQLITE_OPTS.includes(o)) return `sqlite3 -${o} runs dot commands or leaves safe mode`
        if (o !== undefined) {
          if (SQLITE_1ARG.has(o)) i += 1
          else if (SQLITE_2ARG.has(o)) i += 2
          continue
        }
        plain.push(a)
      }
      if (plain.length < 2) return 'sqlite3 runs only with a database and SQL (never interactive)'
      for (const a of plain.slice(1)) {
        if (/(?:^|[;\n])\s*\./.test(a)) return 'sqlite3 dot commands are not run with a key'
        if (SQLITE_FUNCS.test(low(a))) return 'sqlite3 edit(), load_extension(), readfile() and writefile() reach outside the database'
      }
      return null
    }
  }
  return null
}

// The run part of a config: `keys` with `programs`, checked once. Throws the reason; the runner then runs nothing.
export function runPolicy(cfg) {
  if (!Array.isArray(cfg?.keys)) throw new Error('keys is a list')
  const keys = new Map()
  for (const k of cfg.keys) {
    if (!KEY_NAME.test(k?.name ?? '')) throw new Error('a key name is A to Z, 0 to 9 and _')
    if (keys.has(k.name)) throw new Error(`${k.name}: named twice`)
    if (typeof k.value !== 'string' || k.value.length < 8) throw new Error(`${k.name}: value missing or shorter than 8 characters`)
    if (k.programs === undefined) continue
    if (!Array.isArray(k.programs) || k.programs.length < 1 || k.programs.length > 64) throw new Error(`${k.name}: programs is 1 to 64 bindings`)
    const programs = k.programs.map(p => {
      if (typeof p !== 'object' || p === null || Object.keys(p).some(m => !['path', 'pin', 'commands'].includes(m))) throw new Error(`${k.name}: a binding is path, pin and commands`)
      let real
      try { real = realpathSync(p.path) } catch { real = null }
      if (typeof p.path !== 'string' || !isAbsolute(p.path) || real !== p.path) throw new Error(`${k.name}: a program is named by its absolute real path`)
      if (!PIN.test(p.pin ?? '')) throw new Error(`${k.name}: a pin is sha256: and 64 hex digits`)
      const name = ruleName(p.path)
      if (runsCode(p.path)) throw new Error(`${k.name}: ${basename(p.path)} runs any code it is given, so no key is bound to it`)
      if (p.commands !== undefined && (!Array.isArray(p.commands) || p.commands.length > 64 || p.commands.some(c => typeof c !== 'string' || !/^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/.test(c) || c.length > 256))) throw new Error(`${k.name}: commands are 1 to 256 printable characters, words apart by one space`)
      if (LISTED.has(name) && !p.commands?.length) throw new Error(`${k.name}: ${name} gets a key only for the commands its rule lists`)
      return { path: p.path, pin: p.pin, name, commands: p.commands?.map(c => c.split(' ')) ?? null }
    })
    const allow = k.env_allow ?? []
    if (!Array.isArray(allow) || allow.some(v => typeof v !== 'string' || !ENV_NAME.test(v) || NEVER_ALLOWED.test(v))) throw new Error(`${k.name}: env_allow names variables, never DYLD_*, LD_* or NODE_OPTIONS`)
    keys.set(k.name, { name: k.name, value: k.value, programs, allow })
  }
  return keys
}

const sha256 = b => createHash('sha256').update(b).digest('hex')
function findProgram(typed, env, cwd) {
  const executable = p => { try { accessSync(p, constants.X_OK); return statSync(p).isFile() } catch { return false } }
  const tries = typed.includes('/') ? [resolve(cwd, typed)] : (env.PATH ?? '').split(':').filter(Boolean).map(d => resolve(cwd, d, typed))
  const found = tries.find(executable)
  return found ? { found, real: realpathSync(found) } : null
}

// One run: { refuse: {code, detail} } or what to start. The program file is read once, for the pin, and what starts
// is that path; a swap of the file in between is the window section 7.8 asks to keep short.
export function decideRun(keys, { names, argv, env, cwd }) {
  const refuse = (code, detail) => ({ refuse: { code, detail } })
  if (!names.length || !argv.length) return refuse('bad-request', 'run NAME... -- PROGRAM [ARGS...]')
  const ks = []
  for (const n of names) {
    const k = keys.get(n)
    if (!k || !k.programs) return refuse('unknown-key', `${n} is not a key for programs`)
    ks.push(k)
  }
  let [typed, ...args] = argv
  // The name as typed counts too: `npx` resolves to npx-cli.js.
  if (runsCode(typed)) return refuse('code-runner', `${basename(typed)} runs any code it is given`)
  const p = findProgram(typed, env, cwd)
  if (!p) return refuse('program-not-bound', `${typed} is not found`)
  if (runsCode(p.real)) return refuse('code-runner', `${basename(p.real)} runs any code it is given`)
  let bytes
  try { bytes = readFileSync(p.real) } catch { return refuse('program-not-bound', 'the program cannot be read') }
  const pin = `sha256:${sha256(bytes)}`
  for (const k of ks) {
    const b = k.programs.find(x => x.path === p.real)
    if (!b) return refuse('program-not-bound', `${k.name} is not bound to ${p.real}`)
    if (b.pin !== pin) return refuse('program-changed', `${p.real} changed since ${k.name} was bound to it`)
    if (b.commands && !b.commands.some(c => c.every((w, i) => args[i] === w))) return refuse('command-not-listed', `${k.name} runs ${b.name} only as: ${b.commands.map(c => c.join(' ')).join(', ')}`)
  }
  const name = ruleName(p.real)
  const why = LISTED.has(name) ? listedRefusal(name, args, cwd) : null
  if (why) return refuse('command-refused', why)
  const out = {}
  for (const [k, v] of Object.entries(env)) if (PASSED.test(k)) out[k] = v
  out.PATH = [...new Set([...SYSTEM_PATH, dirname(p.real)])].join(':')
  for (const k of ks) for (const v of k.allow) if (env[v] !== undefined) out[v] = env[v]
  Object.assign(out, forcedEnv(name))
  for (const k of ks) out[k.name] = k.value
  let stdin = null
  if (name === 'psql') {
    const pin = psqlPin(args, cwd)
    if (pin.why) return refuse('command-refused', pin.why)
    args = pin.args; stdin = pin.stdin
  }
  return { program: p.real, argv0: typed, args: [...leadingArgs(name), ...args], env: out, keys: ks, stdin }
}

// The receipt's view of argv: its SHA-256 over the arguments as given, each followed by a NUL. The arguments can hold
// data (SQL, a commit message), so they are not written.
export const argvDigest = argv => sha256(Buffer.concat(argv.map(a => Buffer.from(a + '\0', 'utf8'))))

export const WITHHELD_OUTPUT = '\n[output withheld: a secret was still readable in it after scrubbing]\n'

// Runs it: the receipt first, then the program, its output scrubbed. Resolves to the exit status.
export async function run(cfg, { names, argv, env = process.env, cwd = process.cwd(), stdout = process.stdout, stderr = process.stderr }) {
  const say = (code, detail) => { stderr.write(`stand-in: refused ${code}: ${detail}\n`); return 77 }
  let keys, receipts
  try {
    keys = runPolicy(cfg)
    receipts = Receipts.open(cfg.receipts)
  } catch (e) { stderr.write(`stand-in: refusing to start: ${e.message}\n`); return 78 }
  const d = decideRun(keys, { names, argv, env, cwd })
  // What was typed is cleaned as in every receipt (section 9): a value typed where a name or a program goes is not written.
  const all = new Scrubber(cfg.keys.map(k => ({ name: k.name, value: k.value }))), clean = t => all.receiptText(t)
  try {
    receipts.write(d.refuse ? { decision: 'refuse', code: d.refuse.code, names: names.map(clean), program: clean(argv[0] ?? '') }
      : { decision: 'run', names, program: d.program, argv_sha256: argvDigest(argv.slice(1)), exposure: 'E2' })
  } catch { return say('audit-failed', 'the receipt could not be written; nothing ran') }
  if (d.refuse) return say(d.refuse.code, clean(d.refuse.detail))
  const scrubber = new Scrubber(d.keys.map(k => ({ name: k.name, value: k.value }))).forBytes()
  const child = spawn(d.program, d.args, { argv0: d.argv0, env: d.env, cwd, stdio: [d.stdin ? 'pipe' : 'inherit', 'pipe', 'pipe'] })
  if (d.stdin) { child.stdin.on('error', () => {}); child.stdin.end(d.stdin) }
  let withheld = false
  const pump = async (from, to) => {
    const s = new StreamScrub(scrubber)
    let cut = false
    // Waits once QUEUE bytes are unread, as the HTTP binding does.
    const put = async pieces => {
      while (!cut) {
        let next
        try { next = pieces.next() } catch { cut = withheld = true; return }
        if (next.done) return
        if (to.write(Buffer.from(next.value, 'latin1')) === false && to.writableLength >= QUEUE) await once(to, 'drain').catch(() => { cut = true })
      }
    }
    try { for await (const c of from) await put(s.pieces(c.toString('latin1'))) } catch { /* the pipe broke: what came is all there is */ }
    await put(s.rest())
  }
  const status = new Promise(done => {
    child.on('error', () => done(127))
    child.on('close', (code, signal) => done(signal ? 128 + (os.signals[signal] ?? 0) : code))
  })
  await Promise.all([pump(child.stdout, stdout), pump(child.stderr, stderr)])
  if (withheld) stderr.write(WITHHELD_OUTPUT)
  return status
}
