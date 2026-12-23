// The programs the run binding suite binds keys to (cli.mjs writes one small script per name that execs this). It
// writes down what it was started with: its arguments, its whole environment, its folder, and how many receipt lines
// existed when it started. Then it does what `act.json` says: print chunks (with {PLAIN:NAME}, {B64:NAME},
// {PCT:NAME}, {NUL:NAME}, {CRLF:NAME}, {JSON3:NAME} and {SLICE:NAME:A:B} filled from the variable NAME), exit with a status, or kill itself.
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'

const [reports, receipts, self, ...args] = process.argv.slice(2)
const lines = existsSync(receipts) ? readFileSync(receipts, 'utf8').split('\n').filter(Boolean).length : 0
// psql -f - reads its SQL from standard input: the runner hands over the file's checked bytes there (7.8).
const stdin = self.endsWith('/psql') && args.some((a, i) => a === '-f' && args[i + 1] === '-') ? readFileSync(0, 'utf8') : undefined
writeFileSync(join(reports, `run-${Date.now()}-${process.pid}.json`), JSON.stringify({ self, args, env: process.env, cwd: process.cwd(), receiptLines: lines, stdin }), { mode: 0o600 })
const act = JSON.parse(readFileSync(join(reports, 'act.json'), 'utf8'))
const fill = s => s.replace(/\{(PLAIN|B64|PCT|NUL|SLICE|CRLF|JSON3):([A-Z0-9_]+)(?::(\d+):(\d+))?\}/g, (_, how, name, a, b) => {
  const v = process.env[name] ?? ''
  return { PLAIN: v, B64: Buffer.from(v).toString('base64'), PCT: [...Buffer.from(v)].map(b => '%' + b.toString(16).padStart(2, '0')).join(''), NUL: [...v].join('\0'), SLICE: v.slice(+a, +b), CRLF: v.replaceAll('\n', '\r\n'), JSON3: JSON.stringify(JSON.stringify(JSON.stringify({ v }))) }[how]
})
const put = (to, s) => new Promise(r => to.write(s, r))
const sleep = ms => new Promise(r => setTimeout(r, ms))
for (const [to, chunks] of [[process.stdout, act.out ?? []], [process.stderr, act.err ?? []]]) {
  for (const c of chunks) { await put(to, fill(c)); if (act.gap) await sleep(act.gap) }
}
if (act.signal) process.kill(process.pid, act.signal)
process.exit(act.exit ?? 0)
