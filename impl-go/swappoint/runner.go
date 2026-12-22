package swappoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// The run binding (section 7.8, exposure E2): a key for a command-line
// program. The program must be the bound file, byte for byte; the run one its
// rule lists that opens no way to run something else. Its environment is built
// from scratch, the values in variables named like the keys, and what it
// prints is scrubbed.

var codeRunners = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`sh bash zsh dash fish ksh tcsh csh nu pwsh
		python perl ruby node deno bun php lua luajit tclsh wish
		osascript swift java jshell irb R Rscript julia expect
		env xargs find nohup sudo doas script time nice timeout caffeinate open
		awk gawk mawk nawk sed gsed make gmake npx npm pnpm yarn uv uvx pipx
		docker ssh eval exec watch parallel entr launchctl tmux screen
		arch xcrun taskpolicy sandbox-exec stdbuf unbuffer lldb gdb busybox chroot su
		pip pipenv poetry pdm hatch conda mamba cargo go gem bundle bundler
		rake mvn gradle gradlew dotnet composer vim vi nvim emacs less more man
		tsx ts-node zx corepack npx-cli.js npm-cli.js pnpm.cjs pnpm.js yarn.js yarn.cjs bunx`) {
		codeRunners[n] = true
	}
}

var (
	listedPrograms = map[string]bool{"psql": true, "mysql": true, "sqlite3": true, "git": true, "gh": true, "aws": true}
	// MariaDB's client is the file mariadb, and gets mysql's rules.
	ruleAliases  = map[string]string{"mariadb": "mysql"}
	versionTail  = regexp.MustCompile(`[0-9.]+$`)
	passedEnv    = regexp.MustCompile(`^(?:HOME|USER|LOGNAME|LANG|LC_[A-Z]+|TERM|TMPDIR|TZ)$`)
	neverAllowed = regexp.MustCompile(`(?i)^(?:DYLD_|LD_)|^NODE_OPTIONS$`)
	envNameRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	pinRe        = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commandRe    = regexp.MustCompile(`^[\x21-\x7e]+(?: [\x21-\x7e]+)*$`)
	systemPath   = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
)

// runsCode: the file name, and the name without a trailing version.
func runsCode(p string) bool {
	b := filepath.Base(p)
	s := versionTail.ReplaceAllString(b, "")
	if s == "" {
		s = b
	}
	return codeRunners[b] || codeRunners[s]
}

var gitConfig = [][2]string{{"core.hooksPath", "/dev/null"}, {"core.sshCommand", "ssh"}, {"core.pager", "cat"}, {"core.askPass", ""},
	{"core.fsmonitor", "false"}, {"credential.helper", ""}, {"diff.external", ""}, {"protocol.ext.allow", "never"},
	{"protocol.file.allow", "never"}, {"sequence.editor", "true"}, {"core.editor", "true"}, {"gpg.program", "false"},
	{"gpg.ssh.program", "false"}, {"gpg.x509.program", "false"}, {"http.sslVerify", "true"}, {"protocol.git.allow", "never"},
	{"protocol.ssh.allow", "never"}, {"init.templateDir", "/var/empty"}, {"gpg.ssh.defaultKeyCommand", "false"}, {"core.attributesFile", "/dev/null"}}

// gitCommands are the only git commands a key is used for: they talk to a remote and read no file in the work tree,
// so the filters and drivers a repository's own config names never run with the key (status and diff run them).
const gitEmptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

var gitCommands = map[string]bool{"push": true, "fetch": true, "ls-remote": true, "clone": true}

// forcedEnv is what a listed program gets after the caller's environment.
func forcedEnv(name string) [][2]string {
	switch name {
	case "git":
		e := [][2]string{{"GIT_CONFIG_COUNT", fmt.Sprint(len(gitConfig))}, {"GIT_TERMINAL_PROMPT", "0"}, {"GIT_PAGER", "cat"}, {"GIT_CONFIG_NOSYSTEM", "1"},
			{"GIT_CONFIG_GLOBAL", "/dev/null"}, {"GIT_ATTR_SOURCE", gitEmptyTree}}
		for i, kv := range gitConfig {
			e = append(e, [2]string{fmt.Sprintf("GIT_CONFIG_KEY_%d", i), kv[0]}, [2]string{fmt.Sprintf("GIT_CONFIG_VALUE_%d", i), kv[1]})
		}
		return e
	case "psql":
		return [][2]string{{"PSQLRC", "/dev/null"}, {"PAGER", "cat"}, {"PSQL_PAGER", "cat"}, {"PSQL_EDITOR", "false"}}
	case "mysql":
		return [][2]string{{"MYSQL_HISTFILE", "/dev/null"}, {"PAGER", "cat"}}
	// gh and aws read files under HOME that the agent can write: gh a browser and an editor it runs, aws a
	// profile's credential_process and ~/.aws/cli/alias, whose ! aliases run a shell and can take a command's name.
	// gh also runs git itself (pr status, pr create, pr checkout, repo clone) with the
	// token in its environment, so it gets git's settings too.
	case "gh":
		return append(forcedEnv("git"), [][2]string{{"GH_PAGER", "cat"}, {"GH_PROMPT_DISABLED", "1"}, {"GH_NO_UPDATE_NOTIFIER", "1"}, {"GH_CONFIG_DIR", "/var/empty"}, {"GH_BROWSER", "false"}, {"GH_EDITOR", "false"}}...)
	case "aws":
		return [][2]string{{"AWS_PAGER", ""}, {"HOME", "/var/empty"}, {"AWS_CONFIG_FILE", "/dev/null"}, {"AWS_SHARED_CREDENTIALS_FILE", "/dev/null"}}
	}
	return nil
}

func leadingArgs(name string) []string {
	switch name {
	case "mysql":
		return []string{"--no-defaults"}
	case "sqlite3":
		return []string{"-safe", "-init", "/dev/null"}
	}
	return nil
}

// jsSpace is what a JavaScript \s matches, so these patterns read as the
// reference's do.
const jsSpace = `[\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`

var (
	psqlMeta1    = regexp.MustCompile(`\\(?:!|setenv\b|getenv\b|ir?\b|include(?:_relative)?\b|e\b|edit\b|ef\b|ev\b|c\b|connect\b)`)
	psqlMeta2    = regexp.MustCompile("\\\\[A-Za-z]+[^\\n]*[|`]")
	psqlCopy     = regexp.MustCompile(`\\copy\b[^\n]*\bprogram\b`) // read in lowercase
	mysqlMeta    = regexp.MustCompile(`\\[!p.etd]|(?:^|[;\n\r])` + jsSpace + `*(?:system|pager|source|edit|tee|delimiter)\b|\\g` + jsSpace + `*(?:system|pager|source|edit|tee|delimiter)\b`)
	mysqlOpts    = []string{"pager", "tee", "defaults-file", "defaults-extra-file", "defaults-group-suffix", "plugin-dir", "default-auth", "login-path"}
	awsOpts      = []string{"profile", "endpoint-url", "ca-bundle", "no-verify-ssl"}
	ghJqEnv      = regexp.MustCompile(`\$ENV\b|\benv\b`)
	ghClusterQ   = regexp.MustCompile(`^-[A-Za-z]*q([\s\S]*)$`)
	psqlLongRe   = regexp.MustCompile(`^--([A-Za-z0-9-]+)(?:=([\s\S]*))?$`)
	sqliteOpts   = map[string]bool{"cmd": true, "init": true, "unsafe-testing": true, "nonce": true, "archive": true, "a": true, "interactive": true}
	sqlite1Arg   = map[string]bool{"separator": true, "nullvalue": true, "newline": true, "vfs": true, "maxsize": true, "pagesize": true, "mmap": true, "escape": true, "chunk": true, "deserializer": true, "screenwidth": true, "key": true, "hexkey": true, "textkey": true, "alg": true}
	sqlite2Arg   = map[string]bool{"lookaside": true, "pagecache": true}
	sqliteDot    = regexp.MustCompile(`(?:^|[;\n])` + jsSpace + `*\.`)
	sqliteFuncs  = regexp.MustCompile(`\b(?:edit|load_extension|writefile|readfile|fts3_tokenizer)` + jsSpace + `*\(`)
	longOptRe    = regexp.MustCompile(`^--([A-Za-z0-9_-]+)`)
	dashOptRe    = regexp.MustCompile(`^--?([A-Za-z0-9_-]+)`)
	clusterRe    = regexp.MustCompile(`^-[A-Za-z]{2,}`)
	gitLongRe    = regexp.MustCompile(`^--([A-Za-z0-9-]+)`)
	gitCluster   = regexp.MustCompile(`^-[^-]*[cu]`)
	gitLong      = []string{"config", "config-env", "exec-path", "upload-pack", "receive-pack", "exec"}
	gitCloneLong = []string{"template", "recurse-submodules", "recursive"}
)

func gitLongIn(a string, names []string) bool {
	m := gitLongRe.FindStringSubmatch(a)
	if m == nil {
		return false
	}
	for _, n := range names {
		if strings.HasPrefix(n, m[1]) {
			return true
		}
	}
	return false
}

// readings: an argument, and the value after `=` in a long option or after
// the letter in an attached short one.
func readings(a string) []string {
	r := []string{a}
	if strings.HasPrefix(a, "--") {
		if i := strings.IndexByte(a, '='); i > 2 {
			r = append(r, a[i+1:])
		}
	}
	if len(a) > 2 && a[0] == '-' && (a[1] >= 'A' && a[1] <= 'Z' || a[1] >= 'a' && a[1] <= 'z') {
		r = append(r, a[2:])
	}
	return r
}

// low folds case in ASCII only, as the programs do (U+017F is not an s to
// mysql).
func low(s string) string { return string(lowerASCII([]byte(s))) }

func psqlMeta(s string) bool {
	return psqlMeta1.MatchString(s) || psqlMeta2.MatchString(s) || psqlCopy.MatchString(low(s))
}

func anyOf(ss []string, f func(string) bool) bool {
	for _, s := range ss {
		if f(s) {
			return true
		}
	}
	return false
}

// listedRefusal says why a listed program's run is refused after its command
// matched the list, or "".
// ruleName is the name of the rule a program file gets: its exact file name, or the name it is an alias of.
func ruleName(p string) string {
	if r, ok := ruleAliases[filepath.Base(p)]; ok {
		return r
	}
	return filepath.Base(p)
}

func listedRefusal(name string, args []string, cwd string) string {
	switch name {
	case "git":
		// git takes any unambiguous prefix of a long option, so a prefix of a refused one is refused too.
		for _, a := range args {
			if a == "-c" || gitLongIn(a, gitLong) {
				head, _, _ := strings.Cut(a, "=")
				return "git " + head + " can make git run another program"
			}
		}
		i := 0
		for i+1 < len(args) && args[i] == "-C" {
			i += 2
		}
		if i >= len(args) || !gitCommands[args[i]] {
			return "git runs with a key only for push, fetch, ls-remote and clone"
		}
		if args[i] == "clone" {
			// -c writes settings into the new repository before it checks out; -u names the program; a short
			// option's value may be attached or follow a cluster (-qc), so any cluster holding c or u is refused.
			for _, a := range args[i+1:] {
				if gitLongIn(a, gitCloneLong) || gitCluster.MatchString(a) {
					head, _, _ := strings.Cut(a, "=")
					return "git clone " + head + " runs or fetches what the agent names"
				}
			}
		}
	case "gh":
		// gh finds its command past options (it skips an unknown option and the
		// word after it): gh -h github.com auth token prints the token.
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return "gh " + args[0] + " before the command hides which command runs"
		}
		// gh repo clone, gh repo fork and gh gist clone hand what follows -- to git,
		// where -c and --upload-pack run a program. Any -- is refused.
		if slices.Contains(args, "--") {
			return "gh passes what follows -- to git (repo clone, repo fork, gist clone), which can run a program"
		}
		if len(args) > 0 {
			switch args[0] {
			case "alias", "extension", "extensions", "ext":
				return "gh " + args[0] + " runs whatever it is set to"
			case "auth", "codespace", "cs":
				return "gh " + args[0] + " prints the token or opens a shell elsewhere"
			}
		}
		for i, a := range args {
			if a == "--hostname" || strings.HasPrefix(a, "--hostname=") {
				return "gh --hostname sends the token to another host"
			}
			// A jq filter can read the environment ($ENV, env) and print the token in a form the scrub cannot see.
			// Cobra/pflag also expands clustered short flags (-iq '$ENV.GH_TOKEN' or -iq$ENV.GH_TOKEN).
			jq, has := "", true
			switch {
			case a == "-q" || a == "--jq":
				if i+1 < len(args) {
					jq = args[i+1]
				}
			case strings.HasPrefix(a, "--jq="):
				jq = a[5:]
			case len(a) > 2 && strings.HasPrefix(a, "-q"):
				jq = a[2:]
			default:
				has = false
				if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
					if m := ghClusterQ.FindStringSubmatch(a); m != nil {
						has = true
						if m[1] != "" {
							jq = m[1]
						} else if i+1 < len(args) {
							jq = args[i+1]
						}
					}
				}
			}
			if has && ghJqEnv.MatchString(jq) {
				return "gh --jq reading the environment can print the token"
			}
		}
	case "aws":
		// Global options may come before the command (aws --region r configure), and
		// the CLI takes the command's name only whole and in this case.
		if slices.Contains(args, "configure") {
			return "aws configure reads and writes credentials"
		}
		for _, a := range args {
			// The CLI takes any unambiguous prefix of a long option (--prof).
			if m := longOptRe.FindStringSubmatch(a); m != nil {
				long := low(m[1])
				for _, o := range awsOpts {
					if strings.HasPrefix(o, long) {
						return "aws --" + long + " runs a profile's program or sends what it signs elsewhere"
					}
				}
			}
		}
	case "psql":
		sql := false
		for i, a := range args {
			if anyOf(readings(a), psqlMeta) {
				return `psql \!, \setenv, \getenv, \i, \e, \c and a meta-command that pipes or holds a backquote run a program, read another file or the environment, open an editor or connect elsewhere`
			}
			if strings.HasPrefix(a, "|") || strings.HasPrefix(a, "-o|") || strings.HasPrefix(a, "--output|") || strings.HasPrefix(a, "--output=|") {
				return "psql output to |command runs a program"
			}
			// GNU getopt_long accepts unambiguous prefixes of --output, --file, and --command.
			longName, longVal, longHasEq := "", "", false
			if m := psqlLongRe.FindStringSubmatch(a); m != nil {
				longName = m[1]
				if eq := strings.IndexByte(a, '='); eq >= 0 {
					longHasEq = true
					longVal = a[eq+1:]
				}
			}
			if longName != "" && strings.HasPrefix("output", longName) && longHasEq && strings.HasPrefix(longVal, "|") {
				return "psql output to |command runs a program"
			}
			if clusterRe.MatchString(a) && strings.ContainsAny(a[2:], "cfo") && !strings.ContainsAny(a[1:2], "cfo") {
				return "psql options that take SQL, a file or an output are written one per argument"
			}
			isFileLong := len(longName) >= 3 && strings.HasPrefix("file", longName)
			file, hasFile := "", false
			switch {
			case a == "-f" || (isFileLong && !longHasEq):
				hasFile = true
				if i+1 < len(args) {
					file = args[i+1]
				} else {
					file = "-"
				}
			case len(a) > 2 && strings.HasPrefix(a, "-f"):
				file, hasFile = a[2:], true
			case isFileLong && longHasEq:
				file, hasFile = longVal, true
			}
			isCmdLong := len(longName) >= 2 && strings.HasPrefix("command", longName)
			if a == "-c" || isCmdLong || len(a) > 2 && strings.HasPrefix(a, "-c") {
				sql = true
			}
			if hasFile {
				sql = true
				if file == "-" || file == "/dev/stdin" || strings.HasPrefix(file, "/dev/fd/") || strings.HasPrefix(file, "/proc/self/fd/") {
					return "psql -f reads a file, never standard input"
				}
				p := file
				if !filepath.IsAbs(p) {
					p = filepath.Join(cwd, p)
				}
				text, err := readRegularFileBounded(p, 1<<20)
				if err != nil {
					return "psql -f: the file cannot be read to check it"
				}
				if psqlMeta(string(text)) {
					return "psql -f: the file holds a meta-command that runs a program, reads another file or opens an editor"
				}
			}
		}
		if !sql {
			return "psql runs only with -c SQL or -f FILE (never interactive)"
		}
		// RT-11: getopt keeps the last -h or -p, so a second one beats the host a listed command names; a connection
		// string or URI names its own server; -o and -L write past the output scrub.
		opts, plain := psqlScan(args)
		count := map[string]int{}
		for _, o := range opts {
			count[o.name]++
			switch o.name {
			case "output", "log-file":
				return "psql -o and -L write to a file the output scrub never sees; let psql print"
			case "dbname":
				if !psqlLocalConninfo(o.value) {
					return "psql: a connection string can name another server; use -h, -p and a plain database name"
				}
			}
		}
		for _, n := range []string{"host", "port", "file"} {
			if count[n] > 1 {
				return "psql takes one --" + n + " (a later one would replace the first)"
			}
		}
		for _, a := range plain {
			if !psqlLocalConninfo(a) {
				return "psql: a connection string can name another server; use -h, -p and a plain database name"
			}
		}
	case "mysql":
		sql := false
		hosts, ports := 0, 0
		for i, a := range args {
			if anyOf(readings(a), func(x string) bool { return mysqlMeta.MatchString(low(x)) }) {
				return `mysql system, \!, pager, tee, edit and source run, write or read something else`
			}
			if m := longOptRe.FindStringSubmatch(a); m != nil {
				long := strings.ToLower(strings.ReplaceAll(m[1], "_", "-"))
				long = strings.TrimPrefix(long, "loose-")
				for _, o := range mysqlOpts {
					if len(long) >= 2 && (strings.HasPrefix(o, long) || strings.HasPrefix(long, o)) {
						return "mysql --" + long + " can run or load another program"
					}
				}
			}
			if a == "-e" || len(a) > 2 && strings.HasPrefix(a, "-e") || a == "--execute" || strings.HasPrefix(a, "--execute=") {
				sql = true
			}
			// RT-11: every spelling mysql reads (loose-, abbreviated, _ for -) that turns TLS off or down, and a second
			// host or port, which would beat the one a listed command names.
			if m := longOptRe.FindStringSubmatch(a); m != nil {
				n, off := strings.ToLower(strings.ReplaceAll(m[1], "_", "-")), false
				for _, p := range []string{"loose-", "enable-", "disable-", "skip-", "maximum-"} {
					if strings.HasPrefix(n, p) {
						n = n[len(p):]
						off = off || p == "disable-" || p == "skip-"
					}
				}
				inline, hasEq := "", false
				if eq := strings.IndexByte(a, '='); eq >= 0 {
					inline, hasEq = strings.ToLower(a[eq+1:]), true
				}
				falsy := hasEq && (inline == "0" || inline == "off" || inline == "false")
				if strings.HasPrefix(n, "ssl") && off || n == "ssl" && falsy || len(n) >= 5 && strings.HasPrefix("ssl-verify-server-cert", n) && falsy {
					return "mysql " + a + " turns TLS off"
				}
				if len(n) >= 5 && strings.HasPrefix("ssl-mode", n) {
					v := inline
					if !hasEq && i+1 < len(args) {
						v = strings.ToLower(args[i+1])
					}
					v = strings.ReplaceAll(v, "-", "_")
					if v != "required" && v != "verify_ca" && v != "verify_identity" {
						return "mysql --ssl-mode=" + v + " does not require TLS"
					}
				}
				if len(n) >= 2 && strings.HasPrefix("host", n) {
					hosts++
				}
				if len(n) >= 2 && strings.HasPrefix("port", n) {
					ports++
				}
			} else if len(a) > 1 && a[0] == '-' {
				for j := 1; j < len(a); j++ {
					c := a[j]
					if strings.IndexByte("euhPDS", c) >= 0 {
						if c == 'h' {
							hosts++
						}
						if c == 'P' {
							ports++
						}
						break
					}
					if c == 'p' || c == '#' {
						break
					}
				}
			}
		}
		if !sql {
			return "mysql runs only with -e SQL (never interactive)"
		}
		if hosts > 1 || ports > 1 {
			return "mysql takes one --host and one --port (a later one would replace the first)"
		}
	case "sqlite3":
		var plain []string
		endOpts := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if !endOpts && a == "--" {
				endOpts = true
				continue
			}
			if !endOpts {
				if m := dashOptRe.FindStringSubmatch(a); m != nil {
					o := strings.ToLower(m[1])
					if sqliteOpts[o] {
						return "sqlite3 -" + o + " runs dot commands or leaves safe mode"
					}
					if sqlite1Arg[o] {
						i++
					} else if sqlite2Arg[o] {
						i += 2
					}
					continue
				}
			}
			plain = append(plain, a)
		}
		if len(plain) < 2 {
			return "sqlite3 runs only with a database and SQL (never interactive)"
		}
		for _, a := range plain[1:] {
			if sqliteDot.MatchString(a) {
				return "sqlite3 dot commands are not run with a key"
			}
			if sqliteFuncs.MatchString(low(a)) {
				return "sqlite3 edit(), load_extension(), readfile() and writefile() reach outside the database"
			}
		}
	}
	return ""
}

type binding struct {
	path, pin, name string
	commands        [][]string // nil: any arguments
}

type runKey struct {
	name     string
	value    secret
	programs []binding
	allow    []string
}

// loadRunConfig reads the run binding's part of a config: receipts, and keys
// with programs. Any break of section 7.8's rules is an error.
func loadRunConfig(path string) (*Config, map[string]*runKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, errors.New("cannot read the config file")
	}
	m, err := strictObj(raw)
	if err != nil {
		return nil, nil, errors.New("the config is not one JSON object with each member once")
	}
	c := &Config{}
	if err := parseReceipts(m, c); err != nil {
		return nil, nil, err
	}
	kl, ok := m["keys"].([]any)
	if !ok {
		return nil, nil, errors.New("keys is a list")
	}
	keys := map[string]*runKey{}
	for _, x := range kl {
		km, _ := x.(map[string]any)
		name, _ := asStr(km["name"])
		if !nameRe.MatchString(name) {
			return nil, nil, errors.New("a key name is A to Z, 0 to 9 and _")
		}
		if keys[name] != nil {
			return nil, nil, errors.New(name + ": named twice")
		}
		val, ok := asStr(km["value"])
		if !ok || len([]rune(val)) < 8 {
			return nil, nil, errors.New(name + ": value missing or shorter than 8 characters")
		}
		k := &runKey{name: name, value: secret(val)}
		keys[name] = k
		pv, has := km["programs"]
		if !has {
			continue
		}
		pl, ok := pv.([]any)
		if !ok || len(pl) < 1 || len(pl) > 64 {
			return nil, nil, errors.New(name + ": programs is 1 to 64 bindings")
		}
		for _, y := range pl {
			b, err := parseBinding(name, y)
			if err != nil {
				return nil, nil, err
			}
			k.programs = append(k.programs, b)
		}
		if av, has := km["env_allow"]; has {
			l, ok := asStrList(av)
			if !ok {
				return nil, nil, errors.New(name + ": env_allow names variables")
			}
			for _, v := range l {
				if !envNameRe.MatchString(v) || neverAllowed.MatchString(v) {
					return nil, nil, errors.New(name + ": env_allow names variables, never DYLD_*, LD_* or NODE_OPTIONS")
				}
			}
			k.allow = l
		}
	}
	return c, keys, nil
}

func parseBinding(name string, y any) (binding, error) {
	bm, ok := y.(map[string]any)
	if !ok {
		return binding{}, errors.New(name + ": a binding is path, pin and commands")
	}
	for f := range bm {
		if f != "path" && f != "pin" && f != "commands" {
			return binding{}, errors.New(name + ": a binding is path, pin and commands")
		}
	}
	p, _ := asStr(bm["path"])
	if real, err := realPath(p); !filepath.IsAbs(p) || err != nil || real != p {
		return binding{}, errors.New(name + ": a program is named by its absolute real path")
	}
	b := binding{path: p, name: ruleName(p)}
	b.pin, _ = asStr(bm["pin"])
	if !pinRe.MatchString(b.pin) {
		return binding{}, errors.New(name + ": a pin is sha256: and 64 hex digits")
	}
	if runsCode(p) {
		return binding{}, errors.New(name + ": " + b.name + " runs any code it is given, so no key is bound to it")
	}
	if cv, has := bm["commands"]; has {
		l, ok := asStrList(cv)
		if !ok || len(l) > 64 {
			return binding{}, errors.New(name + ": commands are 1 to 256 printable characters, words apart by one space")
		}
		b.commands = [][]string{}
		for _, c := range l {
			if len(c) > 256 || !commandRe.MatchString(c) {
				return binding{}, errors.New(name + ": commands are 1 to 256 printable characters, words apart by one space")
			}
			b.commands = append(b.commands, strings.Split(c, " "))
		}
	}
	if listedPrograms[b.name] && len(b.commands) == 0 {
		return binding{}, errors.New(name + ": " + b.name + " gets a key only for the commands its rule lists")
	}
	return b, nil
}

func realPath(p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	return filepath.Abs(r)
}

func executable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && canExecute(p)
}

// psqlOpt is one option as psql's getopt_long reads it: its long name (or the letter, for one this file does not
// name), its value, and where it sits in the arguments (from at to end; short is the letter's place in a cluster).
type psqlOpt struct {
	name, value    string
	at, end, short int
}

var (
	psqlLongValue = []string{"command", "dbname", "file", "field-separator", "host", "log-file", "output", "port", "pset", "record-separator", "set", "table-attr", "username", "variable"}
	psqlLongFlag  = []string{"echo-all", "echo-errors", "echo-queries", "echo-hidden", "list", "no-readline", "quiet", "single-step", "single-line", "no-align", "html", "tuples-only", "expanded", "field-separator-zero", "record-separator-zero", "no-password", "password", "no-psqlrc", "single-transaction", "help", "version", "csv"}
	psqlShortLong = map[byte]string{'c': "command", 'd': "dbname", 'f': "file", 'F': "field-separator", 'h': "host", 'L': "log-file", 'o': "output", 'p': "port", 'P': "pset", 'R': "record-separator", 'T': "table-attr", 'U': "username", 'v': "set"}
	conninfoPair  = regexp.MustCompile(`([A-Za-z_]+)` + jsSpace + `*=` + jsSpace + `*('(?:[^'\\]|\\.)*'|\S*)`)
)

// psqlLongName is the option a --NAME means: the exact name, or the one option it starts; "" when none or several.
func psqlLongName(n string) string {
	all := append(append([]string{}, psqlLongValue...), psqlLongFlag...)
	if slices.Contains(all, n) {
		return n
	}
	found := ""
	for _, o := range all {
		if n != "" && strings.HasPrefix(o, n) {
			if found != "" {
				return ""
			}
			found = o
		}
	}
	return found
}

// psqlScan walks psql's arguments as getopt_long does (values attached, after =, or in the next word; non-options
// anywhere) and returns the options and the plain arguments (the database and the user).
func psqlScan(args []string) (opts []psqlOpt, plain []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			plain = append(plain, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "--") {
			name, val, eq := strings.Cut(a[2:], "=")
			o := psqlOpt{name: psqlLongName(name), at: i, end: i}
			if slices.Contains(psqlLongValue, o.name) {
				if eq {
					o.value = val
				} else if i+1 < len(args) {
					i++
					o.value, o.end = args[i], i
				}
			}
			opts = append(opts, o)
			continue
		}
		if len(a) > 1 && a[0] == '-' {
			for j := 1; j < len(a); j++ {
				long, takes := psqlShortLong[a[j]]
				if !takes {
					opts = append(opts, psqlOpt{name: string(a[j]), at: i, end: i, short: j})
					continue
				}
				o := psqlOpt{name: long, at: i, end: i, short: j}
				if j+1 < len(a) {
					o.value = a[j+1:]
				} else if i+1 < len(args) {
					i++
					o.value, o.end = args[i], i
				}
				opts = append(opts, o)
				break
			}
			continue
		}
		plain = append(plain, a)
	}
	return opts, plain
}

// psqlLocalConninfo: a plain database name, or a key=value connection string whose every host is a socket directory
// (an absolute path) and that names no hostaddr or service (a service file can name any host). A URI is refused.
func psqlLocalConninfo(v string) bool {
	if strings.Contains(v, "://") {
		return false
	}
	if !strings.Contains(v, "=") {
		return true
	}
	hosts := 0
	for _, m := range conninfoPair.FindAllStringSubmatch(v, -1) {
		val := m[2]
		if len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
			val = val[1 : len(val)-1]
		}
		switch strings.ToLower(m[1]) {
		case "hostaddr", "service":
			return false
		case "host":
			hosts++
			for _, h := range strings.Split(val, ",") {
				if !strings.HasPrefix(h, "/") {
					return false
				}
			}
		}
	}
	return hosts <= 1
}

// psqlPin reads a -f file once, checks those bytes, and gives psql `-f -` with them on standard input: psql opens
// the path again after the check, so the file could be swapped in between (RT-11).
func psqlPin(args []string, cwd string) ([]string, []byte, string) {
	opts, _ := psqlScan(args)
	var f *psqlOpt
	for i := range opts {
		if opts[i].name == "file" {
			f = &opts[i]
		}
	}
	if f == nil {
		return args, nil, ""
	}
	p := f.value
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	text, err := readRegularFileBounded(p, 1<<20)
	if err != nil {
		return nil, nil, "psql -f: the file cannot be read to check it"
	}
	if psqlMeta(string(text)) {
		return nil, nil, "psql -f: the file holds a meta-command that runs a program, reads another file or opens an editor"
	}
	out := append([]string{}, args[:f.at]...)
	if f.short > 1 {
		out = append(out, args[f.at][:f.short])
	}
	out = append(out, "-f", "-")
	out = append(out, args[f.end+1:]...)
	return out, text, ""
}

type runRefusal struct{ code, detail string }

type runPlan struct {
	program, argv0 string
	args, env      []string
	keys           []*runKey
	stdin          []byte // a psql -f file's checked bytes, or nil
}

// decideRun decides one run: a refusal, or what to start.
func decideRun(keys map[string]*runKey, names, argv []string, env map[string]string, cwd string) (*runPlan, *runRefusal) {
	if len(names) == 0 || len(argv) == 0 {
		return nil, &runRefusal{"bad-request", "run NAME... -- PROGRAM [ARGS...]"}
	}
	var ks []*runKey
	for _, n := range names {
		k := keys[n]
		if k == nil || k.programs == nil {
			return nil, &runRefusal{"unknown-key", n + " is not a key for programs"}
		}
		ks = append(ks, k)
	}
	typed, args := argv[0], argv[1:]
	if runsCode(typed) {
		return nil, &runRefusal{"code-runner", filepath.Base(typed) + " runs any code it is given"}
	}
	var tries []string
	if strings.Contains(typed, "/") {
		tries = []string{typed}
	} else {
		for _, d := range strings.Split(env["PATH"], ":") {
			if d != "" {
				tries = append(tries, filepath.Join(d, typed))
			}
		}
	}
	found := ""
	for _, t := range tries {
		if !filepath.IsAbs(t) {
			t = filepath.Join(cwd, t)
		}
		if executable(t) {
			found = t
			break
		}
	}
	if found == "" {
		return nil, &runRefusal{"program-not-bound", typed + " is not found"}
	}
	real, err := realPath(found)
	if err != nil {
		return nil, &runRefusal{"program-not-bound", "the program cannot be read"}
	}
	if runsCode(real) {
		return nil, &runRefusal{"code-runner", filepath.Base(real) + " runs any code it is given"}
	}
	bytes, err := os.ReadFile(real)
	if err != nil {
		return nil, &runRefusal{"program-not-bound", "the program cannot be read"}
	}
	sum := sha256.Sum256(bytes)
	pin := "sha256:" + hex.EncodeToString(sum[:])
	for _, k := range ks {
		var b *binding
		for i := range k.programs {
			if k.programs[i].path == real {
				b = &k.programs[i]
				break
			}
		}
		if b == nil {
			return nil, &runRefusal{"program-not-bound", k.name + " is not bound to " + real}
		}
		if b.pin != pin {
			return nil, &runRefusal{"program-changed", real + " changed since " + k.name + " was bound to it"}
		}
		if b.commands != nil && !listed(b.commands, args) {
			var cs []string
			for _, c := range b.commands {
				cs = append(cs, strings.Join(c, " "))
			}
			return nil, &runRefusal{"command-not-listed", k.name + " runs " + b.name + " only as: " + strings.Join(cs, ", ")}
		}
	}
	name := ruleName(real)
	if listedPrograms[name] {
		if why := listedRefusal(name, args, cwd); why != "" {
			return nil, &runRefusal{"command-refused", why}
		}
	}
	// Built, not filtered: later entries win, the values last.
	out := map[string]string{}
	for k, v := range env {
		if passedEnv.MatchString(k) {
			out[k] = v
		}
	}
	var path []string
	for _, d := range append(append([]string{}, systemPath...), filepath.Dir(real)) {
		if !contains(path, d) {
			path = append(path, d)
		}
	}
	out["PATH"] = strings.Join(path, ":")
	for _, k := range ks {
		for _, v := range k.allow {
			if x, ok := env[v]; ok {
				out[v] = x
			}
		}
	}
	for _, kv := range forcedEnv(name) {
		out[kv[0]] = kv[1]
	}
	for _, k := range ks {
		out[k.name] = string(k.value)
	}
	var pinned []byte
	if name == "psql" {
		a, data, why := psqlPin(args, cwd)
		if why != "" {
			return nil, &runRefusal{"command-refused", why}
		}
		args, pinned = a, data
	}
	plan := &runPlan{program: real, argv0: typed, args: append(leadingArgs(name), args...), keys: ks, stdin: pinned}
	for k, v := range out {
		plan.env = append(plan.env, k+"="+v)
	}
	return plan, nil
}

func listed(commands [][]string, args []string) bool {
	for _, c := range commands {
		if len(c) <= len(args) {
			ok := true
			for i, w := range c {
				ok = ok && args[i] == w
			}
			if ok {
				return true
			}
		}
	}
	return false
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// argvDigest: SHA-256 over the arguments as given, each followed by a NUL.
func argvDigest(args []string) string {
	h := sha256.New()
	for _, a := range args {
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

const withheldOutput = "\n[output withheld: a secret was still readable in it after scrubbing]\n"

// runMain is `--config FILE run NAME... -- PROGRAM [ARGS...]`. It returns
// the exit status: the program's, 77 for a refusal, 78 for a bad config.
func runMain(cfgPath string, names, argv []string, stdout, stderr io.Writer) int {
	c, keys, err := loadRunConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "stand-in: refusing to start:", err.Error())
		return 78
	}
	sp := &SwapPoint{cfg: c, keys: map[string]*Key{}, budgets: map[string]*budget{}, rprev: "start"}
	if err := sp.openReceipts(); err != nil {
		fmt.Fprintln(stderr, "stand-in: refusing to start:", err.Error())
		return 78
	}
	defer sp.closeReceipts()
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	cwd, _ := os.Getwd()
	plan, ref := decideRun(keys, names, argv, env, cwd)
	typed := ""
	if len(argv) > 0 {
		typed = argv[0]
	}
	// What was typed is cleaned as in every receipt (section 9): a value typed
	// where a name or a program goes is not written.
	all := make([]*Key, 0, len(keys))
	for _, k := range keys {
		all = append(all, &Key{Name: k.name, value: k.value})
	}
	clean := newScrubber(all)
	said := make([]string, len(names))
	for i, n := range names {
		said[i] = clean.receiptText(n)
	}
	err = sp.writeLine(func(o *jobj) {
		if ref != nil {
			o.str("decision", "refuse").str("code", ref.code).raw("names", strArrayJSON(said)).str("program", clean.receiptText(typed))
		} else {
			o.str("decision", "run").raw("names", strArrayJSON(names)).str("program", plan.program).str("argv_sha256", argvDigest(argv[1:])).str("exposure", "E2")
		}
	})
	if err != nil {
		fmt.Fprintln(stderr, "stand-in: refused audit-failed: the receipt could not be written; nothing ran")
		return 77
	}
	if ref != nil {
		fmt.Fprintf(stderr, "stand-in: refused %s: %s\n", ref.code, clean.receiptText(ref.detail))
		return 77
	}
	var ks []*Key
	for _, k := range plan.keys {
		ks = append(ks, &Key{Name: k.name, value: k.value})
	}
	sc := newScrubber(ks)
	cmd := &exec.Cmd{Path: plan.program, Args: append([]string{plan.argv0}, plan.args...), Env: plan.env, Dir: cwd, Stdin: os.Stdin}
	if plan.stdin != nil {
		cmd.Stdin = bytes.NewReader(plan.stdin)
	}
	outR, _ := cmd.StdoutPipe()
	errR, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return 127
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	withheld := false
	pump := func(r io.Reader, w io.Writer) {
		defer wg.Done()
		st := sc.newStream()
		cut := false
		buf := make([]byte, 32768)
		for {
			n, rerr := r.Read(buf)
			final := rerr != nil
			if !cut {
				chunk, c := st.feed(buf[:n], final)
				if c {
					cut = true
					mu.Lock()
					withheld = true
					mu.Unlock()
				} else if len(chunk) > 0 {
					w.Write(chunk)
				}
			}
			if final {
				return
			}
		}
	}
	wg.Add(2)
	go pump(outR, stdout)
	go pump(errR, stderr)
	wg.Wait()
	werr := cmd.Wait()
	if withheld {
		io.WriteString(stderr, withheldOutput)
	}
	if werr != nil {
		var ee *exec.ExitError
		if !errors.As(werr, &ee) {
			return 127
		}
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return cmd.ProcessState.ExitCode()
}
