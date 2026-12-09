package swappoint

import (
	"strings"
	"testing"
)

// A listed program's arguments are refused here exactly when the reference
// refuses them (section 7.8). Files named to psql -f do not exist, in both.
func FuzzListedRefusal(f *testing.F) {
	for _, s := range [][2]string{{"psql", "-c\x00select 1"}, {"psql", "-c\x00select 1\x00-c\\! id"}, {"psql", "--command=\\setenv X y"}, {"psql", "-Xf\x00x"},
		{"psql", "-c\x00\\o |sh"}, {"psql", "-c\x00\\copy t to PROGRAM 'x'"}, {"mysql", "-e\x00system id"}, {"mysql", "-e\x00x\x00--pag=cat"}, {"mysql", "--execute=select 1; tee x"},
		{"sqlite3", "app.db\x00.sh id"}, {"sqlite3", "app.db\x00select 1;\n .x"}, {"sqlite3", "app.db\x00select load_extension ('x')"}, {"sqlite3", "app.db\x00--init\x00x\x00y"},
		{"git", "push\x00--exec=x"}, {"git", "push\x00-c"}, {"git", "clone\x00-qcx=y\x00u"}, {"git", "fetch\x00--upload-pa=x"}, {"git", "-C\x00w\x00clone\x00--recurs"}, {"gh", "alias\x00set"}, {"aws", "configure"}, {"aws", "--region\x00r\x00configure\x00list"}, {"gh", "-h\x00github.com\x00auth\x00token"}, {"gh", "repo\x00clone\x00o/r\x00--\x00-ux"}, {"gh", "gist\x00clone\x00x\x00--\x00-ux"},
		{"gh", "api\x00/u\x00-q\x00$ENV.X"}, {"gh", "api\x00-qenv"}, {"gh", "api\x00--hostname=x"}, {"aws", "s3\x00ls\x00--prof"}, {"psql", "-c\x00\\getenv v X"},
		{"psql", "-c\x00\\echo `id`"}, {"mysql", "-e\x00-- x\nsystem id"}, {"mysql", "-e\x00ſystem id"}, {"sqlite3", "a\x00select fts3_toKenizer(1)"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, name, joined string) {
		if !listedPrograms[name] || strings.ContainsRune(joined, 0xfffd) {
			return
		}
		args := strings.Split(joined, "\x00")
		var want bool
		ask(t, map[string]any{"op": "listed", "name": name, "args": args}, &want)
		if got := listedRefusal(name, args, "/nonexistent") != ""; got != want {
			t.Fatalf("listedRefusal(%s, %q): the reference refuses %v, this %v", name, args, want, got)
		}
	})
}
