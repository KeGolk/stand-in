package swappoint

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// RT-11, what 1.0.1's first hardening left open for psql and mysql: a later host beats a listed command's host, a
// connection string names another server, -o and -L write past the scrub, mysql's TLS switches in loose and
// abbreviated spellings, and a psql -f file swapped after its check.
func TestV101ListedDatabaseHostsTLSAndOutput(t *testing.T) {
	dir := t.TempDir()
	refused := [][]string{
		{"psql", "-c", "select 1", "-h", "db.example.com", "-h", "evil.example"},
		{"psql", "-c", "select 1", "-hdb.example.com", "--host=evil.example"},
		{"psql", "-c", "select 1", "-p", "5432", "--port", "6432"},
		{"psql", "-c", "select 1", "host=evil.example dbname=app"},
		{"psql", "-c", "select 1", "postgresql://evil.example/app"},
		{"psql", "-c", "select 1", "-d", "host = 'evil.example' dbname=app"},
		{"psql", "-c", "select 1", "-d", "host=/tmp,evil.example"},
		{"psql", "-c", "select 1", "--dbname=hostaddr=10.0.0.5"},
		{"psql", "-c", "select 1", "-d", "service=prod"},
		{"psql", "-c", "select 1", "-o", "out.txt"},
		{"psql", "-c", "select 1", "--log-file", "log.txt"},
		{"mysql", "-e", "select 1", "-h", "db.example.com", "--host=evil.example"},
		{"mysql", "-e", "select 1", "-hdb.example.com", "-hevil.example"},
		{"mysql", "-e", "select 1", "-P", "3306", "--port=3307"},
		{"mysql", "-e", "select 1", "--loose-ssl-mode=DISABLED"},
		{"mysql", "-e", "select 1", "--ssl-mo=disabled"},
		{"mysql", "-e", "select 1", "--ssl_mode=PREFERRED"},
		{"mysql", "-e", "select 1", "--ssl-mode", "preferred"},
		{"mysql", "-e", "select 1", "--loose-skip-ssl"},
		{"mysql", "-e", "select 1", "--ssl=0"},
		{"mysql", "-e", "select 1", "--disable-ssl-verify-server-cert"},
		{"mysql", "-e", "select 1", "--loose-ssl-verify-server-cert=0"},
	}
	for _, c := range refused {
		if listedRefusal(c[0], c[1:], dir) == "" {
			t.Errorf("%v ran", c)
		}
	}
	allowed := [][]string{
		{"psql", "-c", "select 1", "-h", "db.example.com", "-p", "5432", "app"},
		{"psql", "-c", "select 1", "-d", "host=/tmp dbname=app"},
		{"psql", "--command", "select 'postgres://x'"},
		{"mysql", "-e", "select 1", "-h", "db.example.com", "-P", "3306"},
		{"mysql", "-e", "select 1", "--ssl-mode=REQUIRED"},
		{"mysql", "-e", "select 1", "--ssl-mode", "verify_identity"},
	}
	for _, c := range allowed {
		if why := listedRefusal(c[0], c[1:], dir); why != "" {
			t.Errorf("%v refused: %s", c, why)
		}
	}
}

func TestV101PsqlFileIsPinnedToTheCheckedBytes(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "q.sql")
	if err := os.WriteFile(f, []byte("select 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, form := range [][]string{{"-f", f}, {"-f" + f}, {"--file", f}, {"--fil=" + f}, {"-f", "q.sql"}} {
		args, data, why := psqlPin(append(append([]string{"-X"}, form...), "-v", "ON_ERROR_STOP=1"), dir)
		if why != "" || !slices.Equal(args, []string{"-X", "-f", "-", "-v", "ON_ERROR_STOP=1"}) || string(data) != "select 1;\n" {
			t.Errorf("%v: args %v, data %q, why %q", form, args, data, why)
		}
	}
	if err := os.WriteFile(f, []byte("\\! id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, why := psqlPin([]string{"-f", f}, dir); why == "" {
		t.Error("a meta-command in the pinned bytes ran")
	}
	if args, data, why := psqlPin([]string{"-c", "select 1"}, dir); why != "" || data != nil || len(args) != 2 {
		t.Error("-c has nothing to pin")
	}
}
