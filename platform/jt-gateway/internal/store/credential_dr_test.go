//go:build integration

package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dashcams/platform/jt-gateway/migrations"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// TestIntegrationCredentialRestoreIntoAnotherDatabase is the scenario the
// credential tooling exists for, end to end.
//
// Measured before any of this existed: a gateway started against a freshly
// created empty database with 3,000 enrolled devices produced 3,000
// authentication failures, one per device. The fleet only appeared to recover
// because the simulator re-registers; a real device never does, and its
// comment says so — "a real device would be stranded". There was no admin API,
// no CLI, no export and no import, so recovery from a bad restore or a region
// rebuild that missed one table meant an RDS snapshot or a hundred thousand
// site visits.
//
// This test builds the real jtcred binary, stands up two genuinely separate
// databases, enrols devices in the first, proves they cannot authenticate
// against the second, exports, imports, and proves they can. It uses
// [PostgresCredentialStore.Verify] — the gateway's actual authentication path
// — rather than comparing rows, because "the row is present" and "the device
// can authenticate" are different claims and only the second one matters.
func TestIntegrationCredentialRestoreIntoAnotherDatabase(t *testing.T) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s is not set; skipping the live-database tests", dsnEnv)
	}
	ctx := context.Background()
	jtcred := buildJTCred(t)

	stamp := time.Now().UnixNano()
	srcDSN, srcPool, srcStore := freshDatabase(t, dsn, fmt.Sprintf("cred_src_%d", stamp))
	dstDSN, _, dstStore := freshDatabase(t, dsn, fmt.Sprintf("cred_dst_%d", stamp))

	// Enrol devices exactly as the gateway does on 0x0100, across both
	// editions of the standard: a 2019 twenty-digit padded terminal id, a 2013
	// twelve-digit one, and a bare IMEI. All three must survive the round trip
	// onto the same keys, because a credential filed under a different key is
	// a device that can never authenticate again.
	src := NewCredentialStore(srcStore)
	enrolled := []struct{ terminal, code string }{
		{"860123456789012", "PLAIN-IMEI-CODE"},
		{"00000860123456789013", "JT2019-PADDED-CODE"},
		{"012345678901", "JT2013-BCD6-CODE"},
		{"860123456789015", `awkward,code "with" \escapes\ 中文`},
	}
	for _, e := range enrolled {
		if err := src.Issue(ctx, e.terminal, e.code); err != nil {
			t.Fatalf("Issue(%s): %v", e.terminal, err)
		}
	}

	// The disaster: a different, empty database. Every device fails.
	dst := NewCredentialStore(dstStore)
	for _, e := range enrolled {
		err := dst.Verify(ctx, e.terminal, e.code)
		if !errors.Is(err, ErrNoCredential) {
			t.Fatalf("Verify against the empty database = %v, want ErrNoCredential", err)
		}
	}
	if got := dst.Stats().Misses; got != int64(len(enrolled)) {
		t.Fatalf("empty database produced %d credential misses, want %d", got, len(enrolled))
	}

	// Export from the source.
	file := filepath.Join(t.TempDir(), "fleet-credentials.jsonl")
	runJTCred(t, jtcred, "export", "-dsn", srcDSN, "-out", file, "-allow-credential-reveal")

	info, err := os.Stat(file)
	if err != nil {
		t.Fatalf("stat export: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("export file is mode %v, want 0600", perm)
	}

	// Without the acknowledgement flag the export must not happen at all.
	if _, _, code := tryJTCred(t, jtcred, "export", "-dsn", srcDSN,
		"-out", filepath.Join(t.TempDir(), "no.jsonl")); code == 0 {
		t.Error("export succeeded without -allow-credential-reveal")
	}

	// Restore into the second database.
	out := runJTCred(t, jtcred, "import", "-dsn", dstDSN, "-in", file)
	if !strings.Contains(out, fmt.Sprintf("%d new", len(enrolled))) {
		t.Errorf("import reported %q, want all %d as new", strings.TrimSpace(out), len(enrolled))
	}

	// The point of the whole exercise: the fleet authenticates again.
	for _, e := range enrolled {
		if verr := dst.Verify(ctx, e.terminal, e.code); verr != nil {
			t.Errorf("Verify(%s) after the restore: %v", e.terminal, verr)
		}
	}
	if got := dst.Stats().Verified; got != int64(len(enrolled)) {
		t.Errorf("%d devices authenticated after the restore, want %d", got, len(enrolled))
	}

	// A repeated restore is a no-op, which is what makes it safe to re-run
	// after an interrupted one.
	out = runJTCred(t, jtcred, "import", "-dsn", dstDSN, "-in", file)
	if !strings.Contains(out, fmt.Sprintf("%d already identical", len(enrolled))) {
		t.Errorf("second import reported %q, want every record unchanged", strings.TrimSpace(out))
	}

	// A stale file must not silently overwrite a live credential.
	rotated := filepath.Join(t.TempDir(), "stale.jsonl")
	writeStaleExport(t, file, rotated)
	out = runJTCred(t, jtcred, "import", "-dsn", dstDSN, "-in", rotated)
	if !strings.Contains(out, "1 conflicting (0 overwritten)") {
		t.Errorf("import of a stale file reported %q, want the conflict refused", strings.TrimSpace(out))
	}
	if verr := dst.Verify(ctx, enrolled[0].terminal, enrolled[0].code); verr != nil {
		t.Errorf("a refused conflict still changed the live credential: %v", verr)
	}

	// Revoke: the operation that lets a genuinely replaced unit register
	// again, and which nothing anywhere called before this tool existed.
	runJTCred(t, jtcred, "revoke", "-dsn", dstDSN,
		"-imei", enrolled[1].terminal, "-reason", "unit replaced under warranty")
	if verr := dst.Verify(ctx, enrolled[1].terminal, enrolled[1].code); !errors.Is(verr, ErrNoCredential) {
		t.Errorf("Verify after revoke = %v, want ErrNoCredential", verr)
	}
	history, err := dst.CredentialHistory(ctx, enrolled[1].terminal, 10)
	if err != nil {
		t.Fatalf("CredentialHistory: %v", err)
	}
	// Archived before deletion, so a revoke aimed at the wrong IMEI is
	// recoverable rather than terminal.
	if len(history) == 0 || history[0].AuthCode != enrolled[1].code {
		t.Errorf("revoked credential was not archived: %+v", history)
	}

	// And the audit chain the tool wrote into still verifies under the
	// gateway's own verifier. This is what proves jtcred's copy of the hash
	// construction matches store.AuditHash in situ, not just against a vector.
	checked, err := dstStore.VerifyAudit(ctx, 100)
	if err != nil {
		t.Fatalf("VerifyAudit over rows written by jtcred: %v", err)
	}
	if checked == 0 {
		t.Error("jtcred wrote no audit rows")
	}

	var actions []string
	rows, err := srcPool.Query(ctx, `SELECT action FROM audit_log ORDER BY seq`)
	if err != nil {
		t.Fatalf("read source audit log: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		if serr := rows.Scan(&a); serr != nil {
			t.Fatalf("scan action: %v", serr)
		}
		actions = append(actions, a)
	}
	if rerr := rows.Err(); rerr != nil {
		t.Fatalf("iterate source audit log: %v", rerr)
	}
	// Taking a copy of every credential in the fleet is a recorded fact.
	if !contains(actions, "credential.export") {
		t.Errorf("the export was not recorded in the audit log: %v", actions)
	}
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// buildJTCred compiles the real command under test.
//
// Building it rather than exercising the package directly is the point: the
// flag guards, the file mode and the exit statuses are part of what has to
// work, and none of them are reachable from a library call.
func buildJTCred(t *testing.T) string {
	t.Helper()
	toolsDir, err := filepath.Abs(filepath.Join("..", "..", "..", "jt-tools"))
	if err != nil {
		t.Fatalf("locate jt-tools: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(toolsDir, "cmd", "jtcred")); serr != nil {
		t.Skipf("jt-tools/cmd/jtcred is not present: %v", serr)
	}
	bin := filepath.Join(t.TempDir(), "jtcred")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/jtcred")
	cmd.Dir = toolsDir
	if out, berr := cmd.CombinedOutput(); berr != nil {
		t.Fatalf("build jtcred: %v\n%s", berr, out)
	}
	return bin
}

// runJTCred runs the tool and fails the test if it does not succeed.
func runJTCred(t *testing.T, bin string, args ...string) string {
	t.Helper()
	stdout, stderr, code := tryJTCred(t, bin, args...)
	if code != 0 {
		t.Fatalf("jtcred %s exited %d\nstdout: %s\nstderr: %s",
			strings.Join(args, " "), code, stdout, stderr)
	}
	return stdout
}

// tryJTCred runs the tool and returns its streams and exit status.
func tryJTCred(t *testing.T, bin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		code = 0
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		t.Fatalf("run jtcred: %v", err)
	}
	return out.String(), errb.String(), code
}

// freshDatabase creates a brand new database, migrates it, and returns a DSN
// pointing at it along with a pool and store.
//
// A separate database rather than a separate schema, because the failure being
// reproduced is a restore into a different database — a rebuilt region, a
// snapshot restored to a new instance — and a schema in the same database
// shares a catalog, a connection and a set of extensions with the original.
func freshDatabase(t *testing.T, adminDSN, name string) (string, *pgxpool.Pool, *Store) {
	t.Helper()
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer admin.Close()

	// CREATE DATABASE cannot run inside a transaction, and the identifier is
	// generated here rather than supplied, so interpolation is safe.
	if _, err = admin.Exec(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	t.Cleanup(func() {
		cleanup, cerr := pgxpool.New(context.Background(), adminDSN)
		if cerr != nil {
			t.Logf("reconnect to drop %s: %v", name, cerr)
			return
		}
		defer cleanup.Close()
		if _, derr := cleanup.Exec(context.Background(),
			`DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE)`); derr != nil {
			t.Logf("drop database %s: %v", name, derr)
		}
	})

	dsn := replaceDatabase(t, adminDSN, name)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect to %s: %v", name, err)
	}
	t.Cleanup(pool.Close)

	if _, err = pool.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS postgis"); err != nil {
		t.Fatalf("create postgis in %s: %v", name, err)
	}
	if _, err = NewMigrator(pool, migrations.FS, nil, quietLogger()).Migrate(ctx); err != nil {
		t.Fatalf("migrate %s: %v", name, err)
	}

	st, err := New(Config{DB: pool, NodeID: "dr-node", Clock: clock.NewFake(epoch), Logger: quietLogger()})
	if err != nil {
		t.Fatalf("open store on %s: %v", name, err)
	}
	return dsn, pool, st
}

// replaceDatabase points a DSN at a different database on the same server.
func replaceDatabase(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	u.Path = "/" + name
	return u.String()
}

// writeStaleExport copies an export with the first record's code changed,
// standing in for an older dump taken before a rotation.
func writeStaleExport(t *testing.T, from, to string) {
	t.Helper()
	body, err := os.ReadFile(from) //nolint:gosec // a path this test created
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	// The export is ordered by IMEI, so the record to age is found by its
	// code rather than by position.
	stale := strings.Replace(string(body), "PLAIN-IMEI-CODE", "STALE-OLD-CODE", 1)
	if stale == string(body) {
		t.Fatal("the export did not contain the record this test ages")
	}
	if werr := os.WriteFile(to, []byte(stale), 0o600); werr != nil {
		t.Fatalf("write stale export: %v", werr)
	}
}
