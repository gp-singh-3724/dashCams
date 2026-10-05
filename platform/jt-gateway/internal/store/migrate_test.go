package store

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dashcams/platform/jt-gateway/migrations"
)

// ledgerFake is a fake database with a working schema_migration table.
type ledgerFake struct {
	*fakeDB
	applied []AppliedMigration
	ran     []string
}

func newLedgerFake() *ledgerFake {
	l := &ledgerFake{fakeDB: newFakeDB()}
	l.ExecFn = func(sql string, args []any) (pgconn.CommandTag, error) {
		switch {
		case strings.HasPrefix(sql, "INSERT INTO schema_migration"):
			a := AppliedMigration{Name: argStr(args, 1), Checksum: argStr(args, 2)}
			if v, ok := args[0].(int); ok {
				a.Version = v
			}
			l.applied = append(l.applied, a)
		case strings.Contains(sql, "schema_migration"), strings.Contains(sql, "pg_advisory"):
			// Ledger DDL and locking, not a migration body.
		default:
			l.ran = append(l.ran, sql)
		}
		return okTag(), nil
	}
	l.QueryFn = func(string, []any) (pgx.Rows, error) {
		vals := make([][]any, 0, len(l.applied))
		for _, a := range l.applied {
			vals = append(vals, []any{a.Version, a.Name, a.Checksum})
		}
		return &fakeRows{values: vals}, nil
	}
	return l
}

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"0001_init.sql":  {Data: []byte("CREATE TABLE a ();")},
		"0002_more.sql":  {Data: []byte("CREATE TABLE b ();")},
		"notes.md":       {Data: []byte("not a migration")},
		"0010_later.sql": {Data: []byte("CREATE TABLE c ();")},
	}
}

func TestLoadMigrationsOrdersByVersion(t *testing.T) {
	got, err := LoadMigrations(testFS())
	if err != nil {
		t.Fatalf("LoadMigrations: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("loaded %d migrations, want 3 (non-.sql files ignored)", len(got))
	}
	// Lexical order would put 0010 before 0002; numeric order must not.
	want := []int{1, 2, 10}
	for i, m := range got {
		if m.Version != want[i] {
			t.Errorf("position %d is version %d, want %d", i, m.Version, want[i])
		}
		if m.Checksum == "" {
			t.Errorf("%s has no checksum", m.Filename())
		}
	}
	if got[0].Filename() != "0001_init.sql" {
		t.Errorf("Filename = %q", got[0].Filename())
	}
}

func TestLoadMigrationsRejectsBadNames(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"no separator":   {"0001.sql": {Data: []byte("")}},
		"not a number":   {"abcd_init.sql": {Data: []byte("")}},
		"zero version":   {"0000_init.sql": {Data: []byte("")}},
		"no description": {"0001_.sql": {Data: []byte("")}},
		"duplicate version": {
			"0001_init.sql":  {Data: []byte("")},
			"0001_other.sql": {Data: []byte("")},
		},
	}
	for name, fsys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadMigrations(fsys); !errors.Is(err, ErrMigrationName) {
				t.Errorf("LoadMigrations = %v, want ErrMigrationName", err)
			}
		})
	}
}

func TestMigrateAppliesInOrderAndIsIdempotent(t *testing.T) {
	db := newLedgerFake()
	m := NewMigrator(db, testFS(), nil, quietLogger())
	ctx := testContext(t)

	applied, err := m.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 3 {
		t.Fatalf("applied %d migrations, want 3", len(applied))
	}
	if db.ran[0] != "CREATE TABLE a ();" || db.ran[2] != "CREATE TABLE c ();" {
		t.Errorf("migrations ran out of order: %v", db.ran)
	}

	// A second run must be a no-op; a migration runner that reapplies is a
	// migration runner that drops a table on the second deploy.
	again, err := m.Migrate(ctx)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if len(again) != 0 {
		t.Errorf("second run applied %d migrations, want 0", len(again))
	}
	if len(db.ran) != 3 {
		t.Errorf("bodies executed %d times in total, want 3", len(db.ran))
	}
}

func TestMigrateRefusesAnEditedMigration(t *testing.T) {
	db := newLedgerFake()
	fsys := testFS()
	ctx := testContext(t)

	if _, err := NewMigrator(db, fsys, nil, quietLogger()).Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	// Someone edits an applied file rather than adding a new one. Every
	// environment now silently disagrees about what the schema is, so the
	// runner refuses to start rather than papering over it.
	edited := testFS()
	edited["0001_init.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE a (x int);")}

	m := NewMigrator(db, edited, nil, quietLogger())
	if _, err := m.Migrate(ctx); !errors.Is(err, ErrMigrationChanged) {
		t.Errorf("Migrate over an edited file = %v, want ErrMigrationChanged", err)
	}
	if _, err := m.Pending(ctx); !errors.Is(err, ErrMigrationChanged) {
		t.Errorf("Pending over an edited file = %v, want ErrMigrationChanged", err)
	}
}

func TestPendingReportsUnapplied(t *testing.T) {
	db := newLedgerFake()
	m := NewMigrator(db, testFS(), nil, quietLogger())
	ctx := testContext(t)

	pending, err := m.Pending(ctx)
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 3 {
		t.Fatalf("pending = %d, want 3 on a fresh database", len(pending))
	}
	if _, err = m.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if pending, err = m.Pending(ctx); err != nil || len(pending) != 0 {
		t.Errorf("Pending after Migrate = %v, %v; want none", pending, err)
	}
}

func TestPendingOnADatabaseWithNoLedger(t *testing.T) {
	db := newFakeDB()
	// 42P01 is "undefined_table": the ledger has never been created, so
	// everything is pending rather than an error.
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return nil, &pgconn.PgError{Code: "42P01", Message: "relation does not exist"}
	}
	pending, err := NewMigrator(db, testFS(), nil, quietLogger()).Pending(testContext(t))
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 3 {
		t.Errorf("pending = %d, want 3", len(pending))
	}
}

func TestMigrateRollsBackOnFailure(t *testing.T) {
	db := newLedgerFake()
	boom := errors.New("syntax error at or near")
	inner := db.ExecFn
	db.ExecFn = func(sql string, args []any) (pgconn.CommandTag, error) {
		if strings.Contains(sql, "CREATE TABLE b") {
			return pgconn.CommandTag{}, boom
		}
		return inner(sql, args)
	}

	m := NewMigrator(db, testFS(), nil, quietLogger())
	if _, err := m.Migrate(testContext(t)); !errors.Is(err, boom) {
		t.Fatalf("Migrate = %v, want the failure wrapped", err)
	}
	// Everything is in one transaction, so nothing is half-applied. The fake
	// records the ledger insert that the rollback would have discarded, so the
	// assertion is on the transaction never having committed.
	tx, ok := db.lastTransaction()
	if !ok || tx.committed {
		t.Error("a failed migration committed its transaction")
	}
}

func TestEmbeddedMigrationsAreWellFormed(t *testing.T) {
	got, err := LoadMigrations(migrations.FS)
	if err != nil {
		t.Fatalf("LoadMigrations over the embedded FS: %v", err)
	}
	if len(got) < 2 {
		t.Fatalf("loaded %d embedded migrations, want at least the init pair", len(got))
	}
	if got[0].Version != 1 || !strings.Contains(got[0].SQL, "CREATE TABLE IF NOT EXISTS device_credential") {
		t.Errorf("0001 does not create the credential table")
	}
	// The whole schema must be reachable from the shipped files.
	all := got[0].SQL + "\n" + got[1].SQL
	for _, table := range []string{
		"tenant", "device", "device_credential", "device_credential_history",
		"session", "location", "alarm", "protocol_finding", "audit_log", "consent_record",
	} {
		if !strings.Contains(all, "CREATE TABLE IF NOT EXISTS "+table) {
			t.Errorf("migration 0001 does not create %s", table)
		}
	}
	// tenant_id everywhere is the seam the whole schema depends on.
	for _, table := range []string{"location", "alarm", "protocol_finding", "audit_log", "consent_record"} {
		idx := strings.Index(all, "CREATE TABLE IF NOT EXISTS "+table)
		if idx < 0 {
			continue
		}
		body := all[idx:]
		if end := strings.Index(body, ");"); end > 0 {
			body = body[:end]
		}
		if !strings.Contains(body, "tenant_id") {
			t.Errorf("%s has no tenant_id column", table)
		}
	}
}
