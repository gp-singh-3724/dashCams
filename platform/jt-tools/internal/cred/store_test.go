package cred

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// now is the fixed timestamp every test in this file stamps, so that an
// archived credential's superseded_at and an audit row's ts are exact rather
// than approximate.
var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}

// importFake answers the three statements an import reads: the existing-code
// lookup, the audit head, and everything else as a successful write.
//
// held is what the target database already contains, keyed by IMEI.
func importFake(held map[string]string) *fakeDB {
	db := newFakeDB()
	db.QueryFn = func(sql string, _ []any) (pgx.Rows, error) {
		if !strings.Contains(sql, "FROM device_credential WHERE imei = ANY") {
			return nil, errors.New("unexpected query: " + sql)
		}
		rows := make([][]any, 0, len(held))
		for imei, code := range held {
			rows = append(rows, []any{imei, code})
		}
		return &fakeRows{values: rows}, nil
	}
	db.RowFn = func(sql string, _ []any) pgx.Row {
		if strings.Contains(sql, "FROM audit_log") {
			// An empty chain, so the row appends onto the genesis hash.
			return &fakeRow{err: pgx.ErrNoRows}
		}
		return &fakeRow{err: pgx.ErrNoRows}
	}
	return db
}

func TestImportIntoAnEmptyDatabase(t *testing.T) {
	db := importFake(nil)
	records := sampleRecords()

	res, err := NewStore(db).Import(testCtx(t), records, ImportOptions{Actor: "op", Now: now})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	// The case the tool exists for: a restore into a database that has nothing.
	if res.Inserted != len(records) || res.Unchanged != 0 || res.Conflicts != 0 {
		t.Errorf("result = %+v, want everything inserted", res)
	}
	if n := db.execsMatching("INSERT INTO device_credential"); n != len(records) {
		t.Errorf("issued %d credential writes, want %d", n, len(records))
	}
	// Nothing was archived: there was nothing to archive, and an archive of an
	// absent row would put a phantom entry in the history an operator reads
	// during a recovery.
	if n := db.execsMatching("INSERT INTO device_credential_history"); n != 0 {
		t.Errorf("archived %d rows during a restore into an empty database", n)
	}
	if !db.tx.committed {
		t.Error("a successful import did not commit")
	}
}

func TestImportIsIdempotent(t *testing.T) {
	records := sampleRecords()
	held := map[string]string{}
	for _, r := range records {
		held[r.IMEI] = r.AuthCode
	}
	db := importFake(held)

	res, err := NewStore(db).Import(testCtx(t), records, ImportOptions{Actor: "op", Now: now})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	// Re-running an interrupted restore has to be safe, so a record the target
	// already holds identically must not be rewritten at all.
	if res.Unchanged != len(records) || res.Inserted != 0 {
		t.Errorf("result = %+v, want every record unchanged", res)
	}
	if n := db.execsMatching("INSERT INTO device_credential ("); n != 0 {
		t.Errorf("rewrote %d identical credentials", n)
	}
}

func TestImportRefusesToOverwriteADifferentCredential(t *testing.T) {
	records := sampleRecords()
	db := importFake(map[string]string{records[0].IMEI: "THE-LIVE-CODE"})

	res, err := NewStore(db).Import(testCtx(t), records, ImportOptions{Actor: "op", Now: now})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	// This is the safety property. The device in the field holds one of the two
	// codes; replacing the live one with a stale one from an older export
	// strands it, and nothing reports that until it next reconnects.
	if res.Conflicts != 1 || res.Overwritten != 0 || res.Inserted != 1 {
		t.Errorf("result = %+v, want one conflict left untouched", res)
	}
	if n := db.execsMatching("INSERT INTO device_credential ("); n != 1 {
		t.Errorf("wrote %d credentials, want only the one that was genuinely new", n)
	}
	if n := db.execsMatching("INSERT INTO device_credential_history"); n != 0 {
		t.Errorf("archived %d rows without overwriting anything", n)
	}
}

func TestImportOverwriteArchivesFirst(t *testing.T) {
	records := sampleRecords()
	db := importFake(map[string]string{records[0].IMEI: "THE-OLD-CODE"})

	res, err := NewStore(db).Import(testCtx(t), records,
		ImportOptions{Overwrite: true, Actor: "op", Now: now})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Conflicts != 1 || res.Overwritten != 1 {
		t.Errorf("result = %+v, want the conflict overwritten", res)
	}
	// Archive before overwrite, exactly as the gateway does on re-registration:
	// an operator who restores the wrong file gets the previous code back out
	// of the history table instead of a site visit.
	if n := db.execsMatching("INSERT INTO device_credential_history"); n != 1 {
		t.Fatalf("archived %d rows, want 1", n)
	}
	args := db.argsOf("INSERT INTO device_credential_history")
	if len(args) != 2 || args[0] != records[0].IMEI {
		t.Errorf("archived %v, want the conflicting device", args)
	}
	if ts, ok := args[1].(time.Time); !ok || !ts.Equal(now) {
		t.Errorf("superseded_at = %v, want the caller's timestamp", args[1])
	}
}

func TestImportDryRunWritesNothing(t *testing.T) {
	db := importFake(nil)
	records := sampleRecords()

	res, err := NewStore(db).Import(testCtx(t), records,
		ImportOptions{DryRun: true, Actor: "op", Now: now})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	// A dry run runs the whole transaction and rolls it back, so it reports
	// what a real one would do rather than guessing at it.
	if res.Inserted != len(records) {
		t.Errorf("result = %+v, want the real counts", res)
	}
	if db.tx.committed {
		t.Error("a dry run committed")
	}
	if !db.tx.rolledBack {
		t.Error("a dry run did not roll back")
	}
}

func TestImportCreatesMissingTenants(t *testing.T) {
	db := importFake(nil)
	records := sampleRecords()
	records[1].TenantID = "acquired-fleet"

	res, err := NewStore(db).Import(testCtx(t), records, ImportOptions{Actor: "op", Now: now})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	// device_credential has a foreign key to tenant, and the target of a
	// disaster recovery restore is by definition a database that does not have
	// the tenant yet. Failing on that would make the tool useless in exactly
	// its intended scenario.
	if n := db.execsMatching("INSERT INTO tenant"); n != 2 {
		t.Errorf("ensured %d tenants, want 2", n)
	}
	if res.TenantsCreated != 2 {
		t.Errorf("reported %d tenants created, want 2", res.TenantsCreated)
	}
	// One audit row per tenant touched.
	if n := db.execsMatching("INSERT INTO audit_log"); n != 2 {
		t.Errorf("wrote %d audit rows, want one per tenant", n)
	}
}

func TestImportRejectsAZeroTimestamp(t *testing.T) {
	_, err := NewStore(newFakeDB()).Import(testCtx(t), sampleRecords(), ImportOptions{})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("Import with no timestamp = %v, want ErrInvalidRecord", err)
	}
}

func TestImportOfNothingIsANoOp(t *testing.T) {
	db := newFakeDB()
	res, err := NewStore(db).Import(testCtx(t), nil, ImportOptions{Now: now})
	if err != nil || res != (ImportResult{}) {
		t.Errorf("Import(nil) = %+v, %v", res, err)
	}
	if db.begins != 0 {
		t.Error("Import(nil) opened a transaction")
	}
}

func TestImportPropagatesFailures(t *testing.T) {
	tests := []struct {
		name string
		fail string
	}{
		{"the credential write fails", "INSERT INTO device_credential ("},
		{"the tenant write fails", "INSERT INTO tenant"},
		{"the audit row fails", "INSERT INTO audit_log"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := importFake(nil)
			db.ExecFn = func(sql string, _ []any) (pgconn.CommandTag, error) {
				if strings.Contains(sql, tc.fail) {
					return pgconn.CommandTag{}, errors.New("write failed")
				}
				return pgconn.NewCommandTag("INSERT 0 1"), nil
			}
			_, err := NewStore(db).Import(testCtx(t), sampleRecords(),
				ImportOptions{Actor: "op", Now: now})
			if err == nil {
				t.Fatal("Import hid a failing statement")
			}
			// A partially restored fleet is the worst outcome available: it
			// looks complete until the devices that were missed start failing.
			if db.tx.committed {
				t.Error("a failed import committed anyway")
			}
			if !db.tx.rolledBack {
				t.Error("a failed import did not roll back")
			}
		})
	}
}

func TestImportFailsWhenTheTransactionCannotStart(t *testing.T) {
	db := importFake(nil)
	db.BeginErr = errors.New("pool exhausted")
	if _, err := NewStore(db).Import(testCtx(t), sampleRecords(),
		ImportOptions{Actor: "op", Now: now}); err == nil {
		t.Error("Import succeeded without a transaction")
	}
}

func TestExportReadsEveryCredentialInOrder(t *testing.T) {
	want := sampleRecords()
	db := newFakeDB()
	db.QueryFn = func(sql string, args []any) (pgx.Rows, error) {
		if !strings.Contains(sql, "ORDER BY imei") {
			// Two exports of the same database must produce byte-identical
			// files, or an operator comparing DR artefacts diffs row order.
			return nil, errors.New("export is not ordered")
		}
		if len(args) != 1 || args[0] != "acme" {
			return nil, errors.New("tenant filter not passed through")
		}
		rows := make([][]any, 0, len(want))
		for _, r := range want {
			rows = append(rows, []any{r.IMEI, r.TenantID, r.AuthCode, r.IssuedAt, r.IssuedBy, r.Rotations})
		}
		return &fakeRows{values: rows}, nil
	}

	got, err := NewStore(db).Export(testCtx(t), "acme")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if len(got) != len(want) || got[0].AuthCode != want[0].AuthCode {
		t.Errorf("Export = %+v", got)
	}
}

func TestExportPropagatesFailures(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) { return nil, errors.New("connection reset") }
	if _, err := NewStore(db).Export(testCtx(t), ""); err == nil {
		t.Error("Export hid a failing query")
	}

	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{err: errors.New("read failed mid-stream")}, nil
	}
	if _, err := NewStore(db).Export(testCtx(t), ""); err == nil {
		t.Error("Export hid a mid-stream failure")
	}
}

func TestCredentialReadsBackACode(t *testing.T) {
	db := newFakeDB()
	db.RowFn = func(_ string, args []any) pgx.Row {
		// The lookup must use the normalised key, not the twenty-digit
		// terminal id the 2019 edition puts on the wire.
		key, ok := args[0].(string)
		if !ok || key != "860123456789012" {
			return &fakeRow{err: fmt.Errorf("looked up %v", args[0])}
		}
		return &fakeRow{values: []any{"THE-CODE"}}
	}
	got, err := NewStore(db).Credential(testCtx(t), "00000860123456789012")
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	if got != "THE-CODE" {
		t.Errorf("Credential = %q", got)
	}
}

func TestCredentialReportsAMissingDevice(t *testing.T) {
	db := newFakeDB()
	if _, err := NewStore(db).Credential(testCtx(t), "860123456789012"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Credential for an unknown device = %v, want ErrNotFound", err)
	}
	if _, err := NewStore(db).Credential(testCtx(t), "no digits"); !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("Credential with a bad terminal id = %v, want ErrInvalidRecord", err)
	}
}

// revokeFake answers the tenant lookup and the audit head.
func revokeFake(tenant string) *fakeDB {
	db := newFakeDB()
	db.RowFn = func(sql string, _ []any) pgx.Row {
		switch {
		case strings.Contains(sql, "SELECT tenant_id FROM device_credential"):
			if tenant == "" {
				return &fakeRow{err: pgx.ErrNoRows}
			}
			return &fakeRow{values: []any{tenant}}
		default:
			return &fakeRow{err: pgx.ErrNoRows}
		}
	}
	return db
}

func TestRevokeArchivesBeforeDeleting(t *testing.T) {
	db := revokeFake("default")

	if err := NewStore(db).Revoke(testCtx(t), "00000860123456789012",
		"unit replaced under warranty", "op", now); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// A revoke aimed at the wrong IMEI must be recoverable rather than
	// terminal, so the archive has to happen and has to happen first.
	archive, del := -1, -1
	for i, c := range db.execs {
		switch {
		case strings.Contains(c.SQL, "INSERT INTO device_credential_history"):
			archive = i
		case strings.Contains(c.SQL, "DELETE FROM device_credential"):
			del = i
		}
	}
	if archive < 0 || del < 0 {
		t.Fatalf("statements issued: %d archive, %d delete", archive, del)
	}
	if archive > del {
		t.Error("the credential was deleted before it was archived")
	}
	if n := db.execsMatching("INSERT INTO audit_log"); n != 1 {
		t.Errorf("wrote %d audit rows, want 1", n)
	}
	if !db.tx.committed {
		t.Error("a successful revoke did not commit")
	}
}

func TestRevokeRejectsBadInput(t *testing.T) {
	db := revokeFake("default")
	st := NewStore(db)

	if err := st.Revoke(testCtx(t), "860123456789012", "", "op", now); !errors.Is(err, ErrInvalidRecord) {
		// A revoke with no recorded reason is indistinguishable from an
		// accident when somebody reads the audit log later.
		t.Errorf("Revoke with no reason = %v, want ErrInvalidRecord", err)
	}
	if err := st.Revoke(testCtx(t), "no digits", "reason", "op", now); !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("Revoke with a bad terminal id = %v, want ErrInvalidRecord", err)
	}
}

func TestRevokeReportsAnUnknownDevice(t *testing.T) {
	db := revokeFake("")
	err := NewStore(db).Revoke(testCtx(t), "860123456789012", "reason", "op", now)
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("Revoke of an unknown device = %v, want ErrNotFound", err)
	}
	if db.execsMatching("DELETE FROM device_credential") != 0 {
		t.Error("a revoke of an unknown device still issued a DELETE")
	}
}

func TestRecordExportWritesOneRowPerTenant(t *testing.T) {
	db := newFakeDB()
	if err := NewStore(db).RecordExport(testCtx(t), []string{"default", "acme"}, "op", 3000, now); err != nil {
		t.Fatalf("RecordExport: %v", err)
	}
	if n := db.execsMatching("INSERT INTO audit_log"); n != 2 {
		t.Errorf("wrote %d audit rows, want one per tenant", n)
	}
	if !db.tx.committed {
		t.Error("RecordExport did not commit")
	}

	// Taking a copy of every credential in the fleet is worth recording, but
	// an export with nothing in it is not an event.
	quiet := newFakeDB()
	if err := NewStore(quiet).RecordExport(testCtx(t), nil, "op", 0, now); err != nil {
		t.Fatalf("RecordExport(nil): %v", err)
	}
	if quiet.begins != 0 {
		t.Error("RecordExport(nil) opened a transaction")
	}
}

func TestOpenValidatesItsDSN(t *testing.T) {
	if _, err := Open(testCtx(t), ""); err == nil {
		t.Error("Open accepted an empty DSN")
	}
	if _, err := Open(testCtx(t), "://not a dsn"); err == nil {
		t.Error("Open accepted a malformed DSN")
	}
	// The failure this tool exists for is a restore aimed at the wrong
	// database, so Open pings rather than returning a pool that will fail
	// halfway through writing a fleet's credentials.
	if _, err := Open(testCtx(t),
		"postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"); err == nil {
		t.Error("Open returned a pool it had not reached")
	}
}

func TestCloseIsSafeForACallerSuppliedDB(t *testing.T) {
	// A Store built over a caller's DB does not own the connection's lifetime,
	// so Close must be a no-op rather than a nil dereference.
	NewStore(newFakeDB()).Close()
}
