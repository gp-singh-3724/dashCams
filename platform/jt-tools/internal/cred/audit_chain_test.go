package cred

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// appendAuditOnce runs one audit append against db and returns the arguments
// the INSERT was issued with.
func appendAuditOnce(t *testing.T, db *fakeDB, e AuditEntry) []any {
	t.Helper()
	tx, err := db.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if aerr := appendAudit(testCtx(t), tx, e); aerr != nil {
		t.Fatalf("appendAudit: %v", aerr)
	}
	return db.argsOf("INSERT INTO audit_log")
}

func TestAppendAuditChainsOntoTheExistingHead(t *testing.T) {
	const head = "1111111111111111111111111111111111111111111111111111111111111111"
	db := newFakeDB()
	db.RowFn = func(sql string, args []any) pgx.Row {
		if !strings.Contains(sql, "FROM audit_log") {
			return &fakeRow{err: pgx.ErrNoRows}
		}
		if len(args) != 1 || args[0] != SharedAuditTenant {
			return &fakeRow{err: errors.New("head read is not scoped to the tenant")}
		}
		return &fakeRow{values: []any{head}}
	}

	args := appendAuditOnce(t, db, AuditEntry{
		TenantID: SharedAuditTenant,
		TS:       SharedAuditTS,
		Actor:    SharedAuditActor,
		Action:   ActionExport,
		Subject:  SharedAuditTenant,
		Detail:   map[string]any{detailCredentials: 3},
	})
	if len(args) != 8 {
		t.Fatalf("audit insert took %d arguments, want 8", len(args))
	}
	// prev_hash must be the row that is actually at the head. Chaining onto
	// the genesis hash instead would fork the chain, and a forked chain fails
	// verification in a way that looks exactly like tampering.
	if args[6] != head {
		t.Errorf("prev_hash = %v, want the current head", args[6])
	}
	want := auditHash(head, SharedAuditTenant, SharedAuditTS,
		SharedAuditActor, ActionExport, SharedAuditTenant, SharedAuditDetail)
	if args[7] != want {
		t.Errorf("hash = %v, want %s", args[7], want)
	}
	// The chain is serialised per tenant with the same advisory lock class the
	// gateway uses; without it two concurrent appends read the same head.
	if db.execsMatching("pg_advisory_xact_lock") != 1 {
		t.Error("the audit append did not lock the tenant's chain")
	}
}

func TestAppendAuditStartsFromGenesisOnAnEmptyChain(t *testing.T) {
	args := appendAuditOnce(t, newFakeDB(), AuditEntry{
		TenantID: SharedAuditTenant,
		TS:       SharedAuditTS,
		Actor:    SharedAuditActor,
		Action:   ActionExport,
		Subject:  SharedAuditTenant,
		Detail:   map[string]any{detailCredentials: 3},
	})
	// A fixed, well-known genesis is what lets verification prove the first row
	// is genuinely the first rather than the oldest one that survived a
	// deletion.
	if args[6] != GenesisHash {
		t.Errorf("prev_hash = %v, want the genesis hash", args[6])
	}
	if args[7] != SharedAuditHash {
		t.Errorf("hash = %v, want %s", args[7], SharedAuditHash)
	}
}

func TestAppendAuditRejectsIncompleteEntries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry AuditEntry
	}{
		{"no action", AuditEntry{TenantID: "t"}},
		{"no tenant", AuditEntry{Action: ActionExport}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDB()
			tx, err := db.Begin(context.Background())
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			if aerr := appendAudit(testCtx(t), tx, tc.entry); !errors.Is(aerr, ErrInvalidRecord) {
				t.Errorf("appendAudit = %v, want ErrInvalidRecord", aerr)
			}
		})
	}
}

func TestAppendAuditPropagatesFailures(t *testing.T) {
	tests := []struct {
		name string
		hook func(db *fakeDB)
	}{
		{
			"the chain lock fails",
			func(db *fakeDB) {
				db.ExecFn = func(sql string, _ []any) (pgconn.CommandTag, error) {
					if strings.Contains(sql, "pg_advisory_xact_lock") {
						return pgconn.CommandTag{}, errors.New("lock timeout")
					}
					return pgconn.NewCommandTag("INSERT 0 1"), nil
				}
			},
		},
		{
			"the head read fails",
			func(db *fakeDB) {
				db.RowFn = func(string, []any) pgx.Row {
					return &fakeRow{err: errors.New("connection reset")}
				}
			},
		},
		{
			"the insert fails",
			func(db *fakeDB) {
				db.ExecFn = func(sql string, _ []any) (pgconn.CommandTag, error) {
					if strings.Contains(sql, "INSERT INTO audit_log") {
						return pgconn.CommandTag{}, errors.New("disk full")
					}
					return pgconn.NewCommandTag("INSERT 0 1"), nil
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDB()
			tc.hook(db)
			tx, err := db.Begin(context.Background())
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			if aerr := appendAudit(testCtx(t), tx, AuditEntry{
				TenantID: "default", Action: ActionExport, TS: SharedAuditTS,
			}); aerr == nil {
				t.Error("appendAudit hid a failing statement")
			}
		})
	}
}

func TestRevokePropagatesFailures(t *testing.T) {
	tests := []struct {
		name string
		fail string
	}{
		{"the archive fails", "INSERT INTO device_credential_history"},
		{"the delete fails", "DELETE FROM device_credential"},
		{"the audit row fails", "INSERT INTO audit_log"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := revokeFake("default")
			db.ExecFn = func(sql string, _ []any) (pgconn.CommandTag, error) {
				if strings.Contains(sql, tc.fail) {
					return pgconn.CommandTag{}, errors.New("write failed")
				}
				return pgconn.NewCommandTag("DELETE 1"), nil
			}
			err := NewStore(db).Revoke(testCtx(t), "860123456789012", "reason", "op", now)
			if err == nil {
				t.Fatal("Revoke hid a failing statement")
			}
			if db.tx.committed {
				t.Error("a failed revoke committed anyway")
			}
		})
	}

	// A commit that fails leaves the credential in place, which is the safe
	// direction: an operator retries, rather than discovering later that a
	// device was deregistered by a transaction nobody thought succeeded.
	db := revokeFake("default")
	db.CommitErr = errors.New("connection lost at commit")
	if err := NewStore(db).Revoke(testCtx(t), "860123456789012", "reason", "op", now); err == nil {
		t.Error("Revoke hid a failing commit")
	}

	db = revokeFake("default")
	db.BeginErr = errors.New("pool exhausted")
	if err := NewStore(db).Revoke(testCtx(t), "860123456789012", "reason", "op", now); err == nil {
		t.Error("Revoke succeeded without a transaction")
	}
}

func TestRecordExportPropagatesFailures(t *testing.T) {
	db := newFakeDB()
	db.BeginErr = errors.New("pool exhausted")
	if err := NewStore(db).RecordExport(testCtx(t), []string{"default"}, "op", 1, now); err == nil {
		t.Error("RecordExport succeeded without a transaction")
	}

	db = newFakeDB()
	db.ExecFn = func(sql string, _ []any) (pgconn.CommandTag, error) {
		if strings.Contains(sql, "INSERT INTO audit_log") {
			return pgconn.CommandTag{}, errors.New("disk full")
		}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
	if err := NewStore(db).RecordExport(testCtx(t), []string{"default"}, "op", 1, now); err == nil {
		t.Error("RecordExport hid a failing insert")
	}

	db = newFakeDB()
	db.CommitErr = errors.New("connection lost at commit")
	if err := NewStore(db).RecordExport(testCtx(t), []string{"default"}, "op", 1, now); err == nil {
		t.Error("RecordExport hid a failing commit")
	}
}

func TestImportPropagatesAFailedExistingLookup(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return nil, errors.New("connection reset")
	}
	// Without knowing what the target already holds, the import cannot tell a
	// new credential from one it would be overwriting, so it must not proceed.
	if _, err := NewStore(db).Import(testCtx(t), sampleRecords(),
		ImportOptions{Actor: "op", Now: now}); err == nil {
		t.Error("Import proceeded without reading the existing credentials")
	}

	db = newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{err: errors.New("read failed mid-stream")}, nil
	}
	if _, err := NewStore(db).Import(testCtx(t), sampleRecords(),
		ImportOptions{Actor: "op", Now: now}); err == nil {
		t.Error("Import hid a mid-stream read failure")
	}
}

func TestImportPropagatesAFailedCommit(t *testing.T) {
	db := importFake(nil)
	db.CommitErr = errors.New("connection lost at commit")
	// A commit that fails must not be reported as a completed restore: the
	// operator would delete the export file and walk away from a fleet that
	// still cannot authenticate.
	if _, err := NewStore(db).Import(testCtx(t), sampleRecords(),
		ImportOptions{Actor: "op", Now: now}); err == nil {
		t.Error("Import hid a failing commit")
	}
}
