package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// auditFake is a fake database holding an append-only audit_log.
type auditFake struct {
	*fakeDB
	rows []AuditRecord
}

func newAuditFake() *auditFake {
	a := &auditFake{fakeDB: newFakeDB()}
	a.RowFn = func(sql string, args []any) pgx.Row {
		switch {
		case strings.Contains(sql, "SELECT hash FROM audit_log"):
			if len(a.rows) == 0 {
				return &fakeRow{err: pgx.ErrNoRows}
			}
			return &fakeRow{values: []any{a.rows[len(a.rows)-1].Hash}}
		case strings.Contains(sql, "INSERT INTO audit_log"):
			rec := AuditRecord{
				Seq:      int64(len(a.rows) + 1),
				TenantID: argStr(args, 0),
				Actor:    argStr(args, 2),
				Action:   argStr(args, 3),
				Subject:  argStr(args, 4),
				PrevHash: argStr(args, 6),
				Hash:     argStr(args, 7),
			}
			if ts, ok := args[1].(time.Time); ok {
				rec.TS = ts
			}
			// Round-trip the jsonb exactly as Postgres would, so a hash
			// recomputed from a read-back row must match the stored one.
			if raw := argStr(args, 5); raw != "" && raw != "{}" {
				if err := json.Unmarshal([]byte(raw), &rec.Detail); err != nil {
					return &fakeRow{err: err}
				}
			}
			a.rows = append(a.rows, rec)
			return &fakeRow{values: []any{rec.Seq}}
		case strings.Contains(sql, "INSERT INTO consent_record"):
			return &fakeRow{values: []any{int64(1)}}
		default:
			return &fakeRow{err: pgx.ErrNoRows}
		}
	}
	return a
}

func TestAppendAuditChainsHashes(t *testing.T) {
	db := newAuditFake()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	first, err := st.AppendAudit(ctx, AuditEntry{
		Actor:   "operator@example.com",
		Action:  "credential.issue",
		Subject: string(testIMEI),
		Detail:  map[string]any{"rotations": 0},
	})
	if err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if first.PrevHash != GenesisHash {
		t.Errorf("first row links to %q, want the genesis hash", first.PrevHash)
	}

	second, err := st.AppendAudit(ctx, AuditEntry{Action: "command.dispatch", Subject: "cmd-1"})
	if err != nil {
		t.Fatalf("second AppendAudit: %v", err)
	}
	if second.PrevHash != first.Hash {
		t.Errorf("second row links to %q, want %q", second.PrevHash, first.Hash)
	}
	// An unset actor is attributed to the platform rather than left blank: an
	// audit row with no actor is not an audit row.
	if second.Actor != "gateway" {
		t.Errorf("actor = %q, want gateway", second.Actor)
	}
	if err = VerifyAuditChain(db.rows); err != nil {
		t.Errorf("VerifyAuditChain over an untouched log: %v", err)
	}
}

func TestVerifyAuditChainDetectsTampering(t *testing.T) {
	db := newAuditFake()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	for _, action := range []string{"credential.issue", "credential.revoke", "command.dispatch"} {
		if _, err := st.AppendAudit(ctx, AuditEntry{Action: action, Subject: string(testIMEI)}); err != nil {
			t.Fatalf("AppendAudit(%s): %v", action, err)
		}
	}
	if err := VerifyAuditChain(db.rows); err != nil {
		t.Fatalf("clean chain failed to verify: %v", err)
	}

	t.Run("edited row", func(t *testing.T) {
		tampered := append([]AuditRecord(nil), db.rows...)
		// The classic cover-up: rewrite what was done, leave the hash alone.
		tampered[1].Action = "command.dispatch"
		err := VerifyAuditChain(tampered)
		if !errors.Is(err, ErrAuditChainBroken) {
			t.Fatalf("VerifyAuditChain = %v, want ErrAuditChainBroken", err)
		}
		if !strings.Contains(err.Error(), "record 1") {
			t.Errorf("error does not identify the altered row: %v", err)
		}
	})

	t.Run("deleted row", func(t *testing.T) {
		tampered := []AuditRecord{db.rows[0], db.rows[2]}
		if err := VerifyAuditChain(tampered); !errors.Is(err, ErrAuditChainBroken) {
			t.Errorf("VerifyAuditChain over a gap = %v, want ErrAuditChainBroken", err)
		}
	})

	t.Run("rewritten head", func(t *testing.T) {
		tampered := append([]AuditRecord(nil), db.rows...)
		tampered[0].PrevHash = "deadbeef"
		if err := VerifyAuditChain(tampered); !errors.Is(err, ErrAuditChainBroken) {
			t.Errorf("VerifyAuditChain with a forged genesis = %v, want ErrAuditChainBroken", err)
		}
	})

	t.Run("empty chain", func(t *testing.T) {
		if err := VerifyAuditChain(nil); err != nil {
			t.Errorf("an empty chain must verify: %v", err)
		}
	})
}

func TestAuditHashIsFieldUnambiguous(t *testing.T) {
	base := AuditRecord{TS: epoch, TenantID: "t"}
	a := base
	a.Actor, a.Action = "ab", "c"
	b := base
	b.Actor, b.Action = "a", "bc"

	ha, err := AuditHash(GenesisHash, a)
	if err != nil {
		t.Fatalf("AuditHash: %v", err)
	}
	hb, err := AuditHash(GenesisHash, b)
	if err != nil {
		t.Fatalf("AuditHash: %v", err)
	}
	// Without length prefixing these collide, and an attacker who controls one
	// field can rewrite the next one for free.
	if ha == hb {
		t.Error("field boundaries are not covered by the digest")
	}

	// Detail is inside the hash too, so a jsonb edit is detectable.
	c := a
	c.Detail = map[string]any{"reason": "routine"}
	hc, err := AuditHash(GenesisHash, c)
	if err != nil {
		t.Fatalf("AuditHash: %v", err)
	}
	if hc == ha {
		t.Error("detail is not covered by the digest")
	}
}

func TestAppendAuditRequiresAction(t *testing.T) {
	st, _ := newTestStore(t, newAuditFake())
	if _, err := st.AppendAudit(testContext(t), AuditEntry{Actor: "x"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("AppendAudit with no action = %v, want ErrInvalidArgument", err)
	}
}

func TestAppendAuditPropagatesFailure(t *testing.T) {
	db := newAuditFake()
	boom := errors.New("serialization failure")
	db.ExecFn = func(string, []any) (pgconn.CommandTag, error) { return pgconn.CommandTag{}, boom }
	st, _ := newTestStore(t, db)

	if _, err := st.AppendAudit(testContext(t), AuditEntry{Action: "x"}); !errors.Is(err, boom) {
		t.Errorf("AppendAudit = %v, want the lock failure wrapped", err)
	}
	if len(db.rows) != 0 {
		t.Error("a failed append still wrote a row")
	}
}

func TestVerifyAuditWalksPages(t *testing.T) {
	db := newAuditFake()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	for i := range 5 {
		if _, err := st.AppendAudit(ctx, AuditEntry{
			Action:  "command.dispatch",
			Subject: string(rune('a' + i)),
		}); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}

	// Serve the chain two rows at a time so the page-boundary splice is
	// exercised: that seam is where a naive verifier silently resets and stops
	// noticing deletions.
	db.QueryFn = func(_ string, args []any) (pgx.Rows, error) {
		after, ok := args[1].(int64)
		if !ok {
			return &fakeRows{}, nil
		}
		var vals [][]any
		for _, r := range db.rows {
			if r.Seq > after && len(vals) < 2 {
				vals = append(vals, []any{r.Seq, r.TenantID, r.TS, r.Actor, r.Action,
					r.Subject, []byte(nil), r.PrevHash, r.Hash})
			}
		}
		return &fakeRows{values: vals}, nil
	}

	n, err := st.VerifyAudit(ctx, 2)
	if err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
	if n != 5 {
		t.Errorf("checked %d rows, want 5", n)
	}

	// Break a row in the second page and confirm the walk notices.
	db.rows[3].Action = "credential.revoke"
	if _, err = st.VerifyAudit(ctx, 2); !errors.Is(err, ErrAuditChainBroken) {
		t.Errorf("VerifyAudit over a tampered log = %v, want ErrAuditChainBroken", err)
	}
}

func TestAppendConsent(t *testing.T) {
	db := newAuditFake()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	id, err := st.AppendConsent(ctx, ConsentRecord{
		SubjectType: "driver",
		SubjectID:   "driver-7",
		Purpose:     "cabin_recording",
		Granted:     true,
		RecordedBy:  "fleet-admin",
		Evidence:    map[string]any{"notice_version": "v3"},
		ExpiresAt:   epoch.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("AppendConsent: %v", err)
	}
	if id != 1 {
		t.Errorf("id = %d, want 1", id)
	}

	if _, err = st.AppendConsent(ctx, ConsentRecord{SubjectType: "driver"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("AppendConsent with no purpose = %v, want ErrInvalidArgument", err)
	}
}

func TestConsentStateExpiry(t *testing.T) {
	db := newFakeDB()
	st, clk := newTestStore(t, db)
	ctx := testContext(t)

	expires := epoch.Add(time.Hour)
	db.RowFn = func(string, []any) pgx.Row {
		return &fakeRow{values: []any{true, "consent", epoch, "fleet-admin", &expires}}
	}
	granted, at, err := st.ConsentState(ctx, "driver", "driver-7", "cabin_recording")
	if err != nil {
		t.Fatalf("ConsentState: %v", err)
	}
	if !granted || !at.Equal(epoch) {
		t.Errorf("granted = %v at %v, want true at the epoch", granted, at)
	}

	// An expired grant reports false: the caller is asking whether it may
	// process, not what the paperwork once said.
	clk.Advance(2 * time.Hour)
	if granted, _, err = st.ConsentState(ctx, "driver", "driver-7", "cabin_recording"); err != nil {
		t.Fatalf("ConsentState: %v", err)
	}
	if granted {
		t.Error("an expired consent still reports granted")
	}

	db.RowFn = func(string, []any) pgx.Row { return &fakeRow{err: pgx.ErrNoRows} }
	if _, _, err = st.ConsentState(ctx, "driver", "nobody", "cabin_recording"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ConsentState for an unknown subject = %v, want ErrNotFound", err)
	}
}
