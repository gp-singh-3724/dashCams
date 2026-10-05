package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// credentialFake is a fake database that behaves like device_credential:
// upsert stores, select reads, and the audit statements answer plausibly.
type credentialFake struct {
	*fakeDB
	codes     map[string]string
	rotations map[string]int
	archived  int
	auditSeq  int64
}

func newCredentialFake() *credentialFake {
	c := &credentialFake{
		fakeDB:    newFakeDB(),
		codes:     make(map[string]string),
		rotations: make(map[string]int),
	}
	c.ExecFn = func(sql string, args []any) (pgconn.CommandTag, error) {
		switch {
		case strings.Contains(sql, "device_credential_history"):
			if _, ok := c.codes[argStr(args, 0)]; ok {
				c.archived++
			}
			return okTag(), nil
		case strings.Contains(sql, "DELETE FROM device_credential"):
			key := argStr(args, 0)
			if _, ok := c.codes[key]; !ok {
				return noRowTag(), nil
			}
			delete(c.codes, key)
			return okTag(), nil
		default:
			return okTag(), nil
		}
	}
	c.RowFn = func(sql string, args []any) pgx.Row {
		switch {
		case strings.Contains(sql, "INSERT INTO device_credential"):
			key, code := argStr(args, 0), argStr(args, 2)
			if _, ok := c.codes[key]; ok {
				c.rotations[key]++
			}
			c.codes[key] = code
			return &fakeRow{values: []any{c.rotations[key]}}
		case strings.Contains(sql, "SELECT auth_code"):
			code, ok := c.codes[argStr(args, 0)]
			if !ok {
				return &fakeRow{err: pgx.ErrNoRows}
			}
			return &fakeRow{values: []any{code}}
		case strings.Contains(sql, "SELECT hash FROM audit_log"):
			return &fakeRow{err: pgx.ErrNoRows}
		case strings.Contains(sql, "INSERT INTO audit_log"):
			c.auditSeq++
			return &fakeRow{values: []any{c.auditSeq}}
		default:
			return &fakeRow{err: pgx.ErrNoRows}
		}
	}
	return c
}

func newTestCredentials(t *testing.T, db DB) *PostgresCredentialStore {
	t.Helper()
	st, _ := newTestStore(t, db)
	return NewCredentialStore(st)
}

func TestCredentialIssueVerifyRoundTrip(t *testing.T) {
	db := newCredentialFake()
	creds := newTestCredentials(t, db)
	ctx := testContext(t)

	const code = "a1b2c3d4e5f60718"
	if err := creds.Issue(ctx, string(testIMEI), code); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := creds.Verify(ctx, string(testIMEI), code); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The 2019 twenty-digit zero-padded header form must resolve to the same
	// credential the fifteen-digit form issued. A device upgraded from 2013 to
	// 2019 firmware that could not authenticate would be unrecoverable.
	if err := creds.Verify(ctx, "00000"+string(testIMEI), code); err != nil {
		t.Errorf("Verify with the padded terminal id: %v", err)
	}

	got, err := creds.Credential(ctx, string(testIMEI))
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	if got != code {
		t.Errorf("Credential = %q, want %q", got, code)
	}

	st := creds.Stats()
	if st.Issued != 1 || st.Verified != 2 {
		t.Errorf("stats = %+v, want 1 issued and 2 verified", st)
	}
	if db.auditSeq != 1 {
		t.Errorf("audit rows = %d, want 1 for an issue", db.auditSeq)
	}
}

func TestCredentialVerifyRejects(t *testing.T) {
	db := newCredentialFake()
	creds := newTestCredentials(t, db)
	ctx := testContext(t)

	// A device the platform has never seen.
	err := creds.Verify(ctx, string(testIMEI), "whatever")
	if !errors.Is(err, ErrNoCredential) {
		t.Errorf("Verify(unknown) = %v, want ErrNoCredential", err)
	}
	// The decoy comparison on the miss path must actually run, or the timing
	// side channel it closes reopens. It compares the presented code against a
	// run of zeroes, so presenting exactly that makes the decoy's result
	// observable.
	decoySink.Store(false)
	if verr := creds.Verify(ctx, string(testIMEI), "00000000"); !errors.Is(verr, ErrNoCredential) {
		t.Fatalf("Verify(unknown) = %v, want ErrNoCredential", verr)
	}
	if !decoySink.Load() {
		t.Error("the not-enrolled path skipped its constant-time decoy comparison")
	}

	if ierr := creds.Issue(ctx, string(testIMEI), "correct-horse"); ierr != nil {
		t.Fatalf("Issue: %v", ierr)
	}
	// Same length, differing in the first byte and in the last: a
	// non-constant-time comparison would separate these, and hmac.Equal must
	// not.
	for _, bad := range []string{"Xorrect-horse", "correct-horsX"} {
		if verr := creds.Verify(ctx, string(testIMEI), bad); !errors.Is(verr, ErrBadCredential) {
			t.Errorf("Verify(%q) = %v, want ErrBadCredential", bad, verr)
		}
	}
	if st := creds.Stats(); st.Misses != 2 || st.Mismatches != 2 {
		t.Errorf("stats = %+v, want 2 misses and 2 mismatches", st)
	}
}

func TestCredentialIssueArchivesBeforeOverwrite(t *testing.T) {
	db := newCredentialFake()
	creds := newTestCredentials(t, db)
	ctx := testContext(t)

	if err := creds.Issue(ctx, string(testIMEI), "first"); err != nil {
		t.Fatalf("first Issue: %v", err)
	}
	if db.archived != 0 {
		t.Errorf("archived %d rows on the first issue, want 0", db.archived)
	}
	if err := creds.Issue(ctx, string(testIMEI), "second"); err != nil {
		t.Fatalf("second Issue: %v", err)
	}
	// The re-registration must not have destroyed the only copy of the
	// credential the device may still be holding in flash.
	if db.archived != 1 {
		t.Errorf("archived %d rows on rotation, want 1", db.archived)
	}
	if err := creds.Verify(ctx, string(testIMEI), "second"); err != nil {
		t.Errorf("Verify after rotation: %v", err)
	}
}

func TestCredentialIssueRejectsBadInput(t *testing.T) {
	creds := newTestCredentials(t, newCredentialFake())
	ctx := testContext(t)

	if err := creds.Issue(ctx, "no-digits-here", "code"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Issue with a digitless terminal id = %v, want ErrInvalidArgument", err)
	}
	if err := creds.Issue(ctx, string(testIMEI), ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Issue with an empty code = %v, want ErrInvalidArgument", err)
	}
	if err := creds.Verify(ctx, "", "code"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Verify with an empty terminal id = %v, want ErrInvalidArgument", err)
	}
}

func TestCredentialIssueRollsBackOnFailure(t *testing.T) {
	db := newCredentialFake()
	boom := errors.New("deadlock detected")
	db.ExecFn = func(string, []any) (pgconn.CommandTag, error) { return pgconn.CommandTag{}, boom }

	creds := newTestCredentials(t, db)
	err := creds.Issue(testContext(t), string(testIMEI), "code")
	if !errors.Is(err, boom) {
		t.Fatalf("Issue = %v, want the underlying failure wrapped", err)
	}
	if len(db.codes) != 0 {
		t.Error("a failed issue left a credential behind")
	}
}

func TestCredentialKeyNormalisation(t *testing.T) {
	cases := []struct {
		name, in, want string
		wantErr        bool
	}{
		{name: "fifteen digit imei", in: "860123456789012", want: "860123456789012"},
		{name: "2019 twenty digit padded", in: "00000860123456789012", want: "860123456789012"},
		{name: "2013 twelve digit bcd", in: "123456789012", want: "000123456789012"},
		{name: "punctuation stripped", in: "86-0123 456789012", want: "860123456789012"},
		{name: "no digits", in: "abc", wantErr: true},
		{name: "empty", in: "", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CredentialKey(tc.in)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidArgument) {
					t.Fatalf("CredentialKey(%q) error = %v, want ErrInvalidArgument", tc.in, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CredentialKey(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("CredentialKey(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if len(got) != imeiKeyLen {
				t.Errorf("key %q is %d chars, want %d", got, len(got), imeiKeyLen)
			}
		})
	}
}

func TestCredentialRevoke(t *testing.T) {
	db := newCredentialFake()
	creds := newTestCredentials(t, db)
	ctx := testContext(t)

	if err := creds.Revoke(ctx, string(testIMEI), "logout"); !errors.Is(err, ErrNoCredential) {
		t.Errorf("Revoke without a credential = %v, want ErrNoCredential", err)
	}
	if err := creds.Issue(ctx, string(testIMEI), "code"); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := creds.Revoke(ctx, string(testIMEI), "logout"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// Archived before deleting, so a logout from a confused device is
	// recoverable rather than terminal.
	if db.archived != 1 {
		t.Errorf("archived %d rows on revoke, want 1", db.archived)
	}
	if err := creds.Verify(ctx, string(testIMEI), "code"); !errors.Is(err, ErrNoCredential) {
		t.Errorf("Verify after revoke = %v, want ErrNoCredential", err)
	}
}

func TestCredentialHistory(t *testing.T) {
	db := newFakeDB()
	superseded := epoch.Add(time.Hour)
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{int64(2), string(testIMEI), "newer", epoch, "gateway", &superseded},
			{int64(1), string(testIMEI), "older", epoch.Add(-time.Hour), "gateway", (*time.Time)(nil)},
		}}, nil
	}
	creds := newTestCredentials(t, db)

	got, err := creds.CredentialHistory(testContext(t), string(testIMEI), 0)
	if err != nil {
		t.Fatalf("CredentialHistory: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d versions, want 2", len(got))
	}
	if got[0].AuthCode != "newer" || got[0].SupersededAt == nil {
		t.Errorf("first version = %+v", got[0])
	}
	if got[1].SupersededAt != nil {
		t.Errorf("second version should have no supersede time: %+v", got[1])
	}
}
