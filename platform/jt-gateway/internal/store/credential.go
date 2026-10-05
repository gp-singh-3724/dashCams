package store

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// imeiKeyLen is the width of the credential key. It is the IMEI length, which
// the requirement documents fix at fifteen digits.
const imeiKeyLen = 15

// PostgresCredentialStore is the durable [handler.CredentialStore].
//
// It is deliberately a separate type from [Store] rather than three more
// methods on it, because its failure mode is categorically different from the
// rest of the persistence layer. A dropped location report costs one point on
// a map. A lost credential strands a vehicle: the device believes it is
// registered, will never send another registration message, and can only be
// recovered by someone physically opening the vehicle. Everything about this
// type — the history table, the absence of a foreign key, the refusal to
// overwrite silently — follows from that asymmetry.
type PostgresCredentialStore struct {
	db     DB
	tenant canonical.TenantID
	clk    interface{ Now() time.Time }
	log    *slog.Logger
	audit  *Store

	issued   atomic.Int64
	verified atomic.Int64
	misses   atomic.Int64
	mismatch atomic.Int64
}

// NewCredentialStore returns a credential store backed by s.
//
// It shares the Store's pool, tenant and clock, and uses it to write an audit
// row for every issue.
func NewCredentialStore(s *Store) *PostgresCredentialStore {
	return &PostgresCredentialStore{
		db:     s.db,
		tenant: s.tenant,
		clk:    s.clk,
		log:    s.log,
		audit:  s,
	}
}

// CredentialKey normalises a protocol terminal identifier to the 15-character
// database key.
//
// This is a load-bearing seam and worth stating precisely, because a device
// whose credential is filed under the wrong key is a device that can never
// authenticate again:
//
//   - JT/T 808-2013 carries the terminal identifier as BCD[6] — twelve digits,
//     which cannot hold an IMEI at all. This is the structural reason the
//     requirement documents mandate the 2019 edition.
//   - JT/T 808-2019 carries BCD[10] — twenty digits, with a fifteen-digit IMEI
//     written zero-padded on the left.
//
// So: digits only, rightmost fifteen when longer, zero-padded on the left when
// shorter. Both editions therefore land on the same key for the same device,
// which is what lets a device upgraded from 2013 to 2019 firmware keep its
// credential.
func CredentialKey(terminalID string) (string, error) {
	var digits strings.Builder
	for i := range len(terminalID) {
		if c := terminalID[i]; c >= '0' && c <= '9' {
			digits.WriteByte(c)
		}
	}
	d := digits.String()
	switch {
	case d == "":
		return "", fmt.Errorf("%w: terminal id %q has no digits", ErrInvalidArgument, terminalID)
	case len(d) > imeiKeyLen:
		return d[len(d)-imeiKeyLen:], nil
	case len(d) < imeiKeyLen:
		return strings.Repeat("0", imeiKeyLen-len(d)) + d, nil
	default:
		return d, nil
	}
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const insertCredentialHistorySQL = `
INSERT INTO device_credential_history (imei, tenant_id, auth_code, issued_at, issued_by, superseded_at)
SELECT imei, tenant_id, auth_code, issued_at, issued_by, $2
FROM device_credential WHERE imei = $1`

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const upsertCredentialSQL = `
INSERT INTO device_credential (imei, tenant_id, auth_code, issued_at, issued_by, rotations)
VALUES ($1, $2, $3, $4, $5, 0)
ON CONFLICT (imei) DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    auth_code = EXCLUDED.auth_code,
    issued_at = EXCLUDED.issued_at,
    issued_by = EXCLUDED.issued_by,
    rotations = device_credential.rotations + 1
RETURNING rotations`

// Issue records a credential for a claimed terminal identifier.
//
// The previous credential, if any, is copied into device_credential_history
// before it is overwritten, inside the same transaction. That ordering is the
// point: a re-registration — whether legitimate, or caused by a device that
// lost its flash, or by a spoofed IMEI — must never destroy the only copy of a
// working credential. Recovery is then a SELECT, not a site visit.
//
// Issue implements handler.CredentialStore.
func (c *PostgresCredentialStore) Issue(ctx context.Context, terminalID, code string) (err error) {
	key, err := CredentialKey(terminalID)
	if err != nil {
		return err
	}
	if code == "" {
		return fmt.Errorf("%w: empty auth code for %s", ErrInvalidArgument, key)
	}
	now := c.clk.Now().UTC()

	tx, err := c.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin credential issue for %s: %w", key, err)
	}
	defer func() {
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("store: rollback credential issue for %s: %w", key, rerr)
		}
	}()

	if _, err = tx.Exec(ctx, insertCredentialHistorySQL, key, now); err != nil {
		return fmt.Errorf("store: archive previous credential for %s: %w", key, err)
	}

	var rotations int
	if err = tx.QueryRow(ctx, upsertCredentialSQL,
		key, string(c.tenant), code, now, ActorGateway).Scan(&rotations); err != nil {
		return fmt.Errorf("store: issue credential for %s: %w", key, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit credential for %s: %w", key, err)
	}
	c.issued.Add(1)

	// The audit row is best-effort. A device must not be refused registration
	// because the audit chain is momentarily contended: the credential is
	// already durably stored and archived, which is the fact that matters.
	// A rotation is logged loudly because it is rare and, when unexpected,
	// means either a device lost its flash or an IMEI is being spoofed.
	if rotations > 0 {
		c.log.WarnContext(ctx, "credential rotated",
			slog.String("imei", key),
			slog.Int("rotations", rotations))
	}
	if c.audit != nil {
		if _, aerr := c.audit.AppendAudit(ctx, AuditEntry{
			TS:      now,
			Actor:   ActorGateway,
			Action:  ActionCredentialIssue,
			Subject: key,
			Detail:  map[string]any{"rotations": rotations},
		}); aerr != nil {
			c.log.ErrorContext(ctx, "audit append failed",
				slog.String("action", ActionCredentialIssue),
				slog.String("imei", key),
				slog.String("error", aerr.Error()))
		}
	}
	return nil
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const selectCredentialSQL = `SELECT auth_code FROM device_credential WHERE imei = $1`

// decoySink holds the result of the not-enrolled decoy comparison in [
// PostgresCredentialStore.Verify]. It exists solely so the compiler cannot
// prove the comparison's result is unused and remove it, which would reopen
// the timing side channel the decoy closes.
var decoySink atomic.Bool

// Verify reports whether code matches the credential issued to terminalID.
//
// The comparison is constant-time, and a missing credential still performs
// one. The code is a bearer token that JT/T 808 sends in the clear, so it is
// already weak; leaking its prefix — or leaking whether a given IMEI is even
// enrolled — through timing would be gratuitous on top of that.
//
// Verify implements handler.CredentialStore, returning an error that wraps
// [ErrNoCredential] for both the missing and the mismatched case. They are
// distinguished by the wrapped [ErrBadCredential] for callers that care, but
// the device is told the same thing either way.
func (c *PostgresCredentialStore) Verify(ctx context.Context, terminalID, code string) error {
	key, err := CredentialKey(terminalID)
	if err != nil {
		return err
	}

	var want string
	serr := c.db.QueryRow(ctx, selectCredentialSQL, key).Scan(&want)
	switch {
	case serr == nil:
	case errors.Is(serr, pgx.ErrNoRows):
		c.misses.Add(1)
		// Compare against a fixed decoy so the not-enrolled path costs the
		// same as the enrolled one. The result is stored rather than
		// discarded so the compiler cannot elide the work.
		decoySink.Store(hmac.Equal([]byte(strings.Repeat("0", len(code))), []byte(code)))
		return fmt.Errorf("%w: %s", ErrNoCredential, key)
	default:
		return fmt.Errorf("store: read credential for %s: %w", key, serr)
	}

	if !hmac.Equal([]byte(want), []byte(code)) {
		c.mismatch.Add(1)
		return fmt.Errorf("%w: %s", ErrBadCredential, key)
	}
	c.verified.Add(1)
	return nil
}

// Credential returns the stored code for a device.
//
// This is the recovery path the design exists to preserve: a device whose
// storage failed is re-provisioned by reading its code back out and writing it
// to the replacement unit. It is not on any hot path and callers are expected
// to be operator tooling behind an audit trail.
func (c *PostgresCredentialStore) Credential(ctx context.Context, terminalID string) (string, error) {
	key, err := CredentialKey(terminalID)
	if err != nil {
		return "", err
	}
	var code string
	if serr := c.db.QueryRow(ctx, selectCredentialSQL, key).Scan(&code); serr != nil {
		if errors.Is(serr, pgx.ErrNoRows) {
			return "", fmt.Errorf("%w: %s", ErrNoCredential, key)
		}
		return "", fmt.Errorf("store: read credential for %s: %w", key, serr)
	}
	return code, nil
}

// Registered reports whether a terminal already holds a credential.
//
// It deliberately does NOT return the code. The caller — the registration
// handler — needs only to know whether issuing a new one would overwrite an
// existing credential, and handing back the secret to answer a yes/no question
// would put it on a code path that has no business holding it.
//
// A read failure is an error rather than "not registered": treating an
// unreachable database as "no credential here" would let a spoofed
// registration rotate a live device's credential during exactly the outage
// when nobody is watching.
func (c *PostgresCredentialStore) Registered(ctx context.Context, terminalID string) (bool, error) {
	if _, err := c.Credential(ctx, terminalID); err != nil {
		if errors.Is(err, ErrNoCredential) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// CredentialVersion is one entry in a device's credential history.
type CredentialVersion struct {
	Seq          int64
	IMEI         string
	AuthCode     string
	IssuedAt     time.Time
	IssuedBy     string
	SupersededAt *time.Time
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const selectCredentialHistorySQL = `
SELECT seq, imei, auth_code, issued_at, issued_by, superseded_at
FROM device_credential_history
WHERE imei = $1
ORDER BY issued_at DESC, seq DESC
LIMIT $2`

// CredentialHistory returns superseded credentials, newest first.
//
// This is what makes an accidental rotation survivable: the code the device
// actually holds in flash is whichever one it last received, and if the
// current row is not it, the previous one is here.
func (c *PostgresCredentialStore) CredentialHistory(ctx context.Context, terminalID string, limit int) ([]CredentialVersion, error) {
	key, err := CredentialKey(terminalID)
	if err != nil {
		return nil, err
	}
	limit = clampLimit(limit)

	rows, err := c.db.Query(ctx, selectCredentialHistorySQL, key, limit)
	if err != nil {
		return nil, fmt.Errorf("store: read credential history for %s: %w", key, err)
	}
	defer rows.Close()

	out := make([]CredentialVersion, 0, limit)
	for rows.Next() {
		var v CredentialVersion
		if serr := rows.Scan(&v.Seq, &v.IMEI, &v.AuthCode, &v.IssuedAt, &v.IssuedBy, &v.SupersededAt); serr != nil {
			return nil, fmt.Errorf("store: scan credential history: %w", serr)
		}
		out = append(out, v)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate credential history: %w", rerr)
	}
	return out, nil
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const deleteCredentialSQL = `DELETE FROM device_credential WHERE imei = $1`

// Revoke removes a device's current credential, archiving it first.
//
// JT/T 808 logout (0x0003) deregisters a device, which invalidates its stored
// code. Archiving before deleting means a logout sent by a confused device —
// or by an attacker who guessed an IMEI — is recoverable rather than terminal.
func (c *PostgresCredentialStore) Revoke(ctx context.Context, terminalID, reason string) (err error) {
	key, err := CredentialKey(terminalID)
	if err != nil {
		return err
	}
	now := c.clk.Now().UTC()

	tx, err := c.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin credential revoke for %s: %w", key, err)
	}
	defer func() {
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("store: rollback credential revoke for %s: %w", key, rerr)
		}
	}()

	if _, err = tx.Exec(ctx, insertCredentialHistorySQL, key, now); err != nil {
		return fmt.Errorf("store: archive credential for %s: %w", key, err)
	}
	tag, err := tx.Exec(ctx, deleteCredentialSQL, key)
	if err != nil {
		return fmt.Errorf("store: revoke credential for %s: %w", key, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit credential revoke for %s: %w", key, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrNoCredential, key)
	}

	if c.audit != nil {
		if _, aerr := c.audit.AppendAudit(ctx, AuditEntry{
			TS:      now,
			Actor:   ActorGateway,
			Action:  ActionCredentialRevoke,
			Subject: key,
			Detail:  map[string]any{"reason": reason},
		}); aerr != nil {
			c.log.ErrorContext(ctx, "audit append failed",
				slog.String("action", ActionCredentialRevoke),
				slog.String("imei", key),
				slog.String("error", aerr.Error()))
		}
	}
	return nil
}

// CredentialStats is cumulative credential activity.
//
// Misses is the number that matters operationally: a device presenting a code
// the platform has never seen is either a device whose credential was lost, or
// one that was registered against a different environment. Both need a human.
type CredentialStats struct {
	Issued     int64
	Verified   int64
	Misses     int64
	Mismatches int64
}

// Stats returns cumulative counters.
func (c *PostgresCredentialStore) Stats() CredentialStats {
	return CredentialStats{
		Issued:     c.issued.Load(),
		Verified:   c.verified.Load(),
		Misses:     c.misses.Load(),
		Mismatches: c.mismatch.Load(),
	}
}
