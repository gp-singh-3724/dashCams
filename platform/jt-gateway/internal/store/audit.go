package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// GenesisHash is the previous-hash value of the first audit row.
//
// A fixed, well-known genesis means the chain has a defined start: verification
// can prove the first row is genuinely the first, rather than merely the oldest
// one that survived a deletion.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry is an action to record.
type AuditEntry struct {
	// TS is when the action happened. Zero means now on the store's clock.
	TS time.Time
	// Actor is who did it: an operator identity, or "gateway" for platform
	// actions.
	Actor string
	// Action is the verb, for example "credential.issue" or "command.dispatch".
	Action string
	// Subject is what it was done to, normally an IMEI.
	Subject string
	// Detail is structured context, stored as jsonb. It is part of the hash,
	// so it cannot be edited after the fact either.
	Detail map[string]any
}

// AuditRecord is a stored audit row, including its chain links.
type AuditRecord struct {
	Seq      int64
	TenantID string
	TS       time.Time
	Actor    string
	Action   string
	Subject  string
	Detail   map[string]any
	PrevHash string
	Hash     string
}

// AuditHash computes the chain hash for one record.
//
// The digest covers the previous hash and every field of the row, so altering
// any value — or removing a row so that the chain skips it — changes this row's
// hash and, transitively, every hash after it. That property is what makes the
// log tamper-evident rather than merely append-only by convention, which is
// what CERT-In compliant logging requires.
//
// The encoding is a length-prefixed field join rather than plain
// concatenation. Without length prefixes, an actor of "ab" with action "c" and
// an actor of "a" with action "bc" would hash identically, and an attacker who
// controls one field could rewrite another for free.
func AuditHash(prevHash string, r AuditRecord) (string, error) {
	detail, err := canonicalJSON(r.Detail)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, field := range []string{
		prevHash,
		r.TenantID,
		// RFC 3339 with nanoseconds in UTC: stable across driver round trips,
		// unlike a Go time value's monotonic component or local zone.
		r.TS.UTC().Format(time.RFC3339Nano),
		r.Actor,
		r.Action,
		r.Subject,
		detail,
	} {
		sb.WriteString(strconv.Itoa(len(field)))
		sb.WriteByte(':')
		sb.WriteString(field)
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:]), nil
}

// canonicalJSON renders detail deterministically.
//
// encoding/json sorts map keys, which is exactly the property the hash needs:
// two processes recording the same detail must produce the same digest.
func canonicalJSON(detail map[string]any) (string, error) {
	if len(detail) == 0 {
		return "{}", nil
	}
	buf, err := json.Marshal(detail)
	if err != nil {
		return "", fmt.Errorf("store: encode audit detail: %w", err)
	}
	return string(buf), nil
}

const selectLastAuditSQL = `
SELECT hash FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`

const insertAuditSQL = `
INSERT INTO audit_log (tenant_id, ts, actor, action, subject, detail, prev_hash, hash)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
RETURNING seq`

// AppendAudit writes a hash-chained audit row and returns it.
//
// The read of the previous hash and the insert of the new one happen inside one
// transaction holding an advisory lock on the tenant's chain. Both are
// necessary: without the transaction two concurrent appends read the same
// previous hash and fork the chain; without the lock the transaction still
// permits that fork under READ COMMITTED, because neither writer's row is
// visible to the other's SELECT. Serialising appends per tenant costs
// throughput the audit log does not need — it records operator actions and
// credential issues, not telemetry.
func (s *Store) AppendAudit(ctx context.Context, e AuditEntry) (rec AuditRecord, err error) {
	if e.Action == "" {
		return AuditRecord{}, fmt.Errorf("%w: audit action is required", ErrInvalidArgument)
	}
	if e.TS.IsZero() {
		e.TS = s.clk.Now().UTC()
	}
	if e.Actor == "" {
		e.Actor = ActorGateway
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return AuditRecord{}, fmt.Errorf("store: begin audit append: %w", err)
	}
	defer func() {
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("store: rollback audit append: %w", rerr)
			rec = AuditRecord{}
		}
	}()

	// hashtext keeps the lock key stable per tenant without a lookup table.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`,
		auditLockClass, string(s.tenant)); err != nil {
		return AuditRecord{}, fmt.Errorf("store: lock audit chain: %w", err)
	}

	prev := GenesisHash
	switch serr := tx.QueryRow(ctx, selectLastAuditSQL, string(s.tenant)).Scan(&prev); {
	case serr == nil:
	case errors.Is(serr, pgx.ErrNoRows):
		prev = GenesisHash
	default:
		return AuditRecord{}, fmt.Errorf("store: read audit head: %w", serr)
	}

	rec = AuditRecord{
		TenantID: string(s.tenant),
		TS:       e.TS.UTC(),
		Actor:    e.Actor,
		Action:   e.Action,
		Subject:  e.Subject,
		Detail:   e.Detail,
		PrevHash: prev,
	}
	rec.Hash, err = AuditHash(prev, rec)
	if err != nil {
		return AuditRecord{}, err
	}
	detail, err := canonicalJSON(e.Detail)
	if err != nil {
		return AuditRecord{}, err
	}

	if err = tx.QueryRow(ctx, insertAuditSQL,
		rec.TenantID, rec.TS, rec.Actor, rec.Action, rec.Subject,
		detail, rec.PrevHash, rec.Hash).Scan(&rec.Seq); err != nil {
		return AuditRecord{}, fmt.Errorf("store: insert audit row: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return AuditRecord{}, fmt.Errorf("store: commit audit row: %w", err)
	}
	return rec, nil
}

// auditLockClass is the advisory-lock class for audit chain appends. It shares
// the two-argument lock space with nothing else in this package.
const auditLockClass int32 = 0x4155 // "AU"

// VerifyAuditChain checks that records form an unbroken hash chain.
//
// records must be in ascending seq order and start at the beginning of the
// chain. The returned error identifies the first row that does not verify,
// which is the row that was altered or the row immediately after a deletion —
// the two are indistinguishable from the chain alone, and both mean the same
// thing operationally.
//
// This is a pure function over already-read rows so that it can be exercised
// exhaustively in unit tests, and so that an auditor can run it over an
// exported CSV without any access to the database.
func VerifyAuditChain(records []AuditRecord) error {
	return VerifyAuditChainFrom(GenesisHash, records)
}

// VerifyAuditChainFrom verifies a slice that continues an existing chain whose
// head hash is prev. It is what lets the chain be checked a page at a time
// without holding the whole log in memory.
func VerifyAuditChainFrom(prev string, records []AuditRecord) error {
	for i, r := range records {
		if r.PrevHash != prev {
			return fmt.Errorf("%w: record %d (seq %d) links to %s, expected %s",
				ErrAuditChainBroken, i, r.Seq, short(r.PrevHash), short(prev))
		}
		want, err := AuditHash(prev, r)
		if err != nil {
			return err
		}
		if want != r.Hash {
			return fmt.Errorf("%w: record %d (seq %d) hashes to %s but stores %s",
				ErrAuditChainBroken, i, r.Seq, short(want), short(r.Hash))
		}
		prev = r.Hash
	}
	return nil
}

const selectAuditSQL = `
SELECT seq, tenant_id, ts, actor, action, subject, detail, prev_hash, hash
FROM audit_log
WHERE tenant_id = $1 AND seq > $2
ORDER BY seq
LIMIT $3`

// AuditPage reads audit rows after seq, oldest first.
//
// Ascending order and a seq cursor rather than an offset, because the caller is
// normally the chain verifier walking the whole log, and OFFSET over a table
// that only grows is quadratic.
func (s *Store) AuditPage(ctx context.Context, afterSeq int64, limit int) ([]AuditRecord, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(ctx, selectAuditSQL, string(s.tenant), afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("store: read audit page: %w", err)
	}
	defer rows.Close()

	out := make([]AuditRecord, 0, limit)
	for rows.Next() {
		var (
			r      AuditRecord
			detail []byte
		)
		if serr := rows.Scan(&r.Seq, &r.TenantID, &r.TS, &r.Actor, &r.Action,
			&r.Subject, &detail, &r.PrevHash, &r.Hash); serr != nil {
			return nil, fmt.Errorf("store: scan audit row: %w", serr)
		}
		if len(detail) > 0 {
			if uerr := json.Unmarshal(detail, &r.Detail); uerr != nil {
				return nil, fmt.Errorf("store: decode audit detail at seq %d: %w", r.Seq, uerr)
			}
		}
		out = append(out, r)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate audit page: %w", rerr)
	}
	return out, nil
}

// --------------------------------------------------------------------------
// consent
// --------------------------------------------------------------------------

// ConsentRecord is one DPDP consent event.
//
// Withdrawal is a new record with Granted false, never an update: the history
// of who consented to what and when is the artefact a regulator asks for, and
// an UPDATE destroys exactly that. The database enforces it with a trigger.
type ConsentRecord struct {
	// SubjectType is "driver", "vehicle" or "device".
	SubjectType string
	// SubjectID identifies the subject within its type.
	SubjectID string
	// Purpose is what the consent covers, for example "cabin_recording".
	Purpose string
	// Granted is false for a withdrawal.
	Granted bool
	// Basis names the lawful basis when processing is not consent-based.
	Basis string
	// RecordedAt is when consent was collected, which is not necessarily when
	// this row was written.
	RecordedAt time.Time
	// RecordedBy is the operator or system that collected it.
	RecordedBy string
	// Evidence is proof of collection: the notice version shown, a signature
	// reference, the witness.
	Evidence map[string]any
	// ExpiresAt bounds time-limited consent.
	ExpiresAt time.Time
}

const insertConsentSQL = `
INSERT INTO consent_record (tenant_id, subject_type, subject_id, purpose, granted,
                            basis, recorded_at, recorded_by, evidence, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10)
RETURNING id`

// AppendConsent records a consent grant or withdrawal and returns its id.
//
// Consent cannot be retrofitted. A driver-facing camera that has recorded for
// six months without a lawful basis cannot have one backdated, which is why
// this exists in the first migration rather than waiting for a UI.
func (s *Store) AppendConsent(ctx context.Context, c ConsentRecord) (int64, error) {
	if c.SubjectType == "" || c.SubjectID == "" || c.Purpose == "" {
		return 0, fmt.Errorf("%w: consent needs subject type, subject id and purpose", ErrInvalidArgument)
	}
	if c.RecordedAt.IsZero() {
		c.RecordedAt = s.clk.Now().UTC()
	}
	if c.RecordedBy == "" {
		c.RecordedBy = ActorGateway
	}
	evidence, err := canonicalJSON(c.Evidence)
	if err != nil {
		return 0, err
	}
	var expires any
	if !c.ExpiresAt.IsZero() {
		expires = c.ExpiresAt.UTC()
	}

	var id int64
	if serr := s.db.QueryRow(ctx, insertConsentSQL,
		string(s.tenant), c.SubjectType, c.SubjectID, c.Purpose, c.Granted,
		c.Basis, c.RecordedAt.UTC(), c.RecordedBy, evidence, expires).Scan(&id); serr != nil {
		return 0, fmt.Errorf("store: append consent for %s/%s: %w", c.SubjectType, c.SubjectID, serr)
	}
	return id, nil
}

const selectConsentSQL = `
SELECT granted, basis, recorded_at, recorded_by, expires_at
FROM consent_record
WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3 AND purpose = $4
ORDER BY recorded_at DESC, id DESC
LIMIT 1`

// ConsentState reports the current consent for a subject and purpose.
//
// "Current" is the newest record, because withdrawal is expressed as a later
// record rather than a mutation. An expired grant reports granted false: the
// caller asking this question wants to know whether it may process, not what
// the paperwork once said.
func (s *Store) ConsentState(ctx context.Context, subjectType, subjectID, purpose string) (granted bool, at time.Time, err error) {
	var (
		basis   string
		by      string
		expires *time.Time
	)
	row := s.db.QueryRow(ctx, selectConsentSQL, string(s.tenant), subjectType, subjectID, purpose)
	if serr := row.Scan(&granted, &basis, &at, &by, &expires); serr != nil {
		if errors.Is(serr, pgx.ErrNoRows) {
			return false, time.Time{}, fmt.Errorf("%w: consent for %s/%s/%s",
				ErrNotFound, subjectType, subjectID, purpose)
		}
		return false, time.Time{}, fmt.Errorf("store: read consent: %w", serr)
	}
	if granted && expires != nil && expires.Before(s.clk.Now().UTC()) {
		granted = false
	}
	return granted, at, nil
}
