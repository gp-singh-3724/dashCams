package cred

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
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Audit actions this tool records.
const (
	// ActionExport records that somebody took a copy of every credential.
	ActionExport = "credential.export"
	// ActionImport records a restore.
	ActionImport = "credential.import"
	// ActionRevoke matches the gateway's own action name, so an operator
	// revoking a credential and the gateway revoking one on logout appear as
	// the same kind of event in the log.
	ActionRevoke = "credential.revoke"
)

// detailCredentials is the audit-detail key carrying how many credentials an
// action touched.
//
// It is a constant rather than a literal because it is persisted: a compliance
// query asking "who exported credentials and how many" matches on this exact
// string, so a typo at one call site is a silently empty report.
const detailCredentials = "credentials"

// auditLockClass is the advisory-lock class the gateway uses for audit chain
// appends. It must match, or two writers fork the chain.
const auditLockClass int32 = 0x4155 // "AU"

// auditHash computes the chain hash for one row.
//
// This is a deliberate copy of store.AuditHash, which lives in
// jt-gateway/internal and cannot be imported from this module. Both are
// checked against the same vector — see TestAuditHashMatchesTheGateway here
// and TestAuditHashMatchesTheTooling in the store package — because a
// divergence would not fail anything at write time. It would simply produce an
// audit log that no longer verifies, discovered during the audit that the
// tamper-evident log existed for.
//
// The encoding is a length-prefixed field join rather than a concatenation:
// without length prefixes, an actor of "ab" with action "c" and an actor of
// "a" with action "bc" hash identically.
func auditHash(prevHash, tenantID string, ts time.Time, actor, action, subject, detail string) string {
	var sb strings.Builder
	for _, field := range []string{
		prevHash,
		tenantID,
		ts.UTC().Format(time.RFC3339Nano),
		actor,
		action,
		subject,
		detail,
	} {
		sb.WriteString(strconv.Itoa(len(field)))
		sb.WriteByte(':')
		sb.WriteString(field)
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:])
}

// canonicalJSON renders an audit detail deterministically. encoding/json sorts
// map keys, which is the property the hash needs.
func canonicalJSON(detail map[string]any) (string, error) {
	if len(detail) == 0 {
		return "{}", nil
	}
	buf, err := json.Marshal(detail)
	if err != nil {
		return "", fmt.Errorf("cred: encode audit detail: %w", err)
	}
	return string(buf), nil
}

const selectAuditHeadSQL = `
SELECT hash FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`

const insertAuditSQL = `
INSERT INTO audit_log (tenant_id, ts, actor, action, subject, detail, prev_hash, hash)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`

// AuditEntry is an operator action to record.
type AuditEntry struct {
	TenantID string
	TS       time.Time
	Actor    string
	Action   string
	Subject  string
	Detail   map[string]any
}

// appendAudit writes one hash-chained audit row inside tx.
//
// The advisory lock and the transaction are both required and for different
// reasons: without the transaction two concurrent appends read the same
// previous hash and fork the chain, and without the lock the transaction still
// permits that fork under READ COMMITTED because neither writer's row is
// visible to the other's SELECT.
func appendAudit(ctx context.Context, tx pgx.Tx, e AuditEntry) error {
	if e.Action == "" || e.TenantID == "" {
		return fmt.Errorf("%w: audit action and tenant are required", ErrInvalidRecord)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`,
		auditLockClass, e.TenantID); err != nil {
		return fmt.Errorf("cred: lock audit chain: %w", err)
	}

	prev := GenesisHash
	switch err := tx.QueryRow(ctx, selectAuditHeadSQL, e.TenantID).Scan(&prev); {
	case err == nil:
	case errors.Is(err, pgx.ErrNoRows):
		prev = GenesisHash
	default:
		return fmt.Errorf("cred: read audit head: %w", err)
	}

	detail, err := canonicalJSON(e.Detail)
	if err != nil {
		return err
	}
	ts := e.TS.UTC()
	hash := auditHash(prev, e.TenantID, ts, e.Actor, e.Action, e.Subject, detail)

	if _, err = tx.Exec(ctx, insertAuditSQL,
		e.TenantID, ts, e.Actor, e.Action, e.Subject, detail, prev, hash); err != nil {
		return fmt.Errorf("cred: insert audit row: %w", err)
	}
	return nil
}
