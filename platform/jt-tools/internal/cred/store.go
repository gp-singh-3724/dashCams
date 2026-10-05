package cred

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store is the device_credential table, reached directly.
//
// It speaks SQL rather than reusing the gateway's store package because that
// package is under jt-gateway/internal and unreachable from this module. The
// statements are deliberately the same ones: archive-before-overwrite, no
// foreign key to device, history preserved.
type Store struct {
	db DB
	// release closes the pool when this Store opened one. It is nil for a
	// Store built over a caller-supplied DB, which owns its own lifetime.
	release func()
}

// NewStore returns a Store over db.
//
// The seam is what lets every decision in this file be tested without a
// database; see [DB].
func NewStore(db DB) *Store { return &Store{db: db} }

// Open connects to Postgres and verifies the connection.
//
// It pings before returning, because the failure this tool exists for is a
// restore aimed at the wrong database, and discovering that after writing
// half a fleet's credentials is worse than discovering it now.
func Open(ctx context.Context, dsn string) (*Store, error) {
	if dsn == "" {
		return nil, errors.New("cred: empty dsn")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("cred: connect: %w", err)
	}
	if perr := pool.Ping(ctx); perr != nil {
		pool.Close()
		return nil, fmt.Errorf("cred: ping: %w", perr)
	}
	return &Store{db: pool, release: pool.Close}, nil
}

// Close releases the pool, if this Store opened one.
func (s *Store) Close() {
	if s.release != nil {
		s.release()
	}
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const selectAllCredentialsSQL = `
SELECT imei, tenant_id, auth_code, issued_at, issued_by, rotations
FROM device_credential
WHERE ($1 = '' OR tenant_id = $1)
ORDER BY imei`

// Export reads every credential, optionally limited to one tenant.
//
// Ordered by IMEI so that two exports of the same database produce byte
// identical files: an operator comparing yesterday's DR artefact with today's
// wants a diff of what changed, not a diff of row order.
func (s *Store) Export(ctx context.Context, tenant string) ([]Record, error) {
	rows, err := s.db.Query(ctx, selectAllCredentialsSQL, tenant)
	if err != nil {
		return nil, fmt.Errorf("cred: read credentials: %w", err)
	}
	defer rows.Close()

	var out []Record
	for rows.Next() {
		var r Record
		if serr := rows.Scan(&r.IMEI, &r.TenantID, &r.AuthCode,
			&r.IssuedAt, &r.IssuedBy, &r.Rotations); serr != nil {
			return nil, fmt.Errorf("cred: scan credential: %w", serr)
		}
		out = append(out, r)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("cred: iterate credentials: %w", rerr)
	}
	return out, nil
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const selectCredentialSQL = `SELECT auth_code FROM device_credential WHERE imei = $1`

// Credential returns one device's stored code.
//
// This is the single-device half of the recovery path the whole design
// preserves: a unit whose flash failed is re-provisioned by reading its code
// back out and writing it to the replacement.
func (s *Store) Credential(ctx context.Context, terminalID string) (string, error) {
	key, err := Key(terminalID)
	if err != nil {
		return "", err
	}
	var code string
	if serr := s.db.QueryRow(ctx, selectCredentialSQL, key).Scan(&code); serr != nil {
		if errors.Is(serr, pgx.ErrNoRows) {
			return "", fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return "", fmt.Errorf("cred: read credential for %s: %w", key, serr)
	}
	return code, nil
}

// ImportOptions controls a restore.
type ImportOptions struct {
	// Overwrite permits replacing a credential the target database already
	// holds with a different one. It is off by default because the dangerous
	// direction is not "the restore did nothing", which is visible and
	// repairable, but "the restore replaced a live credential with a stale one
	// from an older export", which strands the device and is not visible until
	// it next reconnects.
	Overwrite bool
	// DryRun reports what would happen and writes nothing.
	DryRun bool
	// Actor is recorded in the audit log.
	Actor string
	// Now stamps the audit row and the superseded_at of any archived
	// credential. It is passed in rather than read from the clock so the
	// package stays testable and so the whole import shares one timestamp.
	Now time.Time
}

// ImportResult is what a restore did.
type ImportResult struct {
	// Inserted is devices the target database had no credential for. In the
	// case this tool exists for — a restore into an empty database — this is
	// everything.
	Inserted int
	// Unchanged is devices already holding exactly the code in the file. A
	// repeated restore is therefore a no-op, which is what makes it safe to
	// run twice when the first attempt was interrupted.
	Unchanged int
	// Conflicts is devices already holding a DIFFERENT code. Every one is a
	// decision somebody has to make: the device in the field holds one of the
	// two codes and only one of them will authenticate.
	Conflicts int
	// Overwritten is conflicts resolved in the file's favour, which only
	// happens with ImportOptions.Overwrite. The replaced code is archived to
	// device_credential_history first, so the decision is reversible.
	Overwritten int
	// TenantsCreated counts tenant rows invented to satisfy the foreign key.
	TenantsCreated int
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const (
	insertTenantSQL = `
INSERT INTO tenant (id, name) VALUES ($1, $1) ON CONFLICT (id) DO NOTHING`

	selectExistingSQL = `
SELECT imei, auth_code FROM device_credential WHERE imei = ANY($1)`

	archiveCredentialSQL = `
INSERT INTO device_credential_history (imei, tenant_id, auth_code, issued_at, issued_by, superseded_at)
SELECT imei, tenant_id, auth_code, issued_at, issued_by, $2
FROM device_credential WHERE imei = $1`

	restoreCredentialSQL = `
INSERT INTO device_credential (imei, tenant_id, auth_code, issued_at, issued_by, rotations)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (imei) DO UPDATE SET
    tenant_id = EXCLUDED.tenant_id,
    auth_code = EXCLUDED.auth_code,
    issued_at = EXCLUDED.issued_at,
    issued_by = EXCLUDED.issued_by,
    rotations = EXCLUDED.rotations`
)

// Import restores records into the database.
//
// The whole restore is one transaction. A partially restored fleet is the
// worst outcome available here: it is indistinguishable from a complete one
// until the devices that were missed start failing to authenticate, days
// later, with nothing to say which ones they were.
//
// Missing tenant rows are created. device_credential has a foreign key to
// tenant, and the target of a disaster recovery restore is by definition a
// database that does not have the tenant yet; failing on that would make the
// tool useless in exactly its intended scenario. The invented row carries the
// tenant id as its name, which is visibly a placeholder.
func (s *Store) Import(ctx context.Context, records []Record, opt ImportOptions) (res ImportResult, err error) {
	if len(records) == 0 {
		return ImportResult{}, nil
	}
	if opt.Now.IsZero() {
		return ImportResult{}, fmt.Errorf("%w: import needs a timestamp", ErrInvalidRecord)
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ImportResult{}, fmt.Errorf("cred: begin import: %w", err)
	}
	defer func() {
		// A dry run rolls back deliberately; so does any failure. Rollback
		// after a successful commit reports ErrTxClosed, which is expected.
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("cred: rollback import: %w", rerr)
			res = ImportResult{}
		}
	}()

	existing, err := readExisting(ctx, tx, records)
	if err != nil {
		return ImportResult{}, err
	}

	tenants := map[string]struct{}{}
	for i := range records {
		tenants[records[i].TenantID] = struct{}{}
	}
	for tenant := range tenants {
		tag, terr := tx.Exec(ctx, insertTenantSQL, tenant)
		if terr != nil {
			return ImportResult{}, fmt.Errorf("cred: ensure tenant %q: %w", tenant, terr)
		}
		res.TenantsCreated += int(tag.RowsAffected())
	}

	for i := range records {
		r := records[i]
		have, held := existing[r.IMEI]
		switch {
		case !held:
			res.Inserted++
		case have == r.AuthCode:
			res.Unchanged++
			continue
		default:
			res.Conflicts++
			if !opt.Overwrite {
				continue
			}
			res.Overwritten++
			// Archive before overwriting, exactly as the gateway does. An
			// operator who restores the wrong file gets the previous code back
			// out of device_credential_history instead of a site visit.
			if _, aerr := tx.Exec(ctx, archiveCredentialSQL, r.IMEI, opt.Now.UTC()); aerr != nil {
				return ImportResult{}, fmt.Errorf("cred: archive credential for %s: %w", r.IMEI, aerr)
			}
		}
		if _, ierr := tx.Exec(ctx, restoreCredentialSQL,
			r.IMEI, r.TenantID, r.AuthCode, r.IssuedAt.UTC(), r.IssuedBy, r.Rotations); ierr != nil {
			return ImportResult{}, fmt.Errorf("cred: restore credential for %s: %w", r.IMEI, ierr)
		}
	}

	for tenant := range tenants {
		if aerr := appendAudit(ctx, tx, AuditEntry{
			TenantID: tenant,
			TS:       opt.Now,
			Actor:    opt.Actor,
			Action:   ActionImport,
			Subject:  tenant,
			Detail: map[string]any{
				"records":     len(records),
				"inserted":    res.Inserted,
				"overwritten": res.Overwritten,
				"conflicts":   res.Conflicts,
				"dry_run":     opt.DryRun,
			},
		}); aerr != nil {
			return ImportResult{}, aerr
		}
	}

	if opt.DryRun {
		// Rolled back by the deferred call. Everything above still ran, so a
		// dry run reports what a real one would do rather than guessing.
		return res, nil
	}
	if err = tx.Commit(ctx); err != nil {
		return ImportResult{}, fmt.Errorf("cred: commit import: %w", err)
	}
	return res, nil
}

// readExisting loads the codes the target already holds for these devices.
//
// One query rather than one per record: a hundred thousand round trips during
// a restore is the difference between a two-second operation and a two-minute
// one, in the middle of an incident.
func readExisting(ctx context.Context, tx pgx.Tx, records []Record) (map[string]string, error) {
	keys := make([]string, len(records))
	for i := range records {
		keys[i] = records[i].IMEI
	}
	rows, err := tx.Query(ctx, selectExistingSQL, keys)
	if err != nil {
		return nil, fmt.Errorf("cred: read existing credentials: %w", err)
	}
	defer rows.Close()

	out := make(map[string]string, len(records))
	for rows.Next() {
		var imei, code string
		if serr := rows.Scan(&imei, &code); serr != nil {
			return nil, fmt.Errorf("cred: scan existing credential: %w", serr)
		}
		out[imei] = code
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("cred: iterate existing credentials: %w", rerr)
	}
	return out, nil
}

//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
const (
	deleteCredentialSQL = `DELETE FROM device_credential WHERE imei = $1`
	//nolint:gosec // G101: SQL text naming a column, not an embedded credential.
	selectCredentialTenantSQL = `SELECT tenant_id FROM device_credential WHERE imei = $1`
)

// Revoke removes a device's credential, archiving it first.
//
// The gateway refuses to re-register a terminal that already holds a
// credential, which is correct — a spoofed IMEI must not be able to rotate a
// live device's code — and which means a genuinely replaced unit cannot
// register at all until an operator clears the old row. This is that
// operation, and until now nothing anywhere called it.
//
// Archiving before deleting means a revoke aimed at the wrong IMEI is
// recoverable from device_credential_history rather than terminal.
func (s *Store) Revoke(ctx context.Context, terminalID, reason, actor string, now time.Time) (err error) {
	key, err := Key(terminalID)
	if err != nil {
		return err
	}
	if reason == "" {
		return fmt.Errorf("%w: a revoke needs a reason", ErrInvalidRecord)
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("cred: begin revoke: %w", err)
	}
	defer func() {
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("cred: rollback revoke: %w", rerr)
		}
	}()

	var tenant string
	switch serr := tx.QueryRow(ctx, selectCredentialTenantSQL, key).Scan(&tenant); {
	case serr == nil:
	case errors.Is(serr, pgx.ErrNoRows):
		return fmt.Errorf("%w: %s", ErrNotFound, key)
	default:
		return fmt.Errorf("cred: read credential for %s: %w", key, serr)
	}

	if _, err = tx.Exec(ctx, archiveCredentialSQL, key, now.UTC()); err != nil {
		return fmt.Errorf("cred: archive credential for %s: %w", key, err)
	}
	if _, err = tx.Exec(ctx, deleteCredentialSQL, key); err != nil {
		return fmt.Errorf("cred: revoke credential for %s: %w", key, err)
	}
	if aerr := appendAudit(ctx, tx, AuditEntry{
		TenantID: tenant,
		TS:       now,
		Actor:    actor,
		Action:   ActionRevoke,
		Subject:  key,
		Detail:   map[string]any{"reason": reason},
	}); aerr != nil {
		return aerr
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("cred: commit revoke: %w", err)
	}
	return nil
}

// RecordExport appends an audit row saying a copy of the credentials was
// taken.
//
// It is a separate call rather than part of [Store.Export] so that an export
// from a read-only replica still works: the caller decides whether the
// database it read from can be written to, and a failure to record the export
// must not lose the export.
func (s *Store) RecordExport(ctx context.Context, tenants []string, actor string, count int, now time.Time) (err error) {
	if len(tenants) == 0 {
		return nil
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("cred: begin audit: %w", err)
	}
	defer func() {
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("cred: rollback audit: %w", rerr)
		}
	}()

	for _, tenant := range tenants {
		if aerr := appendAudit(ctx, tx, AuditEntry{
			TenantID: tenant,
			TS:       now,
			Actor:    actor,
			Action:   ActionExport,
			Subject:  tenant,
			Detail:   map[string]any{detailCredentials: count},
		}); aerr != nil {
			return aerr
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("cred: commit audit: %w", err)
	}
	return nil
}
