package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dashcams/platform/jt-runtime/clock"
)

// migrationLockKey is the advisory lock two gateway instances contend on when
// they start at the same moment.
//
// Without it, a rolling deploy runs the same CREATE TABLE from several
// processes concurrently and one of them fails on a duplicate object. The
// constant is arbitrary but must never change: it is the identity of the lock.
const migrationLockKey int64 = 0x4A54383038 // "JT808"

// migrationTableDDL creates the ledger. It is not itself a migration, because
// something has to exist before the ledger can record anything.
const migrationTableDDL = `
CREATE TABLE IF NOT EXISTS schema_migration (
    version    integer     PRIMARY KEY,
    name       text        NOT NULL,
    checksum   text        NOT NULL,
    applied_at timestamptz NOT NULL
)`

// Migration is one numbered SQL file.
type Migration struct {
	// Version is the numeric prefix of the filename and defines apply order.
	Version int
	// Name is the descriptive remainder of the filename, without the suffix.
	Name string
	// SQL is the file's contents.
	SQL string
	// Checksum is the SHA-256 of SQL, hex encoded. It is recorded on apply and
	// re-checked on every start, which is how "never edit an applied
	// migration" becomes a rule the process enforces rather than one a code
	// review is supposed to catch.
	Checksum string
}

// Filename returns the canonical file name for m.
func (m Migration) Filename() string {
	return fmt.Sprintf("%04d_%s.sql", m.Version, m.Name)
}

// Migrator applies embedded SQL migrations to a database.
type Migrator struct {
	db     DB
	fsys   fs.FS
	clock  clock.Clock
	logger *slog.Logger
}

// NewMigrator returns a Migrator reading migrations from fsys.
//
// fsys is normally migrations.FS. A nil clock uses the system clock and a nil
// logger uses the default; both are injectable so a test can assert the
// recorded apply time exactly.
func NewMigrator(db DB, fsys fs.FS, clk clock.Clock, logger *slog.Logger) *Migrator {
	if clk == nil {
		clk = clock.System{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Migrator{db: db, fsys: fsys, clock: clk, logger: logger}
}

// LoadMigrations reads and parses every .sql file in fsys.
//
// Files must be named NNNN_description.sql. The result is sorted by version
// and rejects duplicates: two files claiming the same version means two
// developers added a migration on separate branches, and picking one silently
// is how an environment ends up missing a table.
func LoadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("store: read migration dir: %w", err)
	}

	out := make([]Migration, 0, len(entries))
	seen := make(map[int]string, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		version, desc, perr := parseMigrationName(name)
		if perr != nil {
			return nil, perr
		}
		if prev, dup := seen[version]; dup {
			return nil, fmt.Errorf("%w: version %d claimed by both %s and %s",
				ErrMigrationName, version, prev, name)
		}
		seen[version] = name

		body, rerr := fs.ReadFile(fsys, name)
		if rerr != nil {
			return nil, fmt.Errorf("store: read %s: %w", name, rerr)
		}
		sum := sha256.Sum256(body)
		out = append(out, Migration{
			Version:  version,
			Name:     desc,
			SQL:      string(body),
			Checksum: hex.EncodeToString(sum[:]),
		})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// parseMigrationName splits NNNN_description.sql into its parts.
func parseMigrationName(name string) (version int, desc string, err error) {
	base := strings.TrimSuffix(name, ".sql")
	idx := strings.Index(base, "_")
	if idx <= 0 {
		return 0, "", fmt.Errorf("%w: %q wants NNNN_description.sql", ErrMigrationName, name)
	}
	version, err = strconv.Atoi(base[:idx])
	if err != nil {
		return 0, "", fmt.Errorf("%w: %q: %s", ErrMigrationName, name, err.Error())
	}
	if version <= 0 {
		return 0, "", fmt.Errorf("%w: %q: version must be positive", ErrMigrationName, name)
	}
	desc = base[idx+1:]
	if desc == "" {
		return 0, "", fmt.Errorf("%w: %q has no description", ErrMigrationName, name)
	}
	return version, desc, nil
}

// AppliedMigration is a row of the migration ledger.
type AppliedMigration struct {
	Version  int
	Name     string
	Checksum string
}

// Migrate brings the database up to date and returns what it applied.
//
// Everything happens inside one transaction holding a session-scoped advisory
// lock: either the database ends up at the newest version or it is untouched.
// A partially applied set is the state that takes a human an afternoon to
// untangle, and it is entirely avoidable because Postgres has transactional
// DDL.
//
// The single-transaction rule has one consequence worth knowing: CREATE INDEX
// CONCURRENTLY cannot appear in a migration. When a future index is large
// enough to need it, it belongs in an operational runbook, not here.
func (m *Migrator) Migrate(ctx context.Context) (done []AppliedMigration, err error) {
	files, err := LoadMigrations(m.fsys)
	if err != nil {
		return nil, err
	}

	if _, err = m.db.Exec(ctx, migrationTableDDL); err != nil {
		return nil, fmt.Errorf("store: create migration ledger: %w", err)
	}

	tx, err := m.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: begin migration: %w", err)
	}
	defer func() {
		// Rollback after a successful commit reports ErrTxClosed, which is
		// expected rather than a failure; anything else is worth surfacing.
		if rerr := tx.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) && err == nil {
			err = fmt.Errorf("store: rollback migrations: %w", rerr)
			done = nil
		}
	}()

	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLockKey); err != nil {
		return nil, fmt.Errorf("store: acquire migration lock: %w", err)
	}

	applied, err := readLedger(ctx, tx)
	if err != nil {
		return nil, err
	}
	if verr := verifyUnchanged(files, applied); verr != nil {
		return nil, verr
	}

	now := m.clock.Now().UTC()
	for _, f := range files {
		if _, ok := applied[f.Version]; ok {
			continue
		}
		// No arguments, so pgx uses the simple protocol and the whole file
		// runs as one multi-statement command.
		if _, err = tx.Exec(ctx, f.SQL); err != nil {
			return nil, fmt.Errorf("store: apply %s: %w", f.Filename(), err)
		}
		const insert = `INSERT INTO schema_migration (version, name, checksum, applied_at)
		                VALUES ($1, $2, $3, $4)`
		if _, err = tx.Exec(ctx, insert, f.Version, f.Name, f.Checksum, now); err != nil {
			return nil, fmt.Errorf("store: record %s: %w", f.Filename(), err)
		}
		done = append(done, AppliedMigration{Version: f.Version, Name: f.Name, Checksum: f.Checksum})
		m.logger.InfoContext(ctx, "migration applied",
			slog.Int("version", f.Version),
			slog.String("name", f.Name))
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: commit migrations: %w", err)
	}
	return done, nil
}

// Pending reports which migrations would be applied by [Migrator.Migrate].
func (m *Migrator) Pending(ctx context.Context) ([]Migration, error) {
	files, err := LoadMigrations(m.fsys)
	if err != nil {
		return nil, err
	}
	applied, err := readLedger(ctx, m.db)
	if err != nil {
		// A database with no ledger yet has everything pending.
		if isUndefinedTable(err) {
			return files, nil
		}
		return nil, err
	}
	if verr := verifyUnchanged(files, applied); verr != nil {
		return nil, verr
	}

	out := make([]Migration, 0, len(files))
	for _, f := range files {
		if _, ok := applied[f.Version]; !ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// queryer is the read half of [DB], satisfied by both a pool and a
// transaction.
type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// readLedger loads the applied set.
func readLedger(ctx context.Context, q queryer) (map[int]AppliedMigration, error) {
	rows, err := q.Query(ctx, `SELECT version, name, checksum FROM schema_migration ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("store: read migration ledger: %w", err)
	}
	defer rows.Close()

	out := make(map[int]AppliedMigration)
	for rows.Next() {
		var a AppliedMigration
		if serr := rows.Scan(&a.Version, &a.Name, &a.Checksum); serr != nil {
			return nil, fmt.Errorf("store: scan migration ledger: %w", serr)
		}
		out[a.Version] = a
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate migration ledger: %w", rerr)
	}
	return out, nil
}

// verifyUnchanged enforces the append-only rule.
func verifyUnchanged(files []Migration, applied map[int]AppliedMigration) error {
	for _, f := range files {
		a, ok := applied[f.Version]
		if !ok {
			continue
		}
		if a.Checksum != f.Checksum {
			return fmt.Errorf("%w: %s was applied as %s but is now %s",
				ErrMigrationChanged, f.Filename(), short(a.Checksum), short(f.Checksum))
		}
	}
	return nil
}

// short truncates a hex digest for an error message.
func short(sum string) string {
	if len(sum) <= 12 {
		return sum
	}
	return sum[:12]
}

// isUndefinedTable reports whether err is Postgres 42P01.
func isUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "42P01"
	}
	return false
}
