package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Sentinel errors returned by this package.
//
// Callers match with [errors.Is]; every returned error wraps one of these or a
// driver error with %w.
var (
	// ErrNotFound indicates a row the caller asked for does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrNoCredential indicates a device authenticated with a code that was
	// never issued, or that the platform has lost. It is distinct from
	// [ErrNotFound] because the operational response is completely different:
	// a missing credential means a device is stranded in the field.
	ErrNoCredential = errors.New("store: no credential for device")
	// ErrBadCredential indicates a credential exists but does not match the
	// presented code.
	ErrBadCredential = errors.New("store: credential mismatch")
	// ErrClosed indicates a sink was used after Close.
	ErrClosed = errors.New("store: closed")
	// ErrMigrationChanged indicates an already-applied migration file no
	// longer matches its recorded checksum. Migrations are append-only; this
	// is refused rather than reapplied because a schema that differs between
	// environments is worse than a failed start.
	ErrMigrationChanged = errors.New("store: applied migration has changed")
	// ErrMigrationName indicates a migration file whose name is not the
	// required NNNN_description.sql form.
	ErrMigrationName = errors.New("store: malformed migration filename")
	// ErrAuditChainBroken indicates the audit log's hash chain does not
	// verify: a row has been altered, removed, or inserted out of band.
	ErrAuditChainBroken = errors.New("store: audit hash chain broken")
	// ErrInvalidArgument indicates a caller-supplied value the store refuses,
	// such as an empty tenant or a malformed IMEI.
	ErrInvalidArgument = errors.New("store: invalid argument")
)

// DB is the subset of *pgxpool.Pool this package uses.
//
// It exists so the store can be unit-tested against a fake with no Postgres
// running — which is not merely convenient, it is what keeps the batching,
// flushing and drop-counting logic covered by tests that run in milliseconds
// on every commit rather than only in an environment that has Docker.
type DB interface {
	// Exec runs a statement returning no rows.
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	// Query runs a statement returning rows.
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	// QueryRow runs a statement returning at most one row.
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	// SendBatch pipelines a batch of statements in one round trip.
	SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults
	// Begin starts a transaction.
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Compile-time proof that the real pool satisfies the seam.
var _ DB = (*pgxpool.Pool)(nil)

// PoolConfig configures [OpenPool].
type PoolConfig struct {
	// DSN is the Postgres connection string.
	DSN string
	// MaxConns bounds the pool. The gateway's database work is a handful of
	// batch writers plus console reads, so this is small on purpose: a large
	// pool converts a database slowdown into a connection storm, and Postgres
	// degrades faster under connection count than under query volume.
	MaxConns int32
	// MinConns keeps connections warm so a reconnect storm does not also pay
	// TLS and authentication costs on every credential lookup.
	MinConns int32
	// MaxConnLifetime recycles connections so that a failover behind a
	// connection pooler is picked up without a restart.
	MaxConnLifetime time.Duration
	// ConnectTimeout bounds the initial connection attempt.
	ConnectTimeout time.Duration
}

// Defaults applied by [OpenPool] when a [PoolConfig] field is zero.
const (
	// DefaultMaxConns is deliberately modest; see [PoolConfig.MaxConns].
	DefaultMaxConns int32 = 16
	// DefaultMinConns keeps a few connections warm.
	DefaultMinConns int32 = 2
	// DefaultMaxConnLifetime recycles connections hourly.
	DefaultMaxConnLifetime = time.Hour
	// DefaultConnectTimeout bounds the initial dial.
	DefaultConnectTimeout = 10 * time.Second
)

// OpenPool connects to Postgres and verifies the connection.
//
// It pings before returning: a gateway that starts with an unreachable
// database and discovers it on the first device registration has already lost
// the credential it was supposed to persist.
func OpenPool(ctx context.Context, cfg PoolConfig) (*pgxpool.Pool, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("%w: empty dsn", ErrInvalidArgument)
	}
	pcfg, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("store: parse dsn: %w", err)
	}

	pcfg.MaxConns = orDefaultInt32(cfg.MaxConns, DefaultMaxConns)
	pcfg.MinConns = orDefaultInt32(cfg.MinConns, DefaultMinConns)
	pcfg.MaxConnLifetime = orDefaultDuration(cfg.MaxConnLifetime, DefaultMaxConnLifetime)
	pcfg.ConnConfig.ConnectTimeout = orDefaultDuration(cfg.ConnectTimeout, DefaultConnectTimeout)

	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		return nil, fmt.Errorf("store: open pool: %w", err)
	}
	if perr := pool.Ping(ctx); perr != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", perr)
	}
	return pool, nil
}

func orDefaultInt32(v, def int32) int32 {
	if v <= 0 {
		return def
	}
	return v
}

func orDefaultDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func orDefaultInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}
