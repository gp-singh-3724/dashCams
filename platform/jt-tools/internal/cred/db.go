package cred

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DB is the subset of *pgxpool.Pool this package uses.
//
// It exists so that the logic guarding the platform's most sensitive secret is
// tested on every commit rather than only when somebody remembers to stand up
// Postgres. The decisions this package makes — which restored credential is
// new, which is identical, which conflicts with a live one and must NOT be
// overwritten, whether the previous code was archived before it was replaced,
// whether the audit row chains onto the right predecessor — are all pure
// consequence of query results. Testing them through a real database means
// they are covered by a suite that needs Docker; testing them through this
// interface means they are covered by one that runs in milliseconds.
//
// The gateway's store package takes the same seam for the same reason, and its
// documentation makes the same argument.
type DB interface {
	// Exec runs a statement returning no rows.
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	// Query runs a statement returning rows.
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	// QueryRow runs a statement returning at most one row.
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	// Begin starts a transaction.
	Begin(ctx context.Context) (pgx.Tx, error)
}
