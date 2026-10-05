package cred

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This file is the whole reason the package talks to [DB] rather than to
// *pgxpool.Pool directly. The restore logic decides which credential to keep
// when the file and the database disagree, and that decision is what strands a
// vehicle when it is wrong. It deserves tests that run on every commit, not
// tests that run when somebody remembers to start Postgres.

// Compile-time proof that the real pool still satisfies the seam.
var _ DB = (*pgxpool.Pool)(nil)

// call records one statement the code under test issued.
type call struct {
	SQL  string
	Args []any
}

// fakeDB is an in-memory [DB]. Every hook defaults to success, so a test
// overrides only the behaviour it cares about.
type fakeDB struct {
	mu sync.Mutex

	execs   []call
	queries []call
	rowQ    []call
	begins  int
	tx      *fakeTx

	// ExecFn, QueryFn and RowFn replace the recording defaults.
	ExecFn  func(sql string, args []any) (pgconn.CommandTag, error)
	QueryFn func(sql string, args []any) (pgx.Rows, error)
	RowFn   func(sql string, args []any) pgx.Row
	// BeginErr fails Begin.
	BeginErr error
	// CommitErr fails Commit.
	CommitErr error
}

var _ DB = (*fakeDB)(nil)

func newFakeDB() *fakeDB { return &fakeDB{} }

func (f *fakeDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.mu.Lock()
	f.execs = append(f.execs, call{SQL: sql, Args: args})
	fn := f.ExecFn
	f.mu.Unlock()
	if fn != nil {
		return fn(sql, args)
	}
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func (f *fakeDB) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	f.mu.Lock()
	f.queries = append(f.queries, call{SQL: sql, Args: args})
	fn := f.QueryFn
	f.mu.Unlock()
	if fn != nil {
		return fn(sql, args)
	}
	return &fakeRows{}, nil
}

func (f *fakeDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.mu.Lock()
	f.rowQ = append(f.rowQ, call{SQL: sql, Args: args})
	fn := f.RowFn
	f.mu.Unlock()
	if fn != nil {
		return fn(sql, args)
	}
	return &fakeRow{err: pgx.ErrNoRows}
}

func (f *fakeDB) Begin(context.Context) (pgx.Tx, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.begins++
	if f.BeginErr != nil {
		return nil, f.BeginErr
	}
	f.tx = &fakeTx{db: f, commitErr: f.CommitErr}
	return f.tx, nil
}

// execsMatching counts recorded statements containing substr.
func (f *fakeDB) execsMatching(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.execs {
		if strings.Contains(c.SQL, substr) {
			n++
		}
	}
	return n
}

// argsOf returns the arguments of the first recorded statement containing
// substr, or nil.
func (f *fakeDB) argsOf(substr string) []any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.execs {
		if strings.Contains(c.SQL, substr) {
			return c.Args
		}
	}
	return nil
}

// fakeTx is an in-memory transaction that records how it ended. Whether a
// failed import committed or rolled back is the property most worth asserting
// here: a half-restored fleet is indistinguishable from a whole one until the
// devices that were missed start failing, days later.
type fakeTx struct {
	db         *fakeDB
	committed  bool
	rolledBack bool
	commitErr  error
}

var _ pgx.Tx = (*fakeTx)(nil)

func (t *fakeTx) Begin(context.Context) (pgx.Tx, error) { return t, nil }

func (t *fakeTx) Commit(context.Context) error {
	if t.committed || t.rolledBack {
		return pgx.ErrTxClosed
	}
	if t.commitErr != nil {
		return t.commitErr
	}
	t.committed = true
	return nil
}

func (t *fakeTx) Rollback(context.Context) error {
	if t.committed || t.rolledBack {
		return pgx.ErrTxClosed
	}
	t.rolledBack = true
	return nil
}

func (t *fakeTx) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, errors.New("fake: CopyFrom unused")
}

func (t *fakeTx) SendBatch(context.Context, *pgx.Batch) pgx.BatchResults {
	return nil
}

func (t *fakeTx) LargeObjects() pgx.LargeObjects { return pgx.LargeObjects{} }

func (t *fakeTx) Prepare(context.Context, string, string) (*pgconn.StatementDescription, error) {
	return nil, errors.New("fake: Prepare unused")
}

func (t *fakeTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return t.db.Exec(ctx, sql, args...)
}

func (t *fakeTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return t.db.Query(ctx, sql, args...)
}

func (t *fakeTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return t.db.QueryRow(ctx, sql, args...)
}

func (t *fakeTx) Conn() *pgx.Conn { return nil }

// fakeRows replays a fixed result set.
type fakeRows struct {
	values [][]any
	idx    int
	err    error
}

var _ pgx.Rows = (*fakeRows)(nil)

func (r *fakeRows) Close()                                       {}
func (r *fakeRows) Err() error                                   { return r.err }
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT 0") }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRows) RawValues() [][]byte                          { return nil }
func (r *fakeRows) Conn() *pgx.Conn                              { return nil }

func (r *fakeRows) Next() bool {
	if r.err != nil || r.idx >= len(r.values) {
		return false
	}
	r.idx++
	return true
}

func (r *fakeRows) Values() ([]any, error) {
	if r.idx == 0 || r.idx > len(r.values) {
		return nil, errors.New("fake: Values before Next")
	}
	return r.values[r.idx-1], nil
}

func (r *fakeRows) Scan(dest ...any) error {
	if r.idx == 0 || r.idx > len(r.values) {
		return errors.New("fake: Scan before Next")
	}
	return assign(dest, r.values[r.idx-1])
}

// fakeRow replays a single row.
type fakeRow struct {
	values []any
	err    error
}

var _ pgx.Row = (*fakeRow)(nil)

func (r *fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	return assign(dest, r.values)
}

// assign copies src into the pointers in dest.
//
// Reflection rather than a type switch, because a switch would need extending
// for every shape the package scans into, which is exactly the kind of test
// maintenance that stops tests being written.
func assign(dest, src []any) error {
	if len(dest) != len(src) {
		return fmt.Errorf("fake: scan wants %d values, row has %d", len(dest), len(src))
	}
	for i := range dest {
		d := reflect.ValueOf(dest[i])
		if d.Kind() != reflect.Pointer || d.IsNil() {
			return fmt.Errorf("fake: destination %d is not a non-nil pointer", i)
		}
		v := reflect.ValueOf(src[i])
		if !v.Type().AssignableTo(d.Elem().Type()) {
			return fmt.Errorf("fake: cannot assign %T to %s", src[i], d.Elem().Type())
		}
		d.Elem().Set(v)
	}
	return nil
}
