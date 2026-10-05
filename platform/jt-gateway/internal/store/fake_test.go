package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This file is the whole reason the package talks to [DB] rather than to
// *pgxpool.Pool directly. Docker is not available on every machine that has to
// run these tests, and a batching writer whose flush triggers are only
// exercised in an environment with a live Postgres is a batching writer whose
// flush triggers are not really tested.

// call records one statement the code under test issued.
type call struct {
	SQL  string
	Args []any
}

// fakeDB is an in-memory [DB].
//
// Every hook defaults to success, so a test overrides only the behaviour it
// cares about.
type fakeDB struct {
	mu sync.Mutex

	execs   []call
	queries []call
	rowQ    []call
	batches [][]call
	begins  int
	lastTx  *fakeTx

	// Hooks. Nil means the recording default.
	ExecFn  func(sql string, args []any) (pgconn.CommandTag, error)
	QueryFn func(sql string, args []any) (pgx.Rows, error)
	RowFn   func(sql string, args []any) pgx.Row
	BeginFn func() (pgx.Tx, error)
	// BatchExecFn is consulted per queued statement; index is its position.
	BatchExecFn func(index int, c call) (pgconn.CommandTag, error)
	// BatchCloseErr is returned from BatchResults.Close.
	BatchCloseErr error
}

var _ DB = (*fakeDB)(nil)

func newFakeDB() *fakeDB { return &fakeDB{} }

// argStr reads a string argument positionally, or "" when absent or of
// another type. Fakes must not panic on unexpected input any more than the
// production code may.
func argStr(args []any, i int) string {
	if i >= len(args) {
		return ""
	}
	s, ok := args[i].(string)
	if !ok {
		return ""
	}
	return s
}

// okTag is the command tag of a statement that affected one row.
func okTag() pgconn.CommandTag { return pgconn.NewCommandTag("INSERT 0 1") }

// noRowTag is the command tag of a statement that affected nothing.
func noRowTag() pgconn.CommandTag { return pgconn.NewCommandTag("UPDATE 0") }

func (f *fakeDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.mu.Lock()
	f.execs = append(f.execs, call{SQL: sql, Args: args})
	fn := f.ExecFn
	f.mu.Unlock()
	if fn != nil {
		return fn(sql, args)
	}
	return okTag(), nil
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

func (f *fakeDB) SendBatch(_ context.Context, b *pgx.Batch) pgx.BatchResults {
	queued := make([]call, 0, len(b.QueuedQueries))
	for _, q := range b.QueuedQueries {
		queued = append(queued, call{SQL: q.SQL, Args: q.Arguments})
	}
	f.mu.Lock()
	f.batches = append(f.batches, queued)
	fn := f.BatchExecFn
	closeErr := f.BatchCloseErr
	f.mu.Unlock()
	return &fakeBatchResults{queued: queued, execFn: fn, closeErr: closeErr}
}

func (f *fakeDB) Begin(_ context.Context) (pgx.Tx, error) {
	f.mu.Lock()
	f.begins++
	fn := f.BeginFn
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	tx := &fakeTx{db: f}
	f.mu.Lock()
	f.lastTx = tx
	f.mu.Unlock()
	return tx, nil
}

// lastTransaction returns the most recent transaction Begin handed out.
func (f *fakeDB) lastTransaction() (*fakeTx, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lastTx == nil {
		return nil, false
	}
	return f.lastTx, true
}

// execsMatching returns recorded Exec calls whose SQL contains substr.
func (f *fakeDB) execsMatching(substr string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.execs {
		if strings.Contains(c.SQL, substr) {
			out = append(out, c)
		}
	}
	return out
}

// batchesMatching returns recorded batches whose first statement contains
// substr, flattened.
func (f *fakeDB) batchesMatching(substr string) [][]call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]call
	for _, b := range f.batches {
		if len(b) > 0 && strings.Contains(b[0].SQL, substr) {
			out = append(out, b)
		}
	}
	return out
}

// batchRowsMatching counts statements across all batches containing substr.
func (f *fakeDB) batchRowsMatching(substr string) int {
	n := 0
	for _, b := range f.batchesMatching(substr) {
		n += len(b)
	}
	return n
}

// --------------------------------------------------------------------------
// fake batch results
// --------------------------------------------------------------------------

type fakeBatchResults struct {
	queued   []call
	idx      int
	execFn   func(int, call) (pgconn.CommandTag, error)
	closeErr error
	closed   bool
}

func (b *fakeBatchResults) Exec() (pgconn.CommandTag, error) {
	if b.idx >= len(b.queued) {
		return pgconn.CommandTag{}, errors.New("fake: batch exhausted")
	}
	i, c := b.idx, b.queued[b.idx]
	b.idx++
	if b.execFn != nil {
		return b.execFn(i, c)
	}
	return okTag(), nil
}

func (b *fakeBatchResults) Query() (pgx.Rows, error) { return &fakeRows{}, nil }
func (b *fakeBatchResults) QueryRow() pgx.Row        { return &fakeRow{err: pgx.ErrNoRows} }

func (b *fakeBatchResults) Close() error {
	b.closed = true
	return b.closeErr
}

// --------------------------------------------------------------------------
// fake transaction
// --------------------------------------------------------------------------

type fakeTx struct {
	db         *fakeDB
	committed  bool
	rolledBack bool
	CommitErr  error
}

var _ pgx.Tx = (*fakeTx)(nil)

func (t *fakeTx) Begin(context.Context) (pgx.Tx, error) { return t, nil }

func (t *fakeTx) Commit(context.Context) error {
	if t.committed || t.rolledBack {
		return pgx.ErrTxClosed
	}
	if t.CommitErr != nil {
		return t.CommitErr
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

func (t *fakeTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	return t.db.SendBatch(ctx, b)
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

// --------------------------------------------------------------------------
// fake rows
// --------------------------------------------------------------------------

type fakeRows struct {
	values [][]any
	idx    int
	err    error
	closed bool
}

var _ pgx.Rows = (*fakeRows)(nil)

func (r *fakeRows) Close()                                       { r.closed = true }
func (r *fakeRows) Err() error                                   { return r.err }
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return okTag() }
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
// Reflection rather than a type switch because the store scans into a dozen
// different shapes and a switch would need extending for each one, which is
// exactly the kind of test maintenance that stops tests being written.
func assign(dest, src []any) error {
	if len(dest) != len(src) {
		return fmt.Errorf("fake: scan wants %d values, row has %d", len(dest), len(src))
	}
	for i := range dest {
		d := reflect.ValueOf(dest[i])
		if d.Kind() != reflect.Pointer || d.IsNil() {
			return fmt.Errorf("fake: destination %d is not a non-nil pointer", i)
		}
		if src[i] == nil {
			d.Elem().Set(reflect.Zero(d.Elem().Type()))
			continue
		}
		v := reflect.ValueOf(src[i])
		if !v.Type().AssignableTo(d.Elem().Type()) {
			if !v.Type().ConvertibleTo(d.Elem().Type()) {
				return fmt.Errorf("fake: cannot assign %s to %s at %d",
					v.Type(), d.Elem().Type(), i)
			}
			v = v.Convert(d.Elem().Type())
		}
		d.Elem().Set(v)
	}
	return nil
}
