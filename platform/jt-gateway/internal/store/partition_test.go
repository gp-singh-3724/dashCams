package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// partitionFake answers ensure_location_partition with a name derived from the
// date it was asked for, so a test can assert exactly which days were
// requested — which is the property that matters, since a gap in the requested
// days is a day of ingest landing in the default partition.
func partitionFake() *fakeDB {
	db := newFakeDB()
	db.RowFn = func(sql string, args []any) pgx.Row {
		if !strings.Contains(sql, "ensure_location_partition") {
			return &fakeRow{err: pgx.ErrNoRows}
		}
		day, ok := args[0].(string)
		if !ok {
			return &fakeRow{err: errors.New("day argument is not a string")}
		}
		return &fakeRow{values: []any{"location_" + strings.ReplaceAll(day, "-", "")}}
	}
	return db
}

func TestEnsureLocationDays(t *testing.T) {
	db := partitionFake()
	st, _ := newTestStore(t, db)

	got, err := st.EnsureLocationDays(testContext(t), epoch, 3)
	if err != nil {
		t.Fatalf("EnsureLocationDays: %v", err)
	}
	want := []string{"location_20260301", "location_20260302", "location_20260303"}
	if len(got) != len(want) {
		t.Fatalf("partitions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("partition %d = %s, want %s", i, got[i], want[i])
		}
	}

	// The day must travel as a text date. Passing a timestamptz and casting it
	// with ::date resolves against the server's TimeZone, which puts two
	// gateway nodes with different settings a day apart every evening.
	for i, c := range db.rowQ {
		if _, ok := c.Args[0].(string); !ok {
			t.Fatalf("call %d passed %T, want a formatted date string", i, c.Args[0])
		}
	}

	if _, err = st.EnsureLocationDays(testContext(t), epoch, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("EnsureLocationDays(0) = %v, want ErrInvalidArgument", err)
	}
}

func TestEnsureLocationPartitionsStillTakesMonths(t *testing.T) {
	db := partitionFake()
	st, _ := newTestStore(t, db)

	// cmd/gateway calls this with months. It must keep working across a
	// rolling deploy, now covering the same span with daily partitions.
	got, err := st.EnsureLocationPartitions(testContext(t), epoch, 2)
	if err != nil {
		t.Fatalf("EnsureLocationPartitions: %v", err)
	}
	// March and April 2026: 31 + 30 days.
	if len(got) != 61 {
		t.Fatalf("covered %d days, want 61", len(got))
	}
	if got[0] != "location_20260301" || got[60] != "location_20260430" {
		t.Errorf("span runs %s..%s", got[0], got[60])
	}

	if _, err = st.EnsureLocationPartitions(testContext(t), epoch, -1); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("EnsureLocationPartitions(-1) = %v, want ErrInvalidArgument", err)
	}
}

func TestEnsureLocationDaysReportsProgressOnFailure(t *testing.T) {
	db := newFakeDB()
	calls := 0
	db.RowFn = func(string, []any) pgx.Row {
		calls++
		if calls > 2 {
			return &fakeRow{err: errors.New("lock timeout")}
		}
		return &fakeRow{values: []any{"location_x"}}
	}
	st, _ := newTestStore(t, db)

	got, err := st.EnsureLocationDays(testContext(t), epoch, 5)
	if err == nil {
		t.Fatal("EnsureLocationDays succeeded despite a failing statement")
	}
	// The partitions that were created are still created; reporting none would
	// hide work the database actually did.
	if len(got) != 2 {
		t.Errorf("reported %d created partitions, want 2", len(got))
	}
}

func TestLocationDefaultRows(t *testing.T) {
	db := newFakeDB()
	db.RowFn = func(sql string, _ []any) pgx.Row {
		if !strings.Contains(sql, "location_default") {
			return &fakeRow{err: pgx.ErrNoRows}
		}
		return &fakeRow{values: []any{int64(7)}}
	}
	st, _ := newTestStore(t, db)

	n, err := st.LocationDefaultRows(testContext(t))
	if err != nil {
		t.Fatalf("LocationDefaultRows: %v", err)
	}
	if n != 7 {
		t.Errorf("default rows = %d, want 7", n)
	}
}

func TestLocationPartitions(t *testing.T) {
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{"location_20260301", from, from.AddDate(0, 0, 1)},
			{"location_20260302", from.AddDate(0, 0, 1), from.AddDate(0, 0, 2)},
		}}, nil
	}
	st, _ := newTestStore(t, db)

	parts, err := st.LocationPartitions(testContext(t))
	if err != nil {
		t.Fatalf("LocationPartitions: %v", err)
	}
	if len(parts) != 2 || parts[0].Name != "location_20260301" {
		t.Fatalf("partitions = %+v", parts)
	}
	if !parts[0].Until.Equal(parts[1].From) {
		t.Errorf("partitions are not contiguous: %v then %v", parts[0].Until, parts[1].From)
	}
}
