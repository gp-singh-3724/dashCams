package store

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// retentionFake answers the four retention statements: the partition drop
// returns two names, and each batched DELETE reports one full batch followed
// by a short one, which is the shape that must terminate the prune loop.
func retentionFake(batch int) *fakeDB {
	db := newFakeDB()
	seen := map[string]int{}
	db.QueryFn = func(sql string, _ []any) (pgx.Rows, error) {
		if !strings.Contains(sql, "drop_location_partitions_before") {
			return nil, errors.New("unexpected query: " + sql)
		}
		return &fakeRows{values: [][]any{{"location_20260101"}, {"location_20260102"}}}, nil
	}
	db.ExecFn = func(sql string, _ []any) (pgconn.CommandTag, error) {
		table := pruneTarget(sql)
		seen[table]++
		if seen[table] == 1 {
			return pgconn.NewCommandTag("DELETE " + strconv.Itoa(batch)), nil
		}
		return pgconn.NewCommandTag("DELETE 3"), nil
	}
	return db
}

// pruneTarget names the table a prune statement deletes from.
func pruneTarget(sql string) string {
	switch {
	case strings.Contains(sql, "FROM alarm"):
		return "alarm"
	case strings.Contains(sql, "FROM session"):
		return "session"
	case strings.Contains(sql, "FROM protocol_finding"):
		return "protocol_finding"
	default:
		return "?"
	}
}

func TestApplyRetention(t *testing.T) {
	const batch = 10
	db := retentionFake(batch)
	st, _ := newTestStore(t, db)

	rep, err := st.ApplyRetention(testContext(t), RetentionPolicy{BatchSize: batch})
	if err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if len(rep.DroppedPartitions) != 2 {
		t.Errorf("dropped %v, want two partitions", rep.DroppedPartitions)
	}
	if rep.AlarmsDeleted != batch+3 || rep.SessionsDeleted != batch+3 || rep.FindingsDeleted != batch+3 {
		t.Errorf("deleted %d alarms, %d sessions, %d findings; want %d each",
			rep.AlarmsDeleted, rep.SessionsDeleted, rep.FindingsDeleted, batch+3)
	}
	if rep.Total() != 3*(batch+3) {
		t.Errorf("Total = %d", rep.Total())
	}

	// A short batch must stop the loop. Without that the prune would keep
	// issuing DELETEs against an empty range until it hit the batch ceiling.
	if got := len(db.execs); got != 6 {
		t.Errorf("issued %d delete statements, want 6 (two per table)", got)
	}

	// The cutoffs must come from the injected clock, so a fake clock makes the
	// boundary exact rather than approximate.
	wantAlarm := epoch.AddDate(0, 0, -DefaultAlarmRetentionDays)
	for _, c := range db.execs {
		if pruneTarget(c.SQL) != "alarm" {
			continue
		}
		cutoff, ok := c.Args[0].(time.Time)
		if !ok {
			t.Fatalf("alarm cutoff is %T, want a time", c.Args[0])
		}
		if !cutoff.Equal(wantAlarm) {
			t.Errorf("alarm cutoff = %v, want %v", cutoff, wantAlarm)
		}
	}
}

func TestApplyRetentionForever(t *testing.T) {
	db := retentionFake(10)
	st, _ := newTestStore(t, db)

	rep, err := st.ApplyRetention(testContext(t), RetentionPolicy{
		LocationDays: RetentionForever,
		AlarmDays:    RetentionForever,
		SessionDays:  RetentionForever,
		FindingDays:  RetentionForever,
	})
	if err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if len(rep.DroppedPartitions) != 0 || rep.Total() != 0 {
		t.Errorf("RetentionForever still removed something: %+v", rep)
	}
	if len(db.execs) != 0 || len(db.queries) != 0 {
		t.Errorf("RetentionForever issued %d execs and %d queries", len(db.execs), len(db.queries))
	}
}

func TestApplyRetentionContinuesPastAFailure(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return nil, errors.New("lock timeout on the parent table")
	}
	db.ExecFn = func(string, []any) (pgconn.CommandTag, error) {
		return pgconn.NewCommandTag("DELETE 0"), nil
	}
	st, _ := newTestStore(t, db)

	rep, err := st.ApplyRetention(testContext(t), RetentionPolicy{})
	if err == nil {
		t.Fatal("ApplyRetention hid a failing partition drop")
	}
	// The row prunes share nothing with the partition drop but a schedule, so
	// they must still have run.
	if len(db.execs) != 3 {
		t.Errorf("issued %d prunes after the drop failed, want 3", len(db.execs))
	}
	if rep.Total() != 0 {
		t.Errorf("Total = %d", rep.Total())
	}
}

func TestPruneRejectsAZeroCutoff(t *testing.T) {
	st, _ := newTestStore(t, newFakeDB())
	if _, err := st.PruneAlarms(testContext(t), time.Time{}, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("PruneAlarms with no cutoff = %v, want ErrInvalidArgument", err)
	}
	if _, err := st.DropLocationPartitionsBefore(testContext(t), time.Time{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("DropLocationPartitionsBefore with no cutoff = %v, want ErrInvalidArgument", err)
	}
}

func TestPruneReportsRowsDeletedBeforeAFailure(t *testing.T) {
	db := newFakeDB()
	n := 0
	db.ExecFn = func(string, []any) (pgconn.CommandTag, error) {
		n++
		if n > 1 {
			return pgconn.CommandTag{}, errors.New("connection reset")
		}
		return pgconn.NewCommandTag("DELETE 10"), nil
	}
	st, _ := newTestStore(t, db)

	got, err := st.PruneSessions(testContext(t), epoch, 10)
	if err == nil {
		t.Fatal("PruneSessions hid a failing statement")
	}
	// Those ten rows are gone whether or not the caller saw an error.
	if got != 10 {
		t.Errorf("reported %d deleted rows, want 10", got)
	}
}

func TestDefaultRetentionPolicy(t *testing.T) {
	p := DefaultRetentionPolicy()
	if p.LocationDays != DefaultLocationRetentionDays || p.BatchSize != DefaultPruneBatchSize {
		t.Errorf("DefaultRetentionPolicy = %+v", p)
	}
	// Zero must mean "the default", never "forever": an operator who
	// configured nothing must not get unbounded growth.
	filled := RetentionPolicy{}.withDefaults()
	if filled != p {
		t.Errorf("zero policy filled to %+v, want %+v", filled, p)
	}
}
