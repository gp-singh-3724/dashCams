package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dashcams/platform/jt-runtime/clock"
)

// maintenanceFake answers every statement a cycle issues.
func maintenanceFake() *fakeDB {
	db := newFakeDB()
	db.RowFn = func(sql string, args []any) pgx.Row {
		switch {
		case strings.Contains(sql, "ensure_location_partition"):
			day, ok := args[0].(string)
			if !ok {
				return &fakeRow{err: errors.New("day argument is not a string")}
			}
			return &fakeRow{values: []any{"location_" + strings.ReplaceAll(day, "-", "")}}
		case strings.Contains(sql, "location_default"):
			return &fakeRow{values: []any{int64(0)}}
		default:
			return &fakeRow{err: pgx.ErrNoRows}
		}
	}
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{{"location_20260101"}}}, nil
	}
	db.ExecFn = func(string, []any) (pgconn.CommandTag, error) {
		return pgconn.NewCommandTag("DELETE 0"), nil
	}
	return db
}

func newTestMaintainer(t *testing.T, db DB, cfg MaintenanceConfig) (*Maintainer, *clock.Fake) {
	t.Helper()
	clk := clock.NewFake(epoch)
	st, err := New(Config{DB: db, Clock: clk, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cfg.Store = st
	cfg.Clock = clk
	cfg.Logger = quietLogger()
	m, err := NewMaintainer(cfg)
	if err != nil {
		t.Fatalf("NewMaintainer: %v", err)
	}
	return m, clk
}

func TestMaintainerRunOnce(t *testing.T) {
	db := maintenanceFake()
	m, _ := newTestMaintainer(t, db, MaintenanceConfig{Runway: 3, Backfill: 2})

	rep, err := m.RunOnce(testContext(t))
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	// Backfill + today + runway.
	if len(rep.Ensured) != 6 {
		t.Fatalf("ensured %d partitions, want 6: %v", len(rep.Ensured), rep.Ensured)
	}
	// The window has to start behind now. A device that spent a week out of
	// coverage uploads its buffered track with the timestamps it recorded, and
	// those rows need a partition that already exists.
	if rep.Ensured[0] != "location_20260227" {
		t.Errorf("window starts at %s, want two days before the epoch", rep.Ensured[0])
	}
	if rep.Ensured[len(rep.Ensured)-1] != "location_20260304" {
		t.Errorf("window ends at %s, want three days after the epoch", rep.Ensured[len(rep.Ensured)-1])
	}
	if len(rep.Retention.DroppedPartitions) != 1 {
		t.Errorf("dropped %v", rep.Retention.DroppedPartitions)
	}
	if s := m.Stats(); s.Cycles != 1 || s.Failures != 0 || s.Dropped != 1 {
		t.Errorf("stats = %+v", s)
	}
}

func TestMaintainerRejectsABackfillLongerThanRetention(t *testing.T) {
	st, err := New(Config{DB: newFakeDB(), Logger: quietLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Otherwise every cycle would recreate the partitions the same cycle just
	// dropped, and retention would never converge.
	_, err = NewMaintainer(MaintenanceConfig{
		Store:     st,
		Backfill:  40,
		Retention: RetentionPolicy{LocationDays: 30},
	})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("NewMaintainer with a 40-day backfill and 30-day retention = %v", err)
	}
}

func TestMaintainerRequiresAStore(t *testing.T) {
	if _, err := NewMaintainer(MaintenanceConfig{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("NewMaintainer with no store = %v, want ErrInvalidArgument", err)
	}
}

func TestMaintainerCountsFailures(t *testing.T) {
	db := maintenanceFake()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return nil, errors.New("lock timeout")
	}
	m, _ := newTestMaintainer(t, db, MaintenanceConfig{Runway: 1, Backfill: 1})

	if _, err := m.RunOnce(testContext(t)); err == nil {
		t.Fatal("RunOnce hid a failing retention pass")
	}
	if s := m.Stats(); s.Cycles != 1 || s.Failures != 1 {
		t.Errorf("stats = %+v", s)
	}
	// Partitions must still have been created: next week's runway has nothing
	// to do with whether last month's partition could be dropped.
	if len(db.rowQ) == 0 {
		t.Error("no partitions were ensured after the retention pass failed")
	}
}

func TestMaintainerRunsOnASchedule(t *testing.T) {
	db := maintenanceFake()
	m, clk := newTestMaintainer(t, db, MaintenanceConfig{
		Runway: 1, Backfill: 1, Interval: time.Hour,
	})

	ctx, cancel := context.WithCancel(testContext(t))
	defer cancel()
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()

	// The first cycle is immediate: a process starting after a long outage may
	// already be past its runway, and waiting an interval to discover that is
	// an interval of rows in the default partition.
	waitForCycles(t, m, 1)

	clk.Advance(time.Hour)
	waitForCycles(t, m, 2)
	clk.Advance(time.Hour)
	waitForCycles(t, m, 3)

	cancel()
	waitClosed(t, done, "maintainer to stop")
}

// waitForCycles blocks until the maintainer has completed n cycles.
func waitForCycles(t *testing.T, m *Maintainer, n int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m.Stats().Cycles >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("maintainer completed %d cycles, want %d", m.Stats().Cycles, n)
}
