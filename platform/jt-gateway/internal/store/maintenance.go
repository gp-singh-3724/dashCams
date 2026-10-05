package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-runtime/clock"
)

// DefaultMaintenanceInterval is how often [Maintainer] runs a cycle.
//
// Six hours, so that four cycles a day each have to fail before a day of
// runway is lost, and so that a cycle which loses a lock race to a long
// console query simply tries again before anything notices. The work is a
// handful of catalog operations against tables sized in tens of rows; the
// interval is chosen for the number of chances it gives, not for cost.
const DefaultMaintenanceInterval = 6 * time.Hour

// MaintenanceConfig configures a [Maintainer].
type MaintenanceConfig struct {
	// Store is the database. Required.
	Store *Store
	// Interval between cycles. Zero means [DefaultMaintenanceInterval].
	Interval time.Duration
	// Runway is how many days of location partitions to keep ahead of now.
	// Zero means [DefaultPartitionRunway].
	Runway int
	// Backfill is how many days of partitions to keep behind now, for devices
	// uploading a track they buffered while out of coverage. Zero means
	// [DefaultPartitionBackfill].
	Backfill int
	// Retention is the deletion policy. The zero value means the shipped
	// defaults; see [RetentionPolicy].
	Retention RetentionPolicy
	// Clock supplies time and the ticker. Nil means the system clock.
	Clock clock.Clock
	// Logger receives one line per cycle. Nil means [slog.Default].
	Logger *slog.Logger
}

// Maintainer keeps the location table's partitions ahead of ingest and behind
// retention.
//
// It exists because the two halves of a partitioned table's lifecycle are both
// scheduled work, and the gateway had neither. 0001 shipped a partition
// creator whose own comment asked to be "run on a schedule with a comfortable
// lead — a quarter, not a week", and the only caller was a single inline call
// at process start: a gateway up for four months has run out of runway, and
// past the runway rows land in location_default where they must later be moved
// out under an ACCESS EXCLUSIVE lock before the missing partition can exist at
// all. Retention had no implementation whatsoever, which at the 100k-device
// target is a write stop about a day and a quarter after go-live.
//
// A cycle is: create partitions across the backfill and runway window, drop
// the partitions and rows that have aged out, then count what is stranded in
// the default partition and say so. Failures are logged and the cycle
// continues; nothing here is worth stopping a gateway for, and everything here
// gets another attempt in six hours.
type Maintainer struct {
	store     *Store
	interval  time.Duration
	runway    int
	backfill  int
	retention RetentionPolicy
	clk       clock.Clock
	log       *slog.Logger

	cycles   atomic.Int64
	failures atomic.Int64
	dropped  atomic.Int64
	stranded atomic.Int64
}

// NewMaintainer returns a Maintainer over cfg.
func NewMaintainer(cfg MaintenanceConfig) (*Maintainer, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidArgument)
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultMaintenanceInterval
	}
	m := &Maintainer{
		store:     cfg.Store,
		interval:  cfg.Interval,
		runway:    orDefaultInt(cfg.Runway, DefaultPartitionRunway),
		backfill:  orDefaultInt(cfg.Backfill, DefaultPartitionBackfill),
		retention: cfg.Retention.withDefaults(),
		clk:       cfg.Clock,
		log:       cfg.Logger,
	}
	if m.backfill >= m.retention.LocationDays && m.retention.LocationDays != RetentionForever {
		return nil, fmt.Errorf("%w: backfill of %d days is not shorter than the %d-day location retention; "+
			"maintenance would recreate the partitions retention just dropped",
			ErrInvalidArgument, m.backfill, m.retention.LocationDays)
	}
	return m, nil
}

// MaintenanceReport is the outcome of one cycle.
type MaintenanceReport struct {
	// Ensured names every partition covering the window, whether it was
	// created now or already existed.
	Ensured []string
	// Retention is what the pass removed.
	Retention RetentionReport
	// DefaultRows is how many rows sit in location_default. Anything other
	// than a small, static number means maintenance is running late.
	DefaultRows int64
}

// RunOnce performs one maintenance cycle.
//
// It runs every step even when an earlier one failed: a partition that could
// not be dropped because a console query held a lock has nothing to do with
// whether next week's partitions exist.
func (m *Maintainer) RunOnce(ctx context.Context) (MaintenanceReport, error) {
	var (
		rep  MaintenanceReport
		errs []error
	)

	from := m.clk.Now().UTC().AddDate(0, 0, -m.backfill)
	ensured, err := m.store.EnsureLocationDays(ctx, from, m.backfill+m.runway+1)
	rep.Ensured = ensured
	if err != nil {
		errs = append(errs, err)
	}

	rep.Retention, err = m.store.ApplyRetention(ctx, m.retention)
	if err != nil {
		errs = append(errs, err)
	}

	rep.DefaultRows, err = m.store.LocationDefaultRows(ctx)
	if err != nil {
		errs = append(errs, err)
	}

	m.cycles.Add(1)
	m.dropped.Add(int64(len(rep.Retention.DroppedPartitions)))
	m.stranded.Store(rep.DefaultRows)
	if len(errs) > 0 {
		m.failures.Add(1)
	}
	return rep, errors.Join(errs...)
}

// Run executes a cycle immediately and then every interval until ctx is done.
//
// The immediate cycle is the important one: a process that has just started
// after a long outage may already be past its runway, and waiting six hours to
// find out means six hours of rows in the default partition.
func (m *Maintainer) Run(ctx context.Context) {
	m.cycle(ctx)

	t := m.clk.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			m.cycle(ctx)
		}
	}
}

// cycle runs once and reports the outcome.
func (m *Maintainer) cycle(ctx context.Context) {
	rep, err := m.RunOnce(ctx)
	if err != nil {
		m.log.ErrorContext(ctx, "partition maintenance cycle failed",
			slog.String("error", err.Error()),
			slog.Int("partitions", len(rep.Ensured)))
		return
	}
	m.log.InfoContext(ctx, "partition maintenance",
		slog.Int("partitions", len(rep.Ensured)),
		slog.Int("dropped", len(rep.Retention.DroppedPartitions)),
		slog.Int64("alarms_pruned", rep.Retention.AlarmsDeleted),
		slog.Int64("sessions_pruned", rep.Retention.SessionsDeleted),
		slog.Int64("findings_pruned", rep.Retention.FindingsDeleted),
		slog.Int64("default_partition_rows", rep.DefaultRows))

	// A non-empty default partition is the one condition here that a human has
	// to act on, so it is logged at a level that reaches them rather than
	// buried as a field of the cycle line.
	if rep.DefaultRows > 0 {
		m.log.WarnContext(ctx, "rows are stranded in the location default partition",
			slog.Int64("rows", rep.DefaultRows),
			slog.String("cause", "a timestamp outside every partition: a device clock far in the future, or a runway that ended"))
	}
}

// MaintenanceStats is cumulative maintenance activity.
type MaintenanceStats struct {
	Cycles   int64
	Failures int64
	Dropped  int64
	// Stranded is the most recent default-partition row count, not a total.
	Stranded int64
}

// Stats returns cumulative counters, for the gateway's stats line.
func (m *Maintainer) Stats() MaintenanceStats {
	return MaintenanceStats{
		Cycles:   m.cycles.Load(),
		Failures: m.failures.Load(),
		Dropped:  m.dropped.Load(),
		Stranded: m.stranded.Load(),
	}
}
