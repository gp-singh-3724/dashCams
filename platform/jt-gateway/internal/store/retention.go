package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Retention defaults.
//
// # The arithmetic these come from
//
// One location row costs 316.8 bytes with the indexes migration 0003 leaves in
// place (199.8 heap, 63.6 imei_ts, 53.1 primary key, 0.1 BRIN), measured on
// PostgreSQL 17 + PostGIS over 500,000 rows in a single partition. A device
// reporting every ten seconds writes 8,640 rows a day, so:
//
//	per device-day  8,640 x 316.8 B  = 2.74 MB
//	per device      x 30 days        = 82.1 MB
//	100,000 devices x 30 days        = 8.21 TB
//
// The shipped RDS configuration allows 400 GiB (allocated_storage 100 GiB x
// max_allocated_storage_factor 4) = 429.5 GB, so a thirty-day window fits
// about 5,200 devices. That is not the 100,000-device target and no retention
// setting makes it one: reaching the target means allocated_storage around
// 2,400 GiB, a shorter window, or a downsampled long-term table. What
// retention buys is that storage reaches a steady state at all. Without it the
// same fleet fills 400 GiB in a day and a quarter and then stops accepting
// writes, permanently, and the only recovery is a DELETE nobody can afford to
// run.
//
// # Why thirty days for location
//
// It is the shortest window that still answers the questions this platform
// exists to answer: a disputed trip from last month, a monthly utilisation
// report, an insurance query about an incident reported late. A week would be
// cheaper and would fail the first time someone asked about a claim. Anything
// longer belongs in a downsampled table, not in the raw per-ten-second track.
//
// Every value here is a policy knob with a defensible default, not a constant:
// see [RetentionPolicy].
const (
	// DefaultLocationRetentionDays keeps the raw position track for a month.
	DefaultLocationRetentionDays = 30
	// DefaultAlarmRetentionDays keeps alarms six times longer than positions.
	// An alarm is an incident record, it is a small fraction of location's row
	// rate, and the question "has this vehicle done this before" is asked over
	// months. Six months of alarms is far smaller than one day of positions.
	DefaultAlarmRetentionDays = 180
	// DefaultSessionRetentionDays matches location. Sessions answer "is this
	// device flapping", which is a question about the last few days; a month
	// is generous. At fleet scale this is ~500k rows and 180 MB a day.
	DefaultSessionRetentionDays = 30
	// DefaultFindingRetentionDays drops aggregated protocol findings not seen
	// for a quarter. The table is one row per distinct deviation, not per
	// occurrence, so it is small; the reason to prune at all is that a finding
	// last seen three months ago describes a firmware version or a vendor
	// behaviour that no longer exists, and leaving it in the work queue buries
	// the ones that do.
	DefaultFindingRetentionDays = 90

	// DefaultPruneBatchSize bounds one DELETE. Deleting a day of sessions in
	// one statement holds a transaction open long enough to block autovacuum
	// and bloat the table it is trying to shrink; ten thousand rows at a time
	// commits often, keeps every lock short, and lets the next cycle finish
	// what this one did not.
	DefaultPruneBatchSize = 10000

	// maxPruneBatches bounds a single prune call so that a catastrophically
	// overdue table cannot hold the maintenance cycle forever. What is left
	// over is deleted by the next cycle.
	maxPruneBatches = 500

	// RetentionForever disables a prune. It is an explicit value rather than
	// zero because zero means "use the default", and an operator who typed
	// nothing must get the default rather than unbounded growth.
	RetentionForever = -1
)

// RetentionPolicy is how long each table's rows survive.
//
// Zero means the documented default for that table. [RetentionForever]
// disables the prune. Anything else is a number of days.
//
// Retention is deliberately platform-wide rather than per-tenant. A location
// partition holds every tenant's rows, so dropping one is inherently a global
// act; making the row-level prunes tenant-scoped while the partition drop is
// not would produce a policy that silently means different things for
// different tables. Per-tenant retention needs per-tenant partitioning, which
// is a schema change, not a WHERE clause.
type RetentionPolicy struct {
	// LocationDays is the age past which whole location partitions are
	// dropped. Only partitions whose entire range is older than the cutoff go:
	// the one straddling it is kept until it ages out completely.
	LocationDays int
	// AlarmDays is the age past which alarm rows are deleted, by ts.
	AlarmDays int
	// SessionDays is the age past which session rows are deleted, by
	// started_at.
	SessionDays int
	// FindingDays is the age past which protocol_finding rows are deleted, by
	// last_seen.
	FindingDays int
	// BatchSize bounds one DELETE statement. Zero means
	// [DefaultPruneBatchSize].
	BatchSize int
}

// DefaultRetentionPolicy returns the shipped policy.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		LocationDays: DefaultLocationRetentionDays,
		AlarmDays:    DefaultAlarmRetentionDays,
		SessionDays:  DefaultSessionRetentionDays,
		FindingDays:  DefaultFindingRetentionDays,
		BatchSize:    DefaultPruneBatchSize,
	}
}

// withDefaults fills zero fields.
func (p RetentionPolicy) withDefaults() RetentionPolicy {
	if p.LocationDays == 0 {
		p.LocationDays = DefaultLocationRetentionDays
	}
	if p.AlarmDays == 0 {
		p.AlarmDays = DefaultAlarmRetentionDays
	}
	if p.SessionDays == 0 {
		p.SessionDays = DefaultSessionRetentionDays
	}
	if p.FindingDays == 0 {
		p.FindingDays = DefaultFindingRetentionDays
	}
	p.BatchSize = orDefaultInt(p.BatchSize, DefaultPruneBatchSize)
	return p
}

// RetentionReport is what one retention pass removed.
type RetentionReport struct {
	// DroppedPartitions names the location partitions that were dropped. It is
	// a list rather than a count because the names are the audit trail: an
	// operator asking "where did last March go" gets an answer.
	DroppedPartitions []string
	AlarmsDeleted     int64
	SessionsDeleted   int64
	FindingsDeleted   int64
}

// Total returns how many rows the pass deleted, excluding dropped partitions.
func (r RetentionReport) Total() int64 {
	return r.AlarmsDeleted + r.SessionsDeleted + r.FindingsDeleted
}

const dropPartitionsSQL = `SELECT drop_location_partitions_before($1)`

// DropLocationPartitionsBefore drops every location partition whose whole
// range is older than cutoff, and returns their names.
//
// This is the only mechanism that ever frees location storage, and it is a
// DROP TABLE rather than a DELETE for the reason 0001 stated and never
// implemented: a DELETE of a day of positions at fleet scale is 864 million
// dead tuples, an autovacuum that will not finish, and a table that does not
// get smaller. A DROP is an unlink.
//
// A partition straddling the cutoff is kept. Retention here means "nothing
// older than the window survives indefinitely", not "no row older than this
// instant exists"; the strict reading would require exactly the DELETE this
// design exists to avoid.
func (s *Store) DropLocationPartitionsBefore(ctx context.Context, cutoff time.Time) ([]string, error) {
	if cutoff.IsZero() {
		return nil, fmt.Errorf("%w: retention cutoff is required", ErrInvalidArgument)
	}
	rows, err := s.db.Query(ctx, dropPartitionsSQL, cutoff.UTC())
	if err != nil {
		return nil, fmt.Errorf("store: drop location partitions before %s: %w",
			cutoff.UTC().Format(time.RFC3339), err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var name string
		if serr := rows.Scan(&name); serr != nil {
			return out, fmt.Errorf("store: scan dropped partition: %w", serr)
		}
		out = append(out, name)
	}
	if rerr := rows.Err(); rerr != nil {
		return out, fmt.Errorf("store: iterate dropped partitions: %w", rerr)
	}
	return out, nil
}

// The prune statements delete by ctid so that the LIMIT applies to the rows
// selected rather than to the rows deleted — a DELETE has no LIMIT clause of
// its own. Each is a self-contained statement that commits on its own, which
// is what keeps the locks short enough that ingest never notices.
const (
	deleteAlarmsSQL = `
DELETE FROM alarm WHERE ctid IN (SELECT ctid FROM alarm WHERE ts < $1 LIMIT $2)`

	// Sessions are deleted by started_at regardless of whether ended_at is
	// set. A session row still marked open a month after it started is not a
	// live connection — no device holds a socket that long, and the reaper
	// closes idle ones within minutes — it is the residue of a gateway that
	// was killed before it could close its rows. Excluding those would leak
	// one permanent row per connection open at each crash.
	deleteSessionsSQL = `
DELETE FROM session WHERE ctid IN (SELECT ctid FROM session WHERE started_at < $1 LIMIT $2)`

	// Findings are aged on last_seen, not first_seen: a deviation first seen a
	// year ago and still arriving is the most important row in the table.
	deleteFindingsSQL = `
DELETE FROM protocol_finding
WHERE ctid IN (SELECT ctid FROM protocol_finding WHERE last_seen < $1 LIMIT $2)`
)

// PruneAlarms deletes alarms older than cutoff, in batches of batch rows.
//
// alarm is not partitioned: its primary key is (event_id, kind, raw_bit) and
// does not carry ts, so range-partitioning it means widening the key and
// rewriting the table under ACCESS EXCLUSIVE — on the table the operator work
// queue reads. Its row rate does not justify that. The BRIN index migration
// 0003 adds is what keeps the cutoff scan from reading the whole table.
func (s *Store) PruneAlarms(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.pruneBy(ctx, deleteAlarmsSQL, "alarm", cutoff, batch)
}

// PruneSessions deletes session rows started before cutoff, in batches.
func (s *Store) PruneSessions(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.pruneBy(ctx, deleteSessionsSQL, "session", cutoff, batch)
}

// PruneFindings deletes protocol findings last seen before cutoff, in batches.
func (s *Store) PruneFindings(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.pruneBy(ctx, deleteFindingsSQL, "protocol_finding", cutoff, batch)
}

// pruneBy runs a batched delete until it removes nothing or hits the batch
// ceiling, and returns the total.
//
// It stops on the first error and returns what it had already deleted, because
// those rows are gone whether or not the caller sees an error — reporting zero
// would make the counter lie about work the database actually did.
func (s *Store) pruneBy(ctx context.Context, sql, what string, cutoff time.Time, batch int) (int64, error) {
	if cutoff.IsZero() {
		return 0, fmt.Errorf("%w: %s retention cutoff is required", ErrInvalidArgument, what)
	}
	batch = orDefaultInt(batch, DefaultPruneBatchSize)

	var total int64
	for range maxPruneBatches {
		tag, err := s.db.Exec(ctx, sql, cutoff.UTC(), batch)
		if err != nil {
			return total, fmt.Errorf("store: prune %s before %s: %w",
				what, cutoff.UTC().Format(time.RFC3339), err)
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(batch) {
			break
		}
	}
	return total, nil
}

// ApplyRetention runs one full retention pass and reports what it removed.
//
// Every step runs even if an earlier one failed, and the errors are joined:
// a locked location partition must not stop sessions from being pruned, since
// the two share nothing but a schedule.
func (s *Store) ApplyRetention(ctx context.Context, p RetentionPolicy) (RetentionReport, error) {
	p = p.withDefaults()
	now := s.clk.Now().UTC()

	var (
		rep  RetentionReport
		errs []error
	)

	if p.LocationDays != RetentionForever {
		dropped, err := s.DropLocationPartitionsBefore(ctx, now.AddDate(0, 0, -p.LocationDays))
		rep.DroppedPartitions = dropped
		if err != nil {
			errs = append(errs, err)
		}
	}
	for _, step := range []struct {
		days  int
		prune func(context.Context, time.Time, int) (int64, error)
		into  *int64
	}{
		{p.AlarmDays, s.PruneAlarms, &rep.AlarmsDeleted},
		{p.SessionDays, s.PruneSessions, &rep.SessionsDeleted},
		{p.FindingDays, s.PruneFindings, &rep.FindingsDeleted},
	} {
		if step.days == RetentionForever {
			continue
		}
		n, err := step.prune(ctx, now.AddDate(0, 0, -step.days), p.BatchSize)
		*step.into = n
		if err != nil {
			errs = append(errs, err)
		}
	}

	return rep, errors.Join(errs...)
}
