package store

import (
	"context"
	"fmt"
	"time"
)

// Partition maintenance defaults.
//
// The numbers are chosen against the measured cost of a location row — 316.8
// bytes with the indexes migration 0003 leaves in place — and against what
// goes wrong when the runway ends. Past the last partition, rows land in
// location_default; creating the missing partition then requires moving them
// back out under an ACCESS EXCLUSIVE lock on the default, which is a bounded
// outage the first time and an unbounded one if nobody notices for a month.
const (
	// DefaultPartitionRunway is how many days of location partitions are kept
	// ahead of now. A month, deliberately: 0001's own comment asked for "a
	// comfortable lead — a quarter, not a week", and the cost of being wrong
	// is an outage while the default partition is drained. Thirty daily
	// partitions is thirty empty tables, which costs nothing but catalog rows.
	DefaultPartitionRunway = 30
	// DefaultPartitionBackfill is how many days of partitions are kept behind
	// now. It is not zero because JT/T 808 devices buffer: a vehicle parked
	// out of coverage for a week uploads its stored track with the timestamps
	// it recorded, and those rows need partitions that already exist or they
	// land in the default. It must stay well below the retention window, or
	// maintenance would recreate what retention just dropped.
	DefaultPartitionBackfill = 7
)

// partitionDateLayout renders a Go time as an unambiguous SQL date literal.
//
// The date is formatted in Go and passed as text rather than passed as a
// timestamptz and cast with ::date in SQL. A ::date cast resolves against the
// session's TimeZone, so a gateway node whose server is set to Asia/Kolkata
// would create partitions a day offset from one set to UTC — and two nodes
// disagreeing about where a day starts is a partition overlap error at 18:30
// every evening.
const partitionDateLayout = "2006-01-02"

// ensurePartitionSQL creates the daily partition covering a date, or returns
// the name of whatever partition already covers it. See migration 0003.
const ensurePartitionSQL = `SELECT ensure_location_partition($1::date)`

// EnsureLocationDays creates the daily location partitions covering days days
// starting at from, and returns their names.
//
// It is idempotent, and it is idempotent across the monthly-to-daily crossover
// in migration 0003: a day still covered by a legacy monthly partition returns
// that partition's name and creates nothing.
//
// Run it on a schedule, not once at process start — see [Maintainer]. A single
// call at boot means the runway shrinks by a day every day the process stays
// up, and a gateway that has been running for four months has none left.
func (s *Store) EnsureLocationDays(ctx context.Context, from time.Time, days int) ([]string, error) {
	if days <= 0 {
		return nil, fmt.Errorf("%w: days must be positive", ErrInvalidArgument)
	}
	if from.IsZero() {
		from = s.clk.Now()
	}
	base := from.UTC()

	out := make([]string, 0, days)
	for i := range days {
		day := base.AddDate(0, 0, i).Format(partitionDateLayout)
		var name string
		if err := s.db.QueryRow(ctx, ensurePartitionSQL, day).Scan(&name); err != nil {
			return out, fmt.Errorf("store: create location partition for %s: %w", day, err)
		}
		out = append(out, name)
	}
	return out, nil
}

// EnsureLocationPartitions creates the location partitions covering months
// months starting at from, and returns their names.
//
// Since migration 0003 the partitions are daily, so this returns roughly
// thirty names per month asked for. The signature is unchanged, and the method
// kept, because cmd/gateway calls it during startup: a rolling deploy has to
// be able to run the old binary against the new schema and the new binary
// against the old call site.
//
// Prefer [EnsureLocationDays] with a [Maintainer], which expresses the runway
// in the unit the partitions are actually in.
func (s *Store) EnsureLocationPartitions(ctx context.Context, from time.Time, months int) ([]string, error) {
	if months <= 0 {
		return nil, fmt.Errorf("%w: months must be positive", ErrInvalidArgument)
	}
	if from.IsZero() {
		from = s.clk.Now()
	}
	base := from.UTC()
	days := int(base.AddDate(0, months, 0).Sub(base).Hours() / 24)
	return s.EnsureLocationDays(ctx, base, days)
}

// LocationPartition is one partition of the location table with its range.
type LocationPartition struct {
	Name  string
	From  time.Time
	Until time.Time
}

const listPartitionsSQL = `
SELECT partition_name, lower_bound, upper_bound
FROM location_partition_bounds()
ORDER BY lower_bound`

// LocationPartitions lists the location partitions, oldest first.
//
// location_default is deliberately absent: it has no range, must never be
// dropped, and counting it as covering anything is how a partition gets
// created on top of rows that are already in it.
func (s *Store) LocationPartitions(ctx context.Context) ([]LocationPartition, error) {
	rows, err := s.db.Query(ctx, listPartitionsSQL)
	if err != nil {
		return nil, fmt.Errorf("store: list location partitions: %w", err)
	}
	defer rows.Close()

	var out []LocationPartition
	for rows.Next() {
		var p LocationPartition
		if serr := rows.Scan(&p.Name, &p.From, &p.Until); serr != nil {
			return nil, fmt.Errorf("store: scan location partition: %w", serr)
		}
		out = append(out, p)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate location partitions: %w", rerr)
	}
	return out, nil
}

const countDefaultPartitionSQL = `SELECT count(*) FROM location_default`

// LocationDefaultRows counts rows stranded in the default partition.
//
// This number should be zero, or close to it and static. It is the platform's
// early warning that partition maintenance has fallen behind: rows only reach
// the default when no partition covers their timestamp, and every row that
// lands there is a row that must later be moved out under an ACCESS EXCLUSIVE
// lock before the missing partition can be created. A number that grows is a
// scheduled outage nobody has scheduled yet.
//
// The count is a scan of the default partition. That is affordable precisely
// because it is supposed to be empty, and it is worth knowing when it is not.
func (s *Store) LocationDefaultRows(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.QueryRow(ctx, countDefaultPartitionSQL).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count default partition rows: %w", err)
	}
	return n, nil
}
