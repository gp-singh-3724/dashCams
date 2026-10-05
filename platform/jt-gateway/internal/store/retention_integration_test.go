//go:build integration

package store

import (
	"context"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dashcams/platform/jt-gateway/migrations"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// The assertions here cannot be made against a fake, because they are
// assertions about Postgres: that a partition really is dropped, that a row
// stranded in the default partition really is moved back out, and that the
// indexes migration 0003 removes really are gone.

func TestIntegrationRetentionDropsLocationPartitions(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	// A day well before the seeded window, so this test cannot interact with
	// the partitions migration 0003 creates around the real current date.
	old := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	names, err := st.EnsureLocationDays(ctx, old, 2)
	if err != nil {
		t.Fatalf("EnsureLocationDays: %v", err)
	}
	if names[0] != "location_20250601" {
		t.Fatalf("partitions = %v", names)
	}

	if err = st.UpsertDevice(ctx, Device{IMEI: testIMEI, State: StateAuthenticated}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	row := LocationRow{
		EventID:    DeriveEventID(DefaultTenantID, testIMEI, 1, old.Add(time.Hour), 1),
		IMEI:       testIMEI,
		TS:         old.Add(time.Hour),
		ReceivedAt: old.Add(time.Hour),
		HasFix:     true,
		Latitude:   28.6,
		Longitude:  77.2,
	}
	if _, err = st.InsertLocations(ctx, []LocationRow{row}); err != nil {
		t.Fatalf("InsertLocations: %v", err)
	}

	// The cutoff falls between the two partitions: the first is entirely
	// behind it and goes, the second is not and stays. A partition straddling
	// the cutoff must survive, because the alternative is a DELETE.
	dropped, err := st.DropLocationPartitionsBefore(ctx, old.AddDate(0, 0, 1))
	if err != nil {
		t.Fatalf("DropLocationPartitionsBefore: %v", err)
	}
	if len(dropped) != 1 || dropped[0] != "location_20250601" {
		t.Fatalf("dropped = %v, want just location_20250601", dropped)
	}

	var exists bool
	if err = pool.QueryRow(ctx,
		`SELECT to_regclass('location_20250601') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatalf("check partition: %v", err)
	}
	if exists {
		t.Error("location_20250601 still exists after being dropped")
	}
	if err = pool.QueryRow(ctx,
		`SELECT to_regclass('location_20250602') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatalf("check partition: %v", err)
	}
	if !exists {
		t.Error("location_20250602 was dropped despite straddling the cutoff")
	}

	// And the rows are gone with it, which is the whole point.
	var n int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM location`).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if n != 0 {
		t.Errorf("location holds %d rows after its only partition was dropped", n)
	}
}

func TestIntegrationEnsurePartitionDrainsTheDefault(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	// A device with a broken clock. There is no partition for 2031, so the row
	// lands in the default — which is exactly the state that used to make the
	// partition uncreatable ever after.
	skewed := time.Date(2031, 4, 7, 6, 0, 0, 0, time.UTC)
	if err := st.UpsertDevice(ctx, Device{IMEI: testIMEI, State: StateAuthenticated}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	if _, err := st.InsertLocations(ctx, []LocationRow{{
		EventID:    DeriveEventID(DefaultTenantID, testIMEI, 1, skewed, 9),
		IMEI:       testIMEI,
		TS:         skewed,
		ReceivedAt: skewed,
	}}); err != nil {
		t.Fatalf("InsertLocations: %v", err)
	}

	stranded, err := st.LocationDefaultRows(ctx)
	if err != nil {
		t.Fatalf("LocationDefaultRows: %v", err)
	}
	if stranded != 1 {
		t.Fatalf("default partition holds %d rows, want the one with the broken clock", stranded)
	}

	names, err := st.EnsureLocationDays(ctx, skewed, 1)
	if err != nil {
		t.Fatalf("EnsureLocationDays over a populated default: %v", err)
	}
	if names[0] != "location_20310407" {
		t.Fatalf("partitions = %v", names)
	}

	if stranded, err = st.LocationDefaultRows(ctx); err != nil {
		t.Fatalf("LocationDefaultRows: %v", err)
	}
	if stranded != 0 {
		t.Errorf("default still holds %d rows after the drain", stranded)
	}
	var moved int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM location_20310407`).Scan(&moved); err != nil {
		t.Fatalf("count drained rows: %v", err)
	}
	if moved != 1 {
		t.Errorf("drained partition holds %d rows, want 1", moved)
	}
}

func TestIntegrationRetentionPrunesRowTables(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	old := epoch.AddDate(0, 0, -400)
	recent := epoch.AddDate(0, 0, -1)

	if _, err := pool.Exec(ctx, `
INSERT INTO alarm (event_id, tenant_id, imei, ts, kind, raw_bit)
VALUES (gen_random_uuid(), 'default', $1, $2, 'collision', 1),
       (gen_random_uuid(), 'default', $1, $3, 'collision', 2)`,
		string(testIMEI), old, recent); err != nil {
		t.Fatalf("seed alarms: %v", err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO session (id, tenant_id, imei, started_at, ended_at)
VALUES ('old', 'default', $1, $2, $2), ('recent', 'default', $1, $3, NULL)`,
		string(testIMEI), old, recent); err != nil {
		t.Fatalf("seed sessions: %v", err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO protocol_finding (tenant_id, imei, kind, "key", first_seen, last_seen)
VALUES ('default', $1, 'unknown_tlv', 'tlv:0xE7', $2, $2),
       ('default', $1, 'unknown_tlv', 'tlv:0xE8', $2, $3)`,
		string(testIMEI), old, recent); err != nil {
		t.Fatalf("seed findings: %v", err)
	}

	rep, err := st.ApplyRetention(ctx, DefaultRetentionPolicy())
	if err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if rep.AlarmsDeleted != 1 || rep.SessionsDeleted != 1 || rep.FindingsDeleted != 1 {
		t.Errorf("pruned %d alarms, %d sessions, %d findings; want one each",
			rep.AlarmsDeleted, rep.SessionsDeleted, rep.FindingsDeleted)
	}

	for _, tc := range []struct{ table, query string }{
		{"alarm", `SELECT count(*) FROM alarm`},
		{"session", `SELECT count(*) FROM session`},
		{"protocol_finding", `SELECT count(*) FROM protocol_finding`},
	} {
		var n int
		if err = pool.QueryRow(ctx, tc.query).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", tc.table, err)
		}
		if n != 1 {
			t.Errorf("%s holds %d rows, want the one inside the window", tc.table, n)
		}
	}

	// A finding last seen recently survives even though it was first seen a
	// year ago: a deviation still arriving is the most important row here.
	var key string
	if err = pool.QueryRow(ctx, `SELECT "key" FROM protocol_finding`).Scan(&key); err != nil {
		t.Fatalf("read surviving finding: %v", err)
	}
	if key != "tlv:0xE8" {
		t.Errorf("surviving finding is %s, want the one last seen inside the window", key)
	}
}

func TestIntegrationMaintainerCycle(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	m, err := NewMaintainer(MaintenanceConfig{
		Store:    st,
		Runway:   5,
		Backfill: 2,
		Clock:    clock.NewFake(epoch),
		Logger:   quietLogger(),
	})
	if err != nil {
		t.Fatalf("NewMaintainer: %v", err)
	}

	rep, err := m.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(rep.Ensured) != 8 {
		t.Errorf("ensured %d partitions, want 8", len(rep.Ensured))
	}
	if rep.DefaultRows != 0 {
		t.Errorf("default partition holds %d rows on a fresh database", rep.DefaultRows)
	}

	// Running twice must be a no-op, because it runs every six hours forever.
	if _, err = m.RunOnce(ctx); err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}

	var n int
	if err = pool.QueryRow(ctx,
		`SELECT count(*) FROM location_partition_bounds() WHERE lower_bound >= $1 AND upper_bound <= $2`,
		time.Date(2026, 2, 27, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 7, 0, 0, 0, 0, time.UTC)).Scan(&n); err != nil {
		t.Fatalf("count partitions: %v", err)
	}
	if n != 8 {
		t.Errorf("window holds %d partitions, want 8", n)
	}
}

func TestIntegrationLocationCarriesOnlyTheIndexesItUses(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	if _, err := st.EnsureLocationDays(ctx, epoch, 1); err != nil {
		t.Fatalf("EnsureLocationDays: %v", err)
	}

	rows, err := pool.Query(ctx, `
SELECT i.relname
FROM pg_class t
JOIN pg_index x ON x.indrelid = t.oid
JOIN pg_class i ON i.oid = x.indexrelid
WHERE t.relname = 'location_20260301'
ORDER BY i.relname`)
	if err != nil {
		t.Fatalf("read indexes: %v", err)
	}
	defer rows.Close()

	var got []string
	for rows.Next() {
		var name string
		if serr := rows.Scan(&name); serr != nil {
			t.Fatalf("scan index name: %v", serr)
		}
		got = append(got, name)
	}
	if rerr := rows.Err(); rerr != nil {
		t.Fatalf("iterate indexes: %v", rerr)
	}

	// Three, not five. The GiST index on geom (88.9 B/row) and the index
	// leading on the constant tenant_id (56.5 B/row) served no query this
	// platform issues and cost 31% of the table. A test rather than a comment,
	// because the cheapest way to lose that saving is a later migration adding
	// an index nobody measured.
	want := []string{
		"location_20260301_imei_ts_idx",
		"location_20260301_pkey",
		"location_20260301_ts_idx",
	}
	if len(got) != len(want) {
		t.Fatalf("location partition carries %d indexes: %v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d = %s, want %s", i, got[i], want[i])
		}
	}
}

// TestIntegrationCrossoverFromMonthlyPartitions applies 0003 on top of a
// database that is really at 0001+0002 and really has monthly partitions
// holding rows.
//
// This is the upgrade every existing deployment performs, and the two things
// that must both be true afterwards are in tension: the monthly partition
// holding rows has to survive untouched (rewriting it would mean an outage
// proportional to a month of ingest), while every empty monthly partition has
// to be replaced by daily ones (or retention could never drop anything at a
// grain that fits on the disk).
func TestIntegrationCrossoverFromMonthlyPartitions(t *testing.T) {
	pool := liveSchema(t)
	ctx := context.Background()

	// Stand the database up at the old version, with only 0001 and 0002.
	all, err := LoadMigrations(migrations.FS)
	if err != nil {
		t.Fatalf("LoadMigrations: %v", err)
	}
	old := fstest.MapFS{}
	for _, m := range all {
		if m.Version <= 2 {
			old[m.Filename()] = &fstest.MapFile{Data: []byte(m.SQL)}
		}
	}
	applied, err := NewMigrator(pool, old, nil, quietLogger()).Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate to 0002: %v", err)
	}
	if len(applied) != 2 {
		t.Fatalf("applied %d migrations, want 0001 and 0002", len(applied))
	}

	// A month that is being written to, and the name Postgres gave it.
	var month string
	if err = pool.QueryRow(ctx,
		`SELECT to_char(date_trunc('month', now()), 'YYYYMM')`).Scan(&month); err != nil {
		t.Fatalf("read current month: %v", err)
	}
	current := "location_" + month
	if _, err = pool.Exec(ctx, `
INSERT INTO device (imei, tenant_id, first_seen, last_seen)
VALUES ($1, 'default', now(), now())`, string(testIMEI)); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	if _, err = pool.Exec(ctx, `
INSERT INTO location (event_id, tenant_id, imei, ts, received_at)
VALUES (gen_random_uuid(), 'default', $1, now(), now())`, string(testIMEI)); err != nil {
		t.Fatalf("seed location row: %v", err)
	}

	var before int
	if err = pool.QueryRow(ctx,
		`SELECT count(*) FROM pg_inherits WHERE inhparent = to_regclass('location')`).Scan(&before); err != nil {
		t.Fatalf("count partitions: %v", err)
	}
	if before != 14 {
		t.Fatalf("0002 left %d partitions, want thirteen months and the default", before)
	}

	// Now upgrade.
	applied, err = NewMigrator(pool, migrations.FS, nil, quietLogger()).Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate to head over an existing database: %v", err)
	}
	if len(applied) != 1 || applied[0].Version != 3 {
		t.Fatalf("applied %v, want only 0003", applied)
	}

	// The populated month survives, with its row.
	var rows int
	if err = pool.QueryRow(ctx,
		`SELECT count(*) FROM `+pgx.Identifier{current}.Sanitize()).Scan(&rows); err != nil {
		t.Fatalf("the populated monthly partition was dropped: %v", err)
	}
	if rows != 1 {
		t.Errorf("populated monthly partition holds %d rows, want 1", rows)
	}

	// Every empty month is gone.
	var months int
	if err = pool.QueryRow(ctx, `
SELECT count(*) FROM location_partition_bounds()
WHERE upper_bound - lower_bound > interval '1 day'`).Scan(&months); err != nil {
		t.Fatalf("count monthly partitions: %v", err)
	}
	if months != 1 {
		t.Errorf("%d monthly partitions survived, want only the populated one", months)
	}

	// And daily partitions now cover the runway.
	var days int
	if err = pool.QueryRow(ctx, `
SELECT count(*) FROM location_partition_bounds()
WHERE upper_bound - lower_bound = interval '1 day'`).Scan(&days); err != nil {
		t.Fatalf("count daily partitions: %v", err)
	}
	if days == 0 {
		t.Error("0003 created no daily partitions")
	}

	// The default partition is still there. It is the safety net for a device
	// reporting the year 2035 and must never be dropped by the crossover.
	var hasDefault bool
	if err = pool.QueryRow(ctx,
		`SELECT to_regclass('location_default') IS NOT NULL`).Scan(&hasDefault); err != nil {
		t.Fatalf("check default partition: %v", err)
	}
	if !hasDefault {
		t.Error("the crossover dropped location_default")
	}
}
