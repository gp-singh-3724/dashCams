//go:build integration

// Package store's integration tests.
//
// These are the assertions that cannot be made against a fake, because they
// are assertions about Postgres: that the migrations apply, that the location
// table really partitions, that the append-only triggers really refuse an
// UPDATE, and that a geography column really round-trips a coordinate.
//
// They are behind the `integration` build tag and skip unless
// PLATFORM_TEST_DSN names a PostGIS-enabled database, so a developer without
// Docker gets a green suite rather than a wall of failures about a database
// they were never told they needed:
//
//	go test -tags integration ./internal/store/...
//	PLATFORM_TEST_DSN=postgres://platform:platform@localhost:5432/platform \
//	    go test -tags integration ./internal/store/...
//
// Each run works inside its own schema and drops it afterwards, so runs are
// isolated from each other and from whatever else is in the database.
package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dashcams/platform/jt-gateway/migrations"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// dsnEnv names the environment variable holding the test database DSN.
const dsnEnv = "PLATFORM_TEST_DSN"

// liveSchema opens a pool inside a throwaway schema and leaves it empty.
//
// It is separate from [liveDB] because one test has to stand up a database at
// an older schema version — the crossover from monthly to daily location
// partitions can only be exercised against a database that really has the
// monthly ones.
func liveSchema(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s is not set; skipping the live-database tests", dsnEnv)
	}

	ctx := context.Background()
	schema := fmt.Sprintf("store_it_%d", time.Now().UnixNano())

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		admin.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, derr := admin.Exec(ctx, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); derr != nil {
			t.Logf("drop schema %s: %v", schema, derr)
		}
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	// PostGIS lives in public, so it stays on the path behind the test schema.
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open scoped pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// liveDB opens a pool inside a throwaway schema and migrates it to head.
func liveDB(t *testing.T) (*pgxpool.Pool, *Store) {
	t.Helper()
	pool := liveSchema(t)

	if _, err := NewMigrator(pool, migrations.FS, nil, quietLogger()).Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	st, err := New(Config{
		DB:     pool,
		NodeID: "it-node",
		Clock:  clock.NewFake(epoch),
		Logger: quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return pool, st
}

func TestIntegrationMigrationsAreIdempotent(t *testing.T) {
	pool, _ := liveDB(t)
	ctx := context.Background()

	m := NewMigrator(pool, migrations.FS, nil, quietLogger())
	again, err := m.Migrate(ctx)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if len(again) != 0 {
		t.Errorf("re-applied %d migrations against an up-to-date database", len(again))
	}
	pending, err := m.Pending(ctx)
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 0 {
		t.Errorf("pending = %v, want none", pending)
	}
}

func TestIntegrationLocationPartitioning(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	names, err := st.EnsureLocationDays(ctx, epoch, 3)
	if err != nil {
		t.Fatalf("EnsureLocationDays: %v", err)
	}
	if len(names) != 3 || names[0] != "location_20260301" {
		t.Fatalf("partitions = %v", names)
	}
	// Idempotent: the maintenance job runs on a schedule and must not fail on
	// a day that already exists.
	if _, err = st.EnsureLocationDays(ctx, epoch, 3); err != nil {
		t.Fatalf("second EnsureLocationDays: %v", err)
	}

	if err = st.UpsertDevice(ctx, Device{IMEI: testIMEI, State: "authenticated"}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	rows := []LocationRow{
		LocationFromEvent(DefaultTenantID, positionEvent(1)),
		LocationFromEvent(DefaultTenantID, positionEvent(2)),
	}
	n, err := st.InsertLocations(ctx, rows)
	if err != nil {
		t.Fatalf("InsertLocations: %v", err)
	}
	if n != 2 {
		t.Errorf("inserted %d rows, want 2", n)
	}

	// A retransmitted report must land on the same row rather than doubling
	// the track. This is the property that CopyFrom could not give us.
	if n, err = st.InsertLocations(ctx, rows); err != nil {
		t.Fatalf("re-insert: %v", err)
	}
	if n != 0 {
		t.Errorf("a duplicate report inserted %d rows, want 0", n)
	}

	// The row must have landed in the day's partition, not the default one.
	var inPartition int
	if err = pool.QueryRow(ctx,
		`SELECT count(*) FROM location_20260301`).Scan(&inPartition); err != nil {
		t.Fatalf("count partition rows: %v", err)
	}
	if inPartition != 2 {
		t.Errorf("partition holds %d rows, want 2", inPartition)
	}
	var inDefault int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM location_default`).Scan(&inDefault); err != nil {
		t.Fatalf("count default rows: %v", err)
	}
	if inDefault != 0 {
		t.Errorf("default partition holds %d rows; partitions are not being created ahead of need", inDefault)
	}

	track, err := st.Track(ctx, testIMEI, epoch.Add(-time.Hour), epoch.Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Track: %v", err)
	}
	if len(track) != 2 {
		t.Fatalf("track has %d points, want 2", len(track))
	}
	// The geography column must give back what went in, in the right order.
	if diff := track[0].Latitude - 28.6139; diff > 1e-6 || diff < -1e-6 {
		t.Errorf("latitude round-tripped as %v", track[0].Latitude)
	}
	if diff := track[0].Longitude - 77.2090; diff > 1e-6 || diff < -1e-6 {
		t.Errorf("longitude round-tripped as %v", track[0].Longitude)
	}
}

func TestIntegrationCredentialRoundTrip(t *testing.T) {
	_, st := liveDB(t)
	creds := NewCredentialStore(st)
	ctx := context.Background()

	if err := creds.Issue(ctx, string(testIMEI), "first-code"); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := creds.Verify(ctx, string(testIMEI), "first-code"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := creds.Verify(ctx, "00000"+string(testIMEI), "first-code"); err != nil {
		t.Errorf("Verify with the 2019 padded terminal id: %v", err)
	}
	if err := creds.Verify(ctx, string(testIMEI), "wrong"); !errors.Is(err, ErrBadCredential) {
		t.Errorf("Verify(wrong) = %v, want ErrBadCredential", err)
	}

	// Rotation must archive rather than destroy.
	if err := creds.Issue(ctx, string(testIMEI), "second-code"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	history, err := creds.CredentialHistory(ctx, string(testIMEI), 10)
	if err != nil {
		t.Fatalf("CredentialHistory: %v", err)
	}
	if len(history) != 1 || history[0].AuthCode != "first-code" {
		t.Fatalf("history = %+v, want the superseded first code", history)
	}
	if err = creds.Verify(ctx, string(testIMEI), "second-code"); err != nil {
		t.Errorf("Verify after rotation: %v", err)
	}

	if err = creds.Revoke(ctx, string(testIMEI), "logout"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err = creds.Verify(ctx, string(testIMEI), "second-code"); !errors.Is(err, ErrNoCredential) {
		t.Errorf("Verify after revoke = %v, want ErrNoCredential", err)
	}
}

func TestIntegrationAuditChainAndImmutability(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	for i := range 4 {
		if _, err := st.AppendAudit(ctx, AuditEntry{
			Actor:   "operator",
			Action:  "command.dispatch",
			Subject: string(testIMEI),
			Detail:  map[string]any{"n": i},
		}); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}

	n, err := st.VerifyAudit(ctx, 2)
	if err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
	if n != 4 {
		t.Errorf("verified %d rows, want 4", n)
	}

	// The database refuses the edit outright, before the hash chain even gets
	// a chance to make it detectable.
	_, err = pool.Exec(ctx, `UPDATE audit_log SET action = 'nothing happened' WHERE seq = 2`)
	if err == nil {
		t.Fatal("audit_log accepted an UPDATE")
	}
	if !strings.Contains(err.Error(), "append-only") {
		t.Errorf("unexpected refusal: %v", err)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM audit_log WHERE seq = 2`); err == nil {
		t.Fatal("audit_log accepted a DELETE")
	}
}

func TestIntegrationConsentIsAppendOnly(t *testing.T) {
	pool, st := liveDB(t)
	ctx := context.Background()

	rec := ConsentRecord{
		SubjectType: "driver",
		SubjectID:   "driver-7",
		Purpose:     "cabin_recording",
		Granted:     true,
		RecordedBy:  "fleet-admin",
		Evidence:    map[string]any{"notice_version": "v3"},
	}
	if _, err := st.AppendConsent(ctx, rec); err != nil {
		t.Fatalf("AppendConsent: %v", err)
	}
	granted, _, err := st.ConsentState(ctx, "driver", "driver-7", "cabin_recording")
	if err != nil || !granted {
		t.Fatalf("ConsentState = %v, %v", granted, err)
	}

	// Withdrawal is a later record, never a mutation.
	rec.Granted = false
	rec.RecordedAt = epoch.Add(time.Hour)
	if _, err = st.AppendConsent(ctx, rec); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if granted, _, err = st.ConsentState(ctx, "driver", "driver-7", "cabin_recording"); err != nil || granted {
		t.Errorf("ConsentState after withdrawal = %v, %v; want false", granted, err)
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM consent_record`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 2 {
		t.Errorf("consent_record holds %d rows, want both the grant and the withdrawal", count)
	}
	if _, err = pool.Exec(ctx, `UPDATE consent_record SET granted = true`); err == nil {
		t.Error("consent_record accepted an UPDATE")
	}
}

func TestIntegrationFindingUpsertCounts(t *testing.T) {
	_, st := liveDB(t)
	ctx := context.Background()

	for _, count := range []int64{3, 7} {
		if _, err := st.UpsertFindings(ctx, []FindingRow{{
			IMEI:      string(testIMEI),
			SessionID: "s1",
			Kind:      "unknown_tlv",
			Key:       "tlv:0xE7",
			Detail:    "4 bytes",
			FirstSeen: epoch,
			LastSeen:  epoch,
			Count:     count,
		}}); err != nil {
			t.Fatalf("UpsertFindings: %v", err)
		}
	}

	got, err := st.TopFindings(ctx, "", 10)
	if err != nil {
		t.Fatalf("TopFindings: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("stored %d finding rows, want 1 aggregated row", len(got))
	}
	if got[0].Count != 10 {
		t.Errorf("count = %d, want 10", got[0].Count)
	}
}

func TestIntegrationEventSinkEndToEnd(t *testing.T) {
	_, st := liveDB(t)
	ctx := context.Background()

	if _, err := st.EnsureLocationDays(ctx, epoch, 2); err != nil {
		t.Fatalf("EnsureLocationDays: %v", err)
	}

	sink, err := NewEventSink(EventSinkConfig{
		Store:         st,
		Clock:         clock.NewFake(epoch),
		Logger:        quietLogger(),
		QueueDepth:    128,
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewEventSink: %v", err)
	}

	for i := range 10 {
		ev := positionEvent(uint16(i))
		if i == 0 {
			ev.Alarms = []canonical.Alarm{{
				Kind:     canonical.AlarmKindCollision,
				Severity: canonical.SeverityCritical,
				Source:   canonical.AlarmSourceStatusWord,
				Active:   true,
				Raw:      canonical.RawAlarm{Word: 0x80, Bit: 7},
			}}
		}
		if perr := sink.Publish(ctx, ev); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}
	// Shutdown must flush, not discard.
	if err = sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	track, err := st.Track(ctx, testIMEI, epoch.Add(-time.Hour), epoch.Add(time.Hour), 100)
	if err != nil {
		t.Fatalf("Track: %v", err)
	}
	if len(track) != 10 {
		t.Errorf("stored %d positions, want 10", len(track))
	}
	alarms, err := st.OpenAlarms(ctx, testIMEI, 10)
	if err != nil {
		t.Fatalf("OpenAlarms: %v", err)
	}
	if len(alarms) != 1 || alarms[0].Kind != "collision" {
		t.Errorf("alarms = %+v", alarms)
	}
	// The device row was created by the fold, not by an explicit upsert.
	dev, err := st.Device(ctx, testIMEI)
	if err != nil {
		t.Fatalf("Device: %v", err)
	}
	if dev.LastSeen.IsZero() {
		t.Error("device last_seen was not advanced by the flush")
	}
}

func TestIntegrationSessionLifecycle(t *testing.T) {
	_, st := liveDB(t)
	ctx := context.Background()

	if err := st.RecordSession(ctx, SessionRecord{
		ID:         "sess-1",
		RemoteAddr: "10.1.2.3:5000",
		StartedAt:  epoch,
	}); err != nil {
		t.Fatalf("RecordSession: %v", err)
	}
	// Authentication fills in the identity on the row that already exists.
	if err := st.RecordSession(ctx, SessionRecord{
		ID:             "sess-1",
		IMEI:           testIMEI,
		ProfileVersion: "3",
		StartedAt:      epoch,
	}); err != nil {
		t.Fatalf("RecordSession(update): %v", err)
	}
	if err := st.EndSession(ctx, "sess-1", epoch.Add(time.Minute), "idle timeout"); err != nil {
		t.Fatalf("EndSession: %v", err)
	}
	// A second close must not overwrite the first, truthful reason.
	if err := st.EndSession(ctx, "sess-1", epoch.Add(2*time.Minute), "connection reset"); err != nil {
		t.Fatalf("second EndSession: %v", err)
	}

	sessions, err := st.Sessions(ctx, testIMEI, 10)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("got %d sessions, want 1", len(sessions))
	}
	if sessions[0].CloseReason != "idle timeout" {
		t.Errorf("close reason = %q, want the first one recorded", sessions[0].CloseReason)
	}
	if sessions[0].ProfileVersion != "3" {
		t.Errorf("profile version = %q, want 3", sessions[0].ProfileVersion)
	}
}
