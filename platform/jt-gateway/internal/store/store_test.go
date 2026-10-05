package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

func TestNewRejectsNilDB(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("New(nil DB) = %v, want ErrInvalidArgument", err)
	}
}

func TestNewDefaultsTheTenant(t *testing.T) {
	st, _ := newTestStore(t, newFakeDB())
	if st.TenantID() != DefaultTenantID {
		t.Errorf("TenantID = %q, want %q", st.TenantID(), DefaultTenantID)
	}
	if st.NodeID() != "node-1" {
		t.Errorf("NodeID = %q", st.NodeID())
	}
	if st.DB() == nil {
		t.Error("DB() returned nil")
	}
}

func TestUpsertDeviceStampsTenantAndDefaults(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)

	if err := st.UpsertDevice(testContext(t), Device{IMEI: testIMEI}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	calls := db.execsMatching("INSERT INTO device")
	if len(calls) != 1 {
		t.Fatalf("issued %d device upserts, want 1", len(calls))
	}
	args := calls[0].Args
	if args[0] != string(testIMEI) {
		t.Errorf("imei arg = %v", args[0])
	}
	// Every write carries the tenant. This is the seam that makes tenant
	// isolation a policy change later rather than a migration across the
	// whole database.
	if args[1] != string(DefaultTenantID) {
		t.Errorf("tenant arg = %v, want %q", args[1], DefaultTenantID)
	}
	if args[2] != canonical.VariantUnspecified.String() {
		t.Errorf("variant arg = %v", args[2])
	}
	// An unreported ICCID is NULL rather than "", so "not reported" and
	// "reported empty" stay distinguishable.
	if args[5] != nil {
		t.Errorf("iccid arg = %v, want nil", args[5])
	}
	// first_seen defaults to last_seen, which defaults to the injected clock.
	if args[8] != epoch || args[9] != epoch {
		t.Errorf("first/last seen = %v, %v, want the clock's %v", args[8], args[9], epoch)
	}
}

func TestUpsertDeviceRejectsBadIMEI(t *testing.T) {
	st, _ := newTestStore(t, newFakeDB())
	for _, imei := range []canonical.DeviceID{"", "123", "86012345678901X"} {
		if err := st.UpsertDevice(testContext(t), Device{IMEI: imei}); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("UpsertDevice(%q) = %v, want ErrInvalidArgument", imei, err)
		}
	}
}

func TestSessionLifecycle(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	if err := st.RecordSession(ctx, SessionRecord{
		ID:         "sess-1",
		RemoteAddr: "10.1.2.3:5000",
	}); err != nil {
		t.Fatalf("RecordSession: %v", err)
	}
	calls := db.execsMatching("INSERT INTO session")
	if len(calls) != 1 {
		t.Fatalf("issued %d session inserts", len(calls))
	}
	// The node id falls back to the store's, so a row can always be traced to
	// the gateway instance holding the socket.
	if calls[0].Args[3] != "node-1" {
		t.Errorf("node id = %v, want node-1", calls[0].Args[3])
	}
	// A session exists before any identity is trusted, so the IMEI is empty
	// rather than the row being withheld.
	if calls[0].Args[2] != "" {
		t.Errorf("imei = %v, want empty on an unauthenticated session", calls[0].Args[2])
	}

	if err := st.EndSession(ctx, "sess-1", time.Time{}, "idle timeout"); err != nil {
		t.Fatalf("EndSession: %v", err)
	}
	ends := db.execsMatching("UPDATE session")
	if len(ends) != 1 || ends[0].Args[2] != "idle timeout" {
		t.Fatalf("EndSession wrote %v", ends)
	}
	if ends[0].Args[1] != epoch {
		t.Errorf("ended_at = %v, want the injected clock's %v", ends[0].Args[1], epoch)
	}

	if err := st.RecordSession(ctx, SessionRecord{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("RecordSession with no id = %v, want ErrInvalidArgument", err)
	}
	if err := st.EndSession(ctx, "", time.Time{}, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("EndSession with no id = %v, want ErrInvalidArgument", err)
	}
}

func TestInsertLocationsPipelinesOneBatch(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)

	rows := make([]LocationRow, 0, 3)
	for i := range 3 {
		rows = append(rows, LocationFromEvent(DefaultTenantID, positionEvent(uint16(i))))
	}
	rows[0].Extras = map[string]string{"odometer": "0102"}

	n, err := st.InsertLocations(testContext(t), rows)
	if err != nil {
		t.Fatalf("InsertLocations: %v", err)
	}
	if n != 3 {
		t.Errorf("inserted = %d, want 3", n)
	}
	// One batch, not three round trips: at 10k events a second the difference
	// between these two is the difference between working and not.
	batches := db.batchesMatching("INSERT INTO location")
	if len(batches) != 1 || len(batches[0]) != 3 {
		t.Fatalf("issued %v, want one batch of three", batches)
	}
	if !strings.Contains(batches[0][0].SQL, "ON CONFLICT (event_id, ts) DO NOTHING") {
		t.Error("location insert is not duplicate-tolerant; one retransmission would abort a flush")
	}
	if !strings.Contains(batches[0][0].SQL, "ST_SetSRID(ST_MakePoint") {
		t.Error("location insert does not build a geography point")
	}
	// Longitude before latitude: ST_MakePoint takes x then y, and getting this
	// backwards puts the entire fleet in the wrong hemisphere.
	if batches[0][0].Args[7] != 77.2090 || batches[0][0].Args[8] != 28.6139 {
		t.Errorf("point args = %v, %v; want longitude then latitude",
			batches[0][0].Args[7], batches[0][0].Args[8])
	}
	if got, ok := batches[0][0].Args[15].(string); !ok || !strings.Contains(got, "odometer") {
		t.Errorf("extras arg = %v, want a json object", batches[0][0].Args[15])
	}
	// An empty extras map is NULL, not "{}".
	if batches[0][1].Args[15] != nil {
		t.Errorf("empty extras = %v, want nil", batches[0][1].Args[15])
	}

	if n, err = st.InsertLocations(testContext(t), nil); err != nil || n != 0 {
		t.Errorf("InsertLocations(nil) = %d, %v", n, err)
	}
}

func TestInsertLocationsReportsBatchFailures(t *testing.T) {
	db := newFakeDB()
	boom := errors.New("out of disk space")
	db.BatchExecFn = func(i int, _ call) (pgconn.CommandTag, error) {
		if i == 1 {
			return pgconn.CommandTag{}, boom
		}
		return okTag(), nil
	}
	st, _ := newTestStore(t, db)

	rows := []LocationRow{{IMEI: testIMEI, TS: epoch}, {IMEI: testIMEI, TS: epoch}}
	if _, err := st.InsertLocations(testContext(t), rows); !errors.Is(err, boom) {
		t.Errorf("InsertLocations = %v, want the driver failure wrapped", err)
	}

	// A failure surfacing only from Close must not be swallowed either.
	db2 := newFakeDB()
	db2.BatchCloseErr = boom
	st2, _ := newTestStore(t, db2)
	if _, err := st2.InsertLocations(testContext(t), rows); !errors.Is(err, boom) {
		t.Errorf("InsertLocations with a failing Close = %v, want the failure", err)
	}
}

func TestInsertAlarms(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)

	rows := []AlarmRow{
		{EventID: "e1", IMEI: testIMEI, TS: epoch, Kind: "collision", RawBit: 7, Active: true},
		{EventID: "e1", IMEI: testIMEI, TS: epoch, Kind: "sos", RawBit: 0, Active: true},
	}
	n, err := st.InsertAlarms(testContext(t), rows)
	if err != nil {
		t.Fatalf("InsertAlarms: %v", err)
	}
	if n != 2 {
		t.Errorf("inserted = %d, want 2", n)
	}
	batches := db.batchesMatching("INSERT INTO alarm")
	if len(batches) != 1 {
		t.Fatalf("issued %d batches, want 1", len(batches))
	}
	// Level-triggered alarm bits repeat on every report; without the conflict
	// clause one sustained condition becomes thousands of incident rows.
	if !strings.Contains(batches[0][0].SQL, "ON CONFLICT (event_id, kind, raw_bit) DO NOTHING") {
		t.Error("alarm insert does not deduplicate a repeating alarm bit")
	}
	if n, err = st.InsertAlarms(testContext(t), nil); err != nil || n != 0 {
		t.Errorf("InsertAlarms(nil) = %d, %v", n, err)
	}
}

func TestAcknowledgeAlarm(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	if err := st.AcknowledgeAlarm(ctx, "e1", "collision", "operator", time.Time{}); err != nil {
		t.Fatalf("AcknowledgeAlarm: %v", err)
	}
	calls := db.execsMatching("UPDATE alarm")
	if len(calls) != 1 || calls[0].Args[3] != "operator" {
		t.Fatalf("AcknowledgeAlarm wrote %v", calls)
	}

	db.ExecFn = func(string, []any) (pgconn.CommandTag, error) { return noRowTag(), nil }
	if err := st.AcknowledgeAlarm(ctx, "e1", "collision", "operator", epoch); !errors.Is(err, ErrNotFound) {
		t.Errorf("acknowledging an already-handled alarm = %v, want ErrNotFound", err)
	}
	if err := st.AcknowledgeAlarm(ctx, "", "", "", epoch); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("AcknowledgeAlarm with no key = %v, want ErrInvalidArgument", err)
	}
}

func TestUpsertFindingDefaultsAndValidates(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	if err := st.UpsertFinding(ctx, FindingRow{Key: "tlv:0xE7", Kind: "unknown_tlv"}); err != nil {
		t.Fatalf("UpsertFinding: %v", err)
	}
	batches := db.batchesMatching("INSERT INTO protocol_finding")
	if len(batches) != 1 {
		t.Fatalf("issued %d batches", len(batches))
	}
	args := batches[0][0].Args
	if args[8] != int64(1) {
		t.Errorf("count = %v, want a default of 1", args[8])
	}
	if args[6] != epoch || args[7] != epoch {
		t.Errorf("first/last seen = %v, %v, want the injected clock", args[6], args[7])
	}
	// The count adds rather than replaces, which is what makes one row stand
	// for ten thousand occurrences.
	if !strings.Contains(batches[0][0].SQL, `"count"    = protocol_finding."count" + EXCLUDED."count"`) {
		t.Error("finding upsert replaces the count instead of incrementing it")
	}

	if _, err := st.UpsertFindings(ctx, []FindingRow{{Kind: "x"}}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("UpsertFindings with no key = %v, want ErrInvalidArgument", err)
	}
	if n, err := st.UpsertFindings(ctx, nil); err != nil || n != 0 {
		t.Errorf("UpsertFindings(nil) = %d, %v", n, err)
	}
}

func TestTouchDevicesSkipsInvalidIdentities(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	err := st.TouchDevices(ctx, map[canonical.DeviceID]DeviceSeen{
		testIMEI:          {LastSeen: epoch, State: "authenticated"},
		"not-imei":        {LastSeen: epoch},
		"860000000000001": {}, // valid identity, no timestamp
	})
	if err != nil {
		t.Fatalf("TouchDevices: %v", err)
	}
	if n := db.batchRowsMatching("INSERT INTO device"); n != 1 {
		t.Errorf("touched %d devices, want 1", n)
	}
	if err = st.TouchDevices(ctx, nil); err != nil {
		t.Errorf("TouchDevices(nil): %v", err)
	}
	// A map with nothing writable must not open a batch at all.
	if err = st.TouchDevices(ctx, map[canonical.DeviceID]DeviceSeen{"bad": {}}); err != nil {
		t.Errorf("TouchDevices with no valid entries: %v", err)
	}
	if n := db.batchRowsMatching("INSERT INTO device"); n != 1 {
		t.Errorf("touched %d devices in total, want 1", n)
	}
}

func TestPoolConfigDefaults(t *testing.T) {
	if _, err := OpenPool(testContext(t), PoolConfig{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("OpenPool with no DSN = %v, want ErrInvalidArgument", err)
	}
	if _, err := OpenPool(testContext(t), PoolConfig{DSN: "://nonsense"}); err == nil {
		t.Error("OpenPool accepted an unparseable DSN")
	}
	if got := orDefaultInt32(0, DefaultMaxConns); got != DefaultMaxConns {
		t.Errorf("orDefaultInt32 = %d", got)
	}
	if got := orDefaultInt32(4, DefaultMaxConns); got != 4 {
		t.Errorf("orDefaultInt32 overrode an explicit value: %d", got)
	}
	if got := orDefaultDuration(0, time.Minute); got != time.Minute {
		t.Errorf("orDefaultDuration = %v", got)
	}
	if got := clampLimit(maxPageLimit * 10); got != maxPageLimit {
		t.Errorf("clampLimit did not cap an oversized request: %d", got)
	}
	if got := clampLimit(0); got != defaultPageLimit {
		t.Errorf("clampLimit(0) = %d", got)
	}
}
