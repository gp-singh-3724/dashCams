package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDeviceReadAndNotFound(t *testing.T) {
	db := newFakeDB()
	db.RowFn = func(string, []any) pgx.Row {
		return &fakeRow{values: []any{
			string(testIMEI), "front_rear", "vendor-a", "3", "8991", "919", "1.4.2",
			epoch, epoch.Add(time.Hour), "authenticated",
		}}
	}
	st, _ := newTestStore(t, db)

	got, err := st.Device(testContext(t), testIMEI)
	if err != nil {
		t.Fatalf("Device: %v", err)
	}
	if got.IMEI != testIMEI || got.Variant != "front_rear" || got.State != "authenticated" {
		t.Errorf("Device = %+v", got)
	}
	if db.rowQ[0].Args[0] != string(DefaultTenantID) {
		t.Error("device read is not tenant-scoped")
	}

	db.RowFn = func(string, []any) pgx.Row { return &fakeRow{err: pgx.ErrNoRows} }
	if _, err = st.Device(testContext(t), testIMEI); !errors.Is(err, ErrNotFound) {
		t.Errorf("Device(unknown) = %v, want ErrNotFound", err)
	}
}

func TestListDevices(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{string(testIMEI), "front", "vendor-a", "3", "", "", "", epoch, epoch, "authenticated"},
			{"860999999999999", "front", "vendor-a", "3", "", "", "", epoch, epoch, "offline"},
		}}, nil
	}
	st, _ := newTestStore(t, db)

	got, err := st.ListDevices(testContext(t), "", 0, 0)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d devices, want 2", len(got))
	}
	// Every read is bounded: an unbounded SELECT works in development and
	// takes the database down in production.
	if db.queries[0].Args[2] != defaultPageLimit {
		t.Errorf("limit = %v, want the default of %d", db.queries[0].Args[2], defaultPageLimit)
	}

	boom := errors.New("connection refused")
	db.QueryFn = func(string, []any) (pgx.Rows, error) { return nil, boom }
	if _, err = st.ListDevices(testContext(t), "offline", 10, 0); !errors.Is(err, boom) {
		t.Errorf("ListDevices = %v, want the driver failure wrapped", err)
	}
}

func TestListDevicesReportsIterationFailure(t *testing.T) {
	db := newFakeDB()
	boom := errors.New("connection lost mid-stream")
	db.QueryFn = func(string, []any) (pgx.Rows, error) { return &fakeRows{err: boom}, nil }
	st, _ := newTestStore(t, db)

	// A failure that only appears from rows.Err must not look like an empty
	// result set, which is how a partial page becomes silent data loss.
	if _, err := st.ListDevices(testContext(t), "", 10, 0); !errors.Is(err, boom) {
		t.Errorf("ListDevices = %v, want the streaming failure", err)
	}
}

func locationRowValues() []any {
	return []any{
		"11111111-1111-8111-8111-111111111111", string(testIMEI), epoch, epoch, int64(-1500),
		28.6139, 77.2090, true, 42.5, int16(91), int32(216), true, int64(0x80), int64(1), "vendor-a",
	}
}

func TestTrackAndLastPosition(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{locationRowValues()}}, nil
	}
	db.RowFn = func(string, []any) pgx.Row { return &fakeRow{values: locationRowValues()} }
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	track, err := st.Track(ctx, testIMEI, epoch.Add(-time.Hour), epoch.Add(time.Hour), 50)
	if err != nil {
		t.Fatalf("Track: %v", err)
	}
	if len(track) != 1 || track[0].IMEI != testIMEI || !track[0].HasFix {
		t.Fatalf("Track = %+v", track)
	}
	if track[0].Latitude != 28.6139 || track[0].Longitude != 77.2090 {
		t.Errorf("coordinates came back swapped: %+v", track[0])
	}
	if !strings.Contains(db.queries[0].SQL, "ORDER BY ts DESC") {
		t.Error("track query is not ordered newest first")
	}

	last, err := st.LastPosition(ctx, testIMEI, epoch.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("LastPosition: %v", err)
	}
	if last.ClockSkewMS != -1500 {
		t.Errorf("ClockSkewMS = %d", last.ClockSkewMS)
	}
	// The horizon is a real bound, not decoration: without it the query has no
	// partition to prune to.
	if !strings.Contains(db.rowQ[0].SQL, "ts >= $3") {
		t.Error("last-position query has no lower time bound")
	}

	db.RowFn = func(string, []any) pgx.Row { return &fakeRow{err: pgx.ErrNoRows} }
	if _, err = st.LastPosition(ctx, testIMEI, epoch); !errors.Is(err, ErrNotFound) {
		t.Errorf("LastPosition(none) = %v, want ErrNotFound", err)
	}
}

func TestOpenAlarms(t *testing.T) {
	db := newFakeDB()
	acked := epoch.Add(time.Minute)
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{"e1", string(testIMEI), epoch, "collision", "critical", "status_word",
				int64(0x80), int16(7), true, (*time.Time)(nil), ""},
			{"e2", string(testIMEI), epoch, "sos", "critical", "status_word",
				int64(1), int16(0), true, &acked, "operator"},
		}}, nil
	}
	st, _ := newTestStore(t, db)

	got, err := st.OpenAlarms(testContext(t), testIMEI, 10)
	if err != nil {
		t.Fatalf("OpenAlarms: %v", err)
	}
	if len(got) != 2 || got[0].Kind != "collision" {
		t.Fatalf("OpenAlarms = %+v", got)
	}
	if got[0].AcknowledgedAt != nil || got[1].AcknowledgedAt == nil {
		t.Errorf("acknowledgement state did not round-trip: %+v", got)
	}
	if !strings.Contains(db.queries[0].SQL, "acknowledged_at IS NULL") {
		t.Error("open-alarm query does not filter to the unacknowledged")
	}
}

func TestTopFindingsOrdersByFrequency(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{int64(1), string(testIMEI), "s", "unknown_tlv", "tlv:0xE7", "4 bytes", epoch, epoch, int64(90210)},
			{int64(2), "", "s", "checksum_mismatch", "frame", "bad crc", epoch, epoch, int64(3)},
		}}, nil
	}
	st, _ := newTestStore(t, db)

	got, err := st.TopFindings(testContext(t), "", 10)
	if err != nil {
		t.Fatalf("TopFindings: %v", err)
	}
	if len(got) != 2 || got[0].Count != 90210 {
		t.Fatalf("TopFindings = %+v", got)
	}
	// The gap report ranks by how often something happens, not by when it last
	// happened.
	if !strings.Contains(db.queries[0].SQL, `ORDER BY "count" DESC`) {
		t.Error("finding query is not ordered by frequency")
	}
}

func TestSessions(t *testing.T) {
	db := newFakeDB()
	ended := epoch.Add(90 * time.Second)
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{"s2", string(testIMEI), "node-1", "10.1.2.3:5000", "3", epoch.Add(time.Minute), (*time.Time)(nil), ""},
			{"s1", string(testIMEI), "node-1", "10.1.2.3:4999", "3", epoch, &ended, "idle timeout"},
		}}, nil
	}
	st, _ := newTestStore(t, db)

	got, err := st.Sessions(testContext(t), testIMEI, 10)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d sessions, want 2", len(got))
	}
	// A live session and a closed one must be distinguishable, which is what
	// makes "this device reconnects every ninety seconds" a measurement.
	if got[0].EndedAt != nil || got[1].EndedAt == nil || got[1].CloseReason != "idle timeout" {
		t.Errorf("Sessions = %+v", got)
	}
}

func TestAuditPageDecodesDetail(t *testing.T) {
	db := newFakeDB()
	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{int64(1), "default", epoch, "gateway", "credential.issue", string(testIMEI),
				[]byte(`{"rotations":2}`), GenesisHash, "abc"},
		}}, nil
	}
	st, _ := newTestStore(t, db)

	got, err := st.AuditPage(testContext(t), 0, 10)
	if err != nil {
		t.Fatalf("AuditPage: %v", err)
	}
	if len(got) != 1 || got[0].Detail["rotations"] != float64(2) {
		t.Fatalf("AuditPage = %+v", got)
	}

	db.QueryFn = func(string, []any) (pgx.Rows, error) {
		return &fakeRows{values: [][]any{
			{int64(1), "default", epoch, "gateway", "x", "y", []byte("not json"), GenesisHash, "abc"},
		}}, nil
	}
	if _, err = st.AuditPage(testContext(t), 0, 10); err == nil {
		t.Error("AuditPage accepted undecodable detail")
	}
}
