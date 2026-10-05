package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// flushSignal wires the fake database's batch execution to a channel, so a
// test can wait for a flush instead of sleeping and hoping.
func flushSignal(db *fakeDB) <-chan call {
	ch := make(chan call, 4096)
	db.BatchExecFn = func(_ int, c call) (pgconn.CommandTag, error) {
		ch <- c
		return okTag(), nil
	}
	return ch
}

func newTestSink(t *testing.T, db *fakeDB, cfg EventSinkConfig) (*EventSink, *clock.Fake) {
	t.Helper()
	st, clk := newTestStore(t, db)
	cfg.Store = st
	cfg.Clock = clk
	cfg.Logger = quietLogger()
	sink, err := NewEventSink(cfg)
	if err != nil {
		t.Fatalf("NewEventSink: %v", err)
	}
	return sink, clk
}

func TestEventSinkFlushesOnBatchSize(t *testing.T) {
	db := newFakeDB()
	flushed := flushSignal(db)
	sink, _ := newTestSink(t, db, EventSinkConfig{
		QueueDepth: 64,
		BatchSize:  3,
		// Long enough that only the size trigger can fire.
		FlushInterval: time.Hour,
	})
	ctx := testContext(t)
	sink.Start(ctx)
	waitClosed(t, sink.Ready(), "sink ready")

	for i := range 3 {
		if err := sink.Publish(ctx, positionEvent(uint16(i))); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}

	// Three location inserts plus one device touch, in that order.
	for i := range 3 {
		c := waitFor(t, flushed, "location insert")
		if !strings.Contains(c.SQL, "INSERT INTO location") {
			t.Fatalf("statement %d is not a location insert: %s", i, c.SQL)
		}
	}
	c := waitFor(t, flushed, "device touch")
	if !strings.Contains(c.SQL, "INSERT INTO device") {
		t.Fatalf("expected a device touch, got: %s", c.SQL)
	}

	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := sink.Stats().Accepted; got != 3 {
		t.Errorf("Accepted = %d, want 3", got)
	}
	if got := sink.Stats().Dropped; got != 0 {
		t.Errorf("Dropped = %d, want 0", got)
	}
}

func TestEventSinkFlushesOnInterval(t *testing.T) {
	db := newFakeDB()
	flushed := flushSignal(db)
	sink, clk := newTestSink(t, db, EventSinkConfig{
		QueueDepth: 64,
		// Far above what the test publishes, so only the timer can flush.
		BatchSize:     1000,
		FlushInterval: 250 * time.Millisecond,
	})
	ctx := testContext(t)
	sink.Start(ctx)
	waitClosed(t, sink.Ready(), "sink ready")

	if err := sink.Publish(ctx, positionEvent(7)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	// Nothing may have been written yet: the size trigger cannot fire.
	if n := db.batchRowsMatching("INSERT INTO location"); n != 0 {
		t.Fatalf("wrote %d rows before the interval elapsed", n)
	}

	// No sleeping: time is advanced explicitly on the injected clock, which is
	// the entire point of clock.Fake.
	clk.Advance(250 * time.Millisecond)

	c := waitFor(t, flushed, "interval flush")
	if !strings.Contains(c.SQL, "INSERT INTO location") {
		t.Fatalf("interval flush wrote %s", c.SQL)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestEventSinkDropsWhenFullAndCounts(t *testing.T) {
	db := newFakeDB()
	// Never started, so nothing drains: the queue fills and stays full.
	sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 2, BatchSize: 100})
	ctx := testContext(t)

	for i := range 5 {
		if err := sink.Publish(ctx, positionEvent(uint16(i))); err != nil {
			t.Fatalf("Publish %d: %v", i, err)
		}
	}

	st := sink.Stats()
	if st.Accepted != 2 {
		t.Errorf("Accepted = %d, want 2", st.Accepted)
	}
	if st.Dropped != 3 {
		t.Errorf("Dropped = %d, want 3", st.Dropped)
	}
	// The contract that matters: a full queue never turned into an error the
	// connection goroutine has to handle, and never blocked it.
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestEventSinkPublishHonoursContextAndClose(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 4})
	ctx := testContext(t)

	cancelled, cancel := context.WithCancelCause(ctx)
	cancel(errors.New("gone"))
	if err := sink.Publish(cancelled, positionEvent(1)); err == nil {
		t.Error("Publish with a cancelled context returned nil")
	}

	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sink.Publish(ctx, positionEvent(2)); !errors.Is(err, ErrClosed) {
		t.Errorf("Publish after Close = %v, want ErrClosed", err)
	}
	// Close is idempotent.
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestEventSinkCloseFlushesPending(t *testing.T) {
	t.Run("never started", func(t *testing.T) {
		db := newFakeDB()
		sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 8, BatchSize: 100})
		ctx := testContext(t)
		for i := range 2 {
			if err := sink.Publish(ctx, positionEvent(uint16(i))); err != nil {
				t.Fatalf("Publish: %v", err)
			}
		}
		if err := sink.Close(ctx); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if n := db.batchRowsMatching("INSERT INTO location"); n != 2 {
			t.Errorf("wrote %d location rows on close, want 2", n)
		}
	})

	t.Run("running", func(t *testing.T) {
		db := newFakeDB()
		sink, _ := newTestSink(t, db, EventSinkConfig{
			QueueDepth:    8,
			BatchSize:     100,
			FlushInterval: time.Hour,
		})
		ctx := testContext(t)
		sink.Start(ctx)
		waitClosed(t, sink.Ready(), "sink ready")
		for i := range 2 {
			if err := sink.Publish(ctx, positionEvent(uint16(i))); err != nil {
				t.Fatalf("Publish: %v", err)
			}
		}
		if err := sink.Close(ctx); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if n := db.batchRowsMatching("INSERT INTO location"); n != 2 {
			t.Errorf("wrote %d location rows on close, want 2", n)
		}
	})
}

func TestEventSinkCountsFlushErrors(t *testing.T) {
	db := newFakeDB()
	boom := errors.New("connection reset")
	db.BatchExecFn = func(int, call) (pgconn.CommandTag, error) { return pgconn.CommandTag{}, boom }

	sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 8, BatchSize: 100})
	ctx := testContext(t)
	if err := sink.Publish(ctx, positionEvent(1)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := sink.Close(ctx); err == nil {
		t.Error("Close returned nil despite a failing flush")
	}
	if got := sink.Stats().Locations; got != 0 {
		t.Errorf("Locations = %d, want 0 after a failed flush", got)
	}
}

func TestEventSinkRoutesEventKinds(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 32, BatchSize: 100})
	ctx := testContext(t)

	position := positionEvent(1)
	position.Alarms = []canonical.Alarm{{
		Kind:     canonical.AlarmKindCollision,
		Severity: canonical.SeverityCritical,
		Source:   canonical.AlarmSourceStatusWord,
		Active:   true,
		Raw:      canonical.RawAlarm{Word: 0x80, Bit: 7},
	}}

	tamper := positionEvent(2)
	tamper.Kind = canonical.EventKindTamper
	tamper.Position = nil
	tamper.Alarms = []canonical.Alarm{{
		Kind:   canonical.AlarmKindLensCovered,
		Source: canonical.AlarmSourceExtendedTLV,
		Active: true,
	}}

	lifecycle := canonical.Event{
		DeviceID:   testIMEI,
		Kind:       canonical.EventKindLifecycle,
		OccurredAt: epoch,
		ReceivedAt: epoch,
		Lifecycle:  &canonical.Lifecycle{Transition: canonical.LifecycleAuthenticated},
	}
	invalid := canonical.Event{DeviceID: testIMEI, ReceivedAt: epoch}

	for _, ev := range []canonical.Event{position, tamper, lifecycle, invalid} {
		if err := sink.Publish(ctx, ev); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if n := db.batchRowsMatching("INSERT INTO location"); n != 1 {
		t.Errorf("location rows = %d, want 1", n)
	}
	if n := db.batchRowsMatching("INSERT INTO alarm"); n != 2 {
		t.Errorf("alarm rows = %d, want 2", n)
	}
	if got := sink.Stats().Invalid; got != 1 {
		t.Errorf("Invalid = %d, want 1", got)
	}

	// Four events from one device fold into a single device touch, which is
	// the write amplification this design exists to avoid.
	touches := db.batchesMatching("INSERT INTO device")
	if len(touches) != 1 || len(touches[0]) != 1 {
		t.Fatalf("device touches = %v, want one batch of one", touches)
	}
	if got := touches[0][0].Args[3]; got != "authenticated" {
		t.Errorf("device state = %v, want authenticated", got)
	}
}

func TestLocationFromEvent(t *testing.T) {
	ev := positionEvent(5)
	ev.ProfileID = "vendor-a"
	ev.ClockSkew = -1500 * time.Millisecond
	ev.Position.Extras = map[string]string{"odometer": "0102"}
	ev.Status = &canonical.Status{IgnitionOn: true, Recording: true}

	row := LocationFromEvent(DefaultTenantID, ev)
	if !row.HasFix {
		t.Error("HasFix = false for a real coordinate")
	}
	if row.ClockSkewMS != -1500 {
		t.Errorf("ClockSkewMS = %d, want -1500", row.ClockSkewMS)
	}
	if row.StatusBits != statusBitIgnition|statusBitRecording {
		t.Errorf("StatusBits = %d, want ignition|recording", row.StatusBits)
	}
	if row.ProfileID != "vendor-a" {
		t.Errorf("ProfileID = %q", row.ProfileID)
	}

	// A device that has never had a fix reports 0,0. Storing that as a point
	// would place the whole unlocated fleet in the Gulf of Guinea.
	ev.Position.Latitude, ev.Position.Longitude = 0, 0
	if LocationFromEvent(DefaultTenantID, ev).HasFix {
		t.Error("HasFix = true for 0,0")
	}
}

func TestAlarmsFromEventSharesEventID(t *testing.T) {
	ev := positionEvent(9)
	ev.Alarms = []canonical.Alarm{
		{Kind: canonical.AlarmKindSOS, Source: canonical.AlarmSourceStatusWord, Raw: canonical.RawAlarm{Word: 1, Bit: 0}},
		{Kind: canonical.AlarmKindUnknown, Source: canonical.AlarmSourceDerived, Raw: canonical.RawAlarm{Bit: -1}},
	}
	loc := LocationFromEvent(DefaultTenantID, ev)
	alarms := AlarmsFromEvent(DefaultTenantID, ev)
	if len(alarms) != 2 {
		t.Fatalf("got %d alarms, want 2", len(alarms))
	}
	for _, a := range alarms {
		if a.EventID != loc.EventID {
			t.Errorf("alarm event id %s does not match location %s", a.EventID, loc.EventID)
		}
	}
	if alarms[0].Source != "status_word" || alarms[1].Source != "derived" {
		t.Errorf("alarm sources = %q, %q", alarms[0].Source, alarms[1].Source)
	}
	if alarms[1].RawBit != -1 {
		t.Errorf("RawBit = %d, want -1 for a non-bit alarm", alarms[1].RawBit)
	}
	if AlarmsFromEvent(DefaultTenantID, positionEvent(1)) != nil {
		t.Error("an event with no alarms produced rows")
	}
}

func TestDeriveEventIDIsStableAndDistinct(t *testing.T) {
	a := DeriveEventID(DefaultTenantID, testIMEI, canonical.EventKindPosition, epoch, 1)
	b := DeriveEventID(DefaultTenantID, testIMEI, canonical.EventKindPosition, epoch, 1)
	if a != b {
		t.Fatalf("derivation is not deterministic: %s vs %s", a, b)
	}
	if len(a) != 36 || a[8] != '-' || a[14] != '8' {
		t.Errorf("not a version-8 UUID: %s", a)
	}
	// A retransmission must collapse onto the same row; a different report
	// must not.
	if c := DeriveEventID(DefaultTenantID, testIMEI, canonical.EventKindPosition, epoch, 2); c == a {
		t.Error("different sequence numbers derived the same id")
	}
	if c := DeriveEventID("other", testIMEI, canonical.EventKindPosition, epoch, 1); c == a {
		t.Error("different tenants derived the same id — the tenant seam leaks")
	}
}

func TestLifecycleStateMapping(t *testing.T) {
	cases := map[canonical.LifecycleTransition]string{
		canonical.LifecycleConnected:     "connected",
		canonical.LifecycleRegistered:    "registered",
		canonical.LifecycleAuthenticated: "authenticated",
		canonical.LifecycleAuthRejected:  "auth_rejected",
		canonical.LifecycleDisconnected:  "offline",
		canonical.LifecycleLoggedOut:     "logged_out",
		canonical.LifecycleUnspecified:   "",
	}
	for in, want := range cases {
		if got := lifecycleState(in); got != want {
			t.Errorf("lifecycleState(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestNewEventSinkRejectsNilStore(t *testing.T) {
	if _, err := NewEventSink(EventSinkConfig{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("NewEventSink(nil store) = %v, want ErrInvalidArgument", err)
	}
}

// TestEventSinkFlushesQueueOnContextCancel covers the shutdown path taken when
// the sink's own context is cancelled rather than Close being called first.
//
// The two exit paths must behave identically. When only the in-flight buffer
// was flushed here, every event a producer had already handed over but that had
// not yet been moved out of the queue was discarded — and Close still returned
// nil, so the shutdown looked clean while losing exactly the events it existed
// to save.
func TestEventSinkFlushesQueueOnContextCancel(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestSink(t, db, EventSinkConfig{
		QueueDepth:    8,
		BatchSize:     100,
		FlushInterval: time.Hour,
	})

	runCtx, cancel := context.WithCancel(testContext(t))
	sink.Start(runCtx)
	waitClosed(t, sink.Ready(), "sink ready")

	ctx := testContext(t)
	for i := range 3 {
		if err := sink.Publish(ctx, positionEvent(uint16(i))); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}

	// Cancelling is what ends the writer; nothing has triggered a flush yet,
	// because the batch size and interval are both out of reach.
	cancel()
	waitClosed(t, sink.done, "writer exited")

	if n := db.batchRowsMatching("INSERT INTO location"); n != 3 {
		t.Errorf("wrote %d location rows after cancel, want 3", n)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close after cancel: %v", err)
	}
}

// TestTouchDevicesPersistsTheProfile covers the column a returning device is
// rebound from.
//
// A JT/T 808 device sends the manufacturer and model a profile is matched on
// exactly once, in a registration message it never sends again. The device row
// is therefore the platform's only memory of which profile decoded it — and the
// live ingest path writes that row through TouchDevices, not UpsertDevice. When
// this was not folded in, profile_id stayed empty, and after any restart the
// whole fleet decoded against the bootstrap profile: vendor TLVs reported
// unknown, scaled extras left as raw bytes, and findings that look like device
// faults but are the platform's own.
//
// The preserve-when-empty half matters just as much: a frame decoded before a
// device is identified carries no profile, and must not erase what registration
// already established.
func TestTouchDevicesPersistsTheProfile(t *testing.T) {
	db := newFakeDB()
	st, _ := newTestStore(t, db)
	ctx := testContext(t)

	err := st.TouchDevices(ctx, map[canonical.DeviceID]DeviceSeen{
		testIMEI: {LastSeen: epoch, State: StateAuthenticated, ProfileID: "vendor/front-rear"},
	})
	if err != nil {
		t.Fatalf("TouchDevices: %v", err)
	}

	if !sentArg(db, "INSERT INTO device", "vendor/front-rear") {
		t.Error("TouchDevices did not send the profile id; a restart would leave the device on the bootstrap profile")
	}
}

// TestEventSinkFoldsTheProfileFromEvents checks the other half: the sink has to
// take the profile off the events it is already batching, or TouchDevices has
// nothing to persist.
func TestEventSinkFoldsTheProfileFromEvents(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 8, BatchSize: 100})
	ctx := testContext(t)

	ev := positionEvent(1)
	ev.ProfileID = "vendor/front"
	if err := sink.Publish(ctx, ev); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if !sentArg(db, "INSERT INTO device", "vendor/front") {
		t.Error("the sink dropped the event's profile id before touching the device row")
	}
}

// sentArg reports whether any statement matching substr carried want as an
// argument.
func sentArg(db *fakeDB, substr, want string) bool {
	for _, b := range db.batchesMatching(substr) {
		for _, c := range b {
			for _, arg := range c.Args {
				if s, ok := arg.(string); ok && s == want {
					return true
				}
			}
		}
	}
	return false
}

func TestRawBitForRejectsPositionsAWordDoesNotHave(t *testing.T) {
	tests := []struct {
		name string
		bit  int
		want int16
	}{
		{"the first bit", 0, 0},
		{"the last bit of a bigint word", 63, 63},
		{"not from a bit at all", -1, rawBitNone},
		// A profile is YAML, so a bit position is input. Wrapping 70000 into
		// an int16 would produce a plausible positive position that then joins
		// the alarm primary key and collides with a real alarm.
		{"a position past the end of the word", 70000, rawBitNone},
		{"a position that would wrap to a credible value", 1 << 16, rawBitNone},
		{"a nonsense negative", -900, rawBitNone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := rawBitFor(tc.bit); got != tc.want {
				t.Errorf("rawBitFor(%d) = %d, want %d", tc.bit, got, tc.want)
			}
		})
	}
}
