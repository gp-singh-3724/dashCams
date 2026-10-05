package store

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// testIMEI is a structurally valid 15-digit identifier.
const testIMEI canonical.DeviceID = "860123456789012"

// epoch is the fake clock's start. Fixed so every derived event id and audit
// hash in the suite is reproducible.
var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// quietLogger discards output: these tests deliberately exercise failure paths
// that log at error level, and a noisy suite trains people to ignore it.
func quietLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// newTestStore returns a Store over db with a fake clock.
func newTestStore(t *testing.T, db DB) (*Store, *clock.Fake) {
	t.Helper()
	clk := clock.NewFake(epoch)
	s, err := New(Config{DB: db, NodeID: "node-1", Clock: clk, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, clk
}

// positionEvent builds a position event seq units after the epoch.
func positionEvent(seq uint16) canonical.Event {
	ts := epoch.Add(time.Duration(seq) * time.Second)
	return canonical.Event{
		TenantID:   DefaultTenantID,
		DeviceID:   testIMEI,
		Kind:       canonical.EventKindPosition,
		OccurredAt: ts,
		ReceivedAt: ts,
		Sequence:   seq,
		Position: &canonical.Position{
			Latitude:   28.6139,
			Longitude:  77.2090,
			SpeedKPH:   42.5,
			HeadingDeg: 91,
			AltitudeM:  216,
			Fixed:      true,
		},
	}
}

// waitFor reads one value from ch or fails the test.
//
// The timeout is generous and real, because it only ever elapses when the code
// under test has deadlocked — the normal path returns in microseconds.
func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// waitClosed blocks until ch is closed or the test times out.
func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// testContext returns a context cancelled at test end.
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}
