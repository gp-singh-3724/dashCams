package capture

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-runtime/clock"
)

const (
	testDevice  = "861234567890123"
	testSession = "s1"
)

func testStart() time.Time { return time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC) }

// newTestRecorder returns a recorder on a fake clock, so that a frame's
// timestamp is asserted exactly rather than approximately.
func newTestRecorder(t *testing.T, cfg Config) (*Recorder, *clock.Fake) {
	t.Helper()
	fake := clock.NewFake(testStart())
	cfg.Clock = fake
	return NewRecorder(cfg), fake
}

// recordOne captures a one-byte frame for key, and reports whether capture was
// on for it.
func recordOne(r *Recorder, key string) bool {
	b := r.Begin(key, testSession, DirectionIn)
	if b == nil {
		return false
	}
	b.SetWire([]byte{0x01})
	b.Commit()
	return true
}

// TestCaptureIsOffByDefault pins requirement three: retaining raw frames is a
// privacy and memory cost, so nothing is retained until someone asks.
func TestCaptureIsOffByDefault(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	if r.Enabled(testDevice) {
		t.Error("Enabled reports true on a fresh recorder")
	}
	if r.Begin(testDevice, testSession, DirectionIn) != nil {
		t.Error("Begin returned a builder while capture is off")
	}
	if got := r.TrackedDevices(); got != 0 {
		t.Errorf("TrackedDevices = %d on a fresh recorder, want 0", got)
	}
}

func TestEnableControls(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		setup       func(r *Recorder)
		wantEnabled bool
		wantDevice  bool
		wantGlobal  bool
	}{
		{name: "off", setup: func(*Recorder) {}},
		{
			name:        "per device",
			setup:       func(r *Recorder) { r.SetDeviceEnabled(testDevice, true) },
			wantEnabled: true,
			wantDevice:  true,
		},
		{
			name:        "global",
			setup:       func(r *Recorder) { r.SetGlobalEnabled(true) },
			wantEnabled: true,
			wantGlobal:  true,
		},
		{
			name: "per device then off",
			setup: func(r *Recorder) {
				r.SetDeviceEnabled(testDevice, true)
				r.SetDeviceEnabled(testDevice, false)
			},
		},
		{
			name: "disabling an untracked device is a no-op",
			setup: func(r *Recorder) {
				r.SetDeviceEnabled("999999999999999", false)
			},
		},
		{
			name:  "empty key is never enabled",
			setup: func(r *Recorder) { r.SetDeviceEnabled("", true) },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, _ := newTestRecorder(t, Config{})
			tc.setup(r)

			if got := r.Enabled(testDevice); got != tc.wantEnabled {
				t.Errorf("Enabled = %v, want %v", got, tc.wantEnabled)
			}
			if got := r.DeviceEnabled(testDevice); got != tc.wantDevice {
				t.Errorf("DeviceEnabled = %v, want %v", got, tc.wantDevice)
			}
			if got := r.GlobalEnabled(); got != tc.wantGlobal {
				t.Errorf("GlobalEnabled = %v, want %v", got, tc.wantGlobal)
			}
		})
	}
}

// TestEnablingKeepsTheRingAlive covers the failure mode that makes an inspector
// useless: capture is switched on for a silent device, other devices churn, and
// the ring is gone by the time the device speaks.
func TestEnablingKeepsTheRingAlive(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	r.SetDeviceEnabled(testDevice, true)
	if got := r.TrackedDevices(); got != 1 {
		t.Fatalf("TrackedDevices = %d after enabling, want 1", got)
	}
	if !recordOne(r, testDevice) {
		t.Fatal("frame was not captured for an enabled device")
	}
}

// TestNilRecorderIsUsable pins that a gateway wired without capture needs no nil
// checks at any call site.
func TestNilRecorderIsUsable(t *testing.T) {
	t.Parallel()

	var r *Recorder
	r.SetGlobalEnabled(true)
	r.SetDeviceEnabled(testDevice, true)
	r.Unsubscribe(1)

	if r.Enabled(testDevice) || r.DeviceEnabled(testDevice) || r.GlobalEnabled() {
		t.Error("a nil recorder reported capture enabled")
	}
	if r.Begin(testDevice, testSession, DirectionIn) != nil {
		t.Error("a nil recorder produced a builder")
	}
	if frames, counters := r.Frames(testDevice, 10); frames != nil || counters != (Counters{}) {
		t.Errorf("Frames on a nil recorder = %v, %+v", frames, counters)
	}
	if id, ch := r.Subscribe(); id != 0 || ch != nil {
		t.Error("a nil recorder produced a subscription")
	}
	if r.TrackedDevices() != 0 || r.SubscriberDrops() != 0 {
		t.Error("a nil recorder reported state")
	}
}

// TestNilBuilderIsUsable pins the same property one level down: Begin returns
// nil when capture is off, and the handler calls the result unconditionally.
func TestNilBuilderIsUsable(t *testing.T) {
	t.Parallel()

	var b *Builder
	b.SetWire([]byte{1, 2, 3})
	b.SetHeader(0x0200, 1, "x", 2019, 21)
	b.SetDecodeError(context.Canceled)
	b.AddFinding("k", "d", 0)
	b.Commit()
	if b.Trace() != nil {
		t.Error("a nil builder returned a trace destination")
	}
}

// TestRingOverwritesOldest is requirement one at the per-device level: the ring
// is fixed size, and what it discards is counted rather than hidden.
func TestRingOverwritesOldest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		size         int
		frames       int
		limit        int
		wantReturned int
		wantDropped  int64
		wantFirstSeq int64
	}{
		{name: "under capacity", size: 4, frames: 3, limit: 10, wantReturned: 3, wantFirstSeq: 1},
		{name: "exactly full", size: 4, frames: 4, limit: 10, wantReturned: 4, wantFirstSeq: 1},
		{name: "wrapped", size: 4, frames: 10, limit: 10, wantReturned: 4, wantDropped: 6, wantFirstSeq: 7},
		{name: "limited below ring", size: 4, frames: 10, limit: 2, wantReturned: 2, wantDropped: 6, wantFirstSeq: 9},
		{name: "single slot ring", size: 1, frames: 5, limit: 10, wantReturned: 1, wantDropped: 4, wantFirstSeq: 5},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r, _ := newTestRecorder(t, Config{FramesPerDevice: tc.size})
			r.SetGlobalEnabled(true)
			for range tc.frames {
				recordOne(r, testDevice)
			}

			frames, counters := r.Frames(testDevice, tc.limit)
			if len(frames) != tc.wantReturned {
				t.Fatalf("returned %d frames, want %d", len(frames), tc.wantReturned)
			}
			if counters.Dropped != tc.wantDropped {
				t.Errorf("dropped = %d, want %d", counters.Dropped, tc.wantDropped)
			}
			if counters.Captured != int64(tc.frames) {
				t.Errorf("captured = %d, want %d", counters.Captured, tc.frames)
			}
			if frames[0].Seq != tc.wantFirstSeq {
				t.Errorf("first frame seq = %d, want %d", frames[0].Seq, tc.wantFirstSeq)
			}
			// Oldest first, contiguous: the inspector reads a conversation in
			// order, and a gap would mean the ring walked itself wrong.
			for i := 1; i < len(frames); i++ {
				if frames[i].Seq != frames[i-1].Seq+1 {
					t.Fatalf("frame %d seq %d does not follow %d", i, frames[i].Seq, frames[i-1].Seq)
				}
			}
		})
	}
}

func TestFramesForUnknownDeviceOrBadLimit(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)
	recordOne(r, testDevice)

	tests := []struct {
		name  string
		key   string
		limit int
	}{
		{name: "unknown device", key: "999999999999999", limit: 10},
		{name: "empty key", key: "", limit: 10},
		{name: "zero limit", key: testDevice, limit: 0},
		{name: "negative limit", key: testDevice, limit: -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if frames, _ := r.Frames(tc.key, tc.limit); len(frames) != 0 {
				t.Errorf("Frames returned %d frames", len(frames))
			}
		})
	}
}

// keysInSameShard finds n keys that hash to one shard, so that LRU behaviour
// within a shard can be exercised deterministically despite the per-recorder
// hash seed.
func keysInSameShard(t *testing.T, r *Recorder, n int) []string {
	t.Helper()
	byShard := make(map[*shard][]string)
	for i := range 10000 {
		k := "dev" + strconv.Itoa(i)
		sh := r.shardFor(k)
		byShard[sh] = append(byShard[sh], k)
		if len(byShard[sh]) == n {
			return byShard[sh]
		}
	}
	t.Fatalf("no shard collected %d keys", n)
	return nil
}

// TestDeviceTableIsBounded is requirement one at the fleet level: a hundred
// thousand devices under global capture must cost what a handful costs.
func TestDeviceTableIsBounded(t *testing.T) {
	t.Parallel()

	const maxDevices = 16
	r, _ := newTestRecorder(t, Config{MaxDevices: maxDevices, FramesPerDevice: 2})
	r.SetGlobalEnabled(true)

	for i := range 5000 {
		recordOne(r, "dev"+strconv.Itoa(i))
	}
	if got := r.TrackedDevices(); got > maxDevices {
		t.Errorf("TrackedDevices = %d, want at most %d", got, maxDevices)
	}
	if got := r.TrackedDevices(); got == 0 {
		t.Error("TrackedDevices = 0; eviction discarded everything")
	}
}

func TestLRUEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()

	// One ring per shard, so the eviction is forced by the second key.
	r, _ := newTestRecorder(t, Config{MaxDevices: shardCount})
	r.SetGlobalEnabled(true)

	keys := keysInSameShard(t, r, 2)
	recordOne(r, keys[0])
	recordOne(r, keys[1])

	if frames, _ := r.Frames(keys[0], 10); len(frames) != 0 {
		t.Errorf("the least recently used ring survived with %d frames", len(frames))
	}
	if frames, _ := r.Frames(keys[1], 10); len(frames) != 1 {
		t.Errorf("the most recently used ring holds %d frames, want 1", len(frames))
	}
}

// TestLRUPrefersNonExplicit covers the case that would otherwise silently defeat
// an operator: a device they explicitly enabled being evicted by unrelated
// traffic caught in global capture.
func TestLRUPrefersNonExplicit(t *testing.T) {
	t.Parallel()

	// Two rings per shard, so the third key in a shard forces one eviction.
	r, _ := newTestRecorder(t, Config{MaxDevices: 2 * shardCount})
	r.SetGlobalEnabled(true)

	keys := keysInSameShard(t, r, 3)
	r.SetDeviceEnabled(keys[0], true) // explicit, and about to become the oldest
	recordOne(r, keys[1])             // caught by global capture only
	recordOne(r, keys[2])             // forces the eviction

	if !r.DeviceEnabled(keys[0]) {
		t.Error("the explicitly enabled ring was evicted in preference to an incidental one")
	}
	if frames, _ := r.Frames(keys[1], 10); len(frames) != 0 {
		t.Errorf("the incidental ring survived with %d frames", len(frames))
	}
}

// TestEvictionFallsBackToTail pins that the memory bound wins even when every
// ring in a shard was explicitly enabled.
func TestEvictionFallsBackToTail(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{MaxDevices: shardCount})
	r.SetGlobalEnabled(true)

	keys := keysInSameShard(t, r, 2)
	r.SetDeviceEnabled(keys[0], true)
	r.SetDeviceEnabled(keys[1], true)

	if r.DeviceEnabled(keys[0]) && r.DeviceEnabled(keys[1]) {
		t.Error("both rings survived a shard with capacity for one")
	}
	if !r.DeviceEnabled(keys[1]) {
		t.Error("the most recently enabled ring was the one evicted")
	}
}

func TestSubscriberReceivesFrames(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)

	id, ch := r.Subscribe()
	recordOne(r, testDevice)

	select {
	case f := <-ch:
		if f.DeviceKey != testDevice {
			t.Errorf("frame device = %q, want %q", f.DeviceKey, testDevice)
		}
		if !f.At.Equal(testStart()) {
			t.Errorf("frame time = %v, want the fake clock's %v", f.At, testStart())
		}
	default:
		t.Fatal("subscriber received nothing")
	}

	r.Unsubscribe(id)
	r.Unsubscribe(id) // idempotent
	recordOne(r, testDevice)
	select {
	case f := <-ch:
		t.Errorf("received frame %d after unsubscribing", f.Seq)
	default:
	}
}

// TestSlowSubscriberLosesFramesRatherThanBlocking pins that a console tab
// cannot throttle a device connection goroutine.
func TestSlowSubscriberLosesFramesRatherThanBlocking(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{SubscriberQueue: 2, FramesPerDevice: 16})
	r.SetGlobalEnabled(true)
	if _, ch := r.Subscribe(); ch == nil {
		t.Fatal("Subscribe returned no channel")
	}

	for range 5 {
		recordOne(r, testDevice)
	}
	if got := r.SubscriberDrops(); got != 3 {
		t.Errorf("SubscriberDrops = %d, want 3", got)
	}
	// The ring is unaffected: a slow browser costs the stream, not the history.
	if frames, _ := r.Frames(testDevice, 10); len(frames) != 5 {
		t.Errorf("ring holds %d frames, want 5", len(frames))
	}
}

// TestSetWireCopiesAndCaps covers both halves of requirement one and two for the
// frame bytes: exactly one copy, and a hard cap on it.
func TestSetWireCopiesAndCaps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		maxBytes  int
		input     []byte
		wantLen   int
		wantTrunc bool
	}{
		{name: "fits", maxBytes: 8, input: []byte{1, 2, 3}, wantLen: 3},
		{name: "exactly at the cap", maxBytes: 3, input: []byte{1, 2, 3}, wantLen: 3},
		{name: "capped", maxBytes: 2, input: []byte{1, 2, 3, 4}, wantLen: 2, wantTrunc: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r, _ := newTestRecorder(t, Config{MaxFrameBytes: tc.maxBytes})
			r.SetGlobalEnabled(true)

			src := make([]byte, len(tc.input))
			copy(src, tc.input)

			b := r.Begin(testDevice, testSession, DirectionIn)
			b.SetWire(src)
			b.Commit()

			// The transport reuses its read buffer, so a capture that aliased it
			// would show whatever arrived next.
			for i := range src {
				src[i] = 0xFF
			}

			frames, _ := r.Frames(testDevice, 1)
			got := frames[0]
			if len(got.Wire) != tc.wantLen {
				t.Fatalf("stored %d bytes, want %d", len(got.Wire), tc.wantLen)
			}
			if got.Truncated != tc.wantTrunc {
				t.Errorf("Truncated = %v, want %v", got.Truncated, tc.wantTrunc)
			}
			for i := range got.Wire {
				if got.Wire[i] != tc.input[i] {
					t.Fatalf("stored byte %d = %#x, want %#x: the capture aliased the caller's buffer",
						i, got.Wire[i], tc.input[i])
				}
			}
		})
	}
}

func TestCommitIsIdempotent(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)

	b := r.Begin(testDevice, testSession, DirectionIn)
	b.SetWire([]byte{1})
	b.Commit()
	b.Commit()

	if _, counters := r.Frames(testDevice, 10); counters.Captured != 1 {
		t.Errorf("captured = %d after a doubled Commit, want 1", counters.Captured)
	}
}

func TestSetDecodeErrorKeepsTheFirstFailure(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)

	b := r.Begin(testDevice, testSession, DirectionIn)
	b.SetDecodeError(nil)
	b.SetDecodeError(context.Canceled)
	b.SetDecodeError(context.DeadlineExceeded)
	b.Commit()

	frames, _ := r.Frames(testDevice, 1)
	if got := frames[0].DecodeError; got != context.Canceled.Error() {
		t.Errorf("DecodeError = %q, want the first failure %q", got, context.Canceled)
	}
}

func TestContextRoundTrip(t *testing.T) {
	t.Parallel()

	if got := FromContext(context.Background()); got != nil {
		t.Errorf("FromContext on a bare context = %v, want nil", got)
	}

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)
	b := r.Begin(testDevice, testSession, DirectionIn)

	ctx := NewContext(context.Background(), b)
	if got := FromContext(ctx); got != b {
		t.Errorf("FromContext = %v, want the builder that was stored", got)
	}
}

// TestConcurrentCaptureIsRaceFree exercises the sharding under the race
// detector: many device goroutines recording while readers snapshot and a
// subscriber drains, which is the production shape.
func TestConcurrentCaptureIsRaceFree(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{FramesPerDevice: 8, MaxDevices: 32})
	r.SetGlobalEnabled(true)

	subID, ch := r.Subscribe()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ch:
			case <-stop:
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for d := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := "dev" + strconv.Itoa(d)
			for range 50 {
				recordOne(r, key)
				r.Frames(key, 4)
				r.Enabled(key)
			}
		}()
	}
	wg.Wait()

	r.SetGlobalEnabled(false)
	if r.Enabled(testDevice) {
		t.Error("capture stayed on after being switched off")
	}
	close(stop)
	<-done
	r.Unsubscribe(subID)
}
