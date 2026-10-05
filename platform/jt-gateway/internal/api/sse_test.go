package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/api"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// waitTimeout bounds every channel wait in this file. It is generous because a
// loaded CI box is slow, not because the code under test is timing-dependent:
// each wait is on a signal that either arrives promptly or never arrives at all.
const waitTimeout = 10 * time.Second

// recvWithin waits for one value, failing the test instead of hanging the suite.
// Every synchronisation point here is a channel rather than a sleep, so a test
// that passes does so because the event arrived and not because a guessed
// interval elapsed.
func recvWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(waitTimeout):
		t.Fatalf("timed out after %s waiting for %s", waitTimeout, what)
	}
	var zero T
	return zero
}

// tickClock is the fake clock plus a barrier.
//
// The SSE handler registers as a subscriber, writes its response header, and
// only then creates its keepalive ticker. A signal from NewTicker is therefore
// race-free proof that the subscription is in place, which is what lets every
// test below publish exactly N events and assert exactly what happened to them.
// Advancing the clock before the ticker exists would set its deadline past the
// advance and the keepalive would never fire, so the barrier is load-bearing for
// the keepalive test too.
//
// One live stream per tickClock: the signal channel holds a single token.
type tickClock struct {
	*clock.Fake
	created chan struct{}
}

func newTickClock() *tickClock {
	return &tickClock{Fake: clock.NewFake(testStart()), created: make(chan struct{}, 1)}
}

// NewTicker implements [clock.Clock].
func (c *tickClock) NewTicker(d time.Duration) clock.Ticker {
	tk := c.Fake.NewTicker(d)
	select {
	case c.created <- struct{}{}:
	default:
	}
	return tk
}

// gatedWriter is a ResponseWriter a test can freeze mid-write.
//
// It exists for the one property this API must never lose: a console that stops
// reading has to lose events, not stall the goroutine publishing them. Freezing
// a write is how a stalled browser is reproduced deterministically, where a real
// slow client would depend on socket buffer sizes.
type gatedWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	hdr    http.Header
	status int
	err    error

	// writes carries a copy of every chunk, so tests wait on a channel rather
	// than polling a buffer.
	writes chan string
	// gate, when non-nil, blocks every write until release is called.
	gate chan struct{}
	once sync.Once
}

func newGatedWriter(gate chan struct{}) *gatedWriter {
	return &gatedWriter{hdr: make(http.Header), writes: make(chan string, 64), gate: gate}
}

// Header implements [http.ResponseWriter].
func (g *gatedWriter) Header() http.Header { return g.hdr }

// WriteHeader implements [http.ResponseWriter].
func (g *gatedWriter) WriteHeader(status int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status = status
}

// Write implements [http.ResponseWriter].
func (g *gatedWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	g.buf.Write(p)
	err := g.err
	g.mu.Unlock()

	select {
	case g.writes <- string(p):
	default:
	}
	if g.gate != nil {
		<-g.gate
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush implements [http.Flusher].
func (g *gatedWriter) Flush() {}

// failWrites makes every later write fail, standing in for a console whose tab
// was closed.
func (g *gatedWriter) failWrites() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.err = errors.New("connection reset by peer")
}

// release unblocks a gated writer. It is idempotent so cleanup can call it after
// a test already has.
func (g *gatedWriter) release() {
	g.once.Do(func() {
		if g.gate != nil {
			close(g.gate)
		}
	})
}

// sseRun is one in-process SSE stream under test.
type sseRun struct {
	w    *gatedWriter
	done chan struct{}
	stop func()
}

// runSSE starts the stream handler against a gated writer and returns once the
// subscription is registered.
func runSSE(t *testing.T, h http.Handler, target string, clk *tickClock, gate chan struct{}) *sseRun {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	w := newGatedWriter(gate)

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody))
	}()

	recvWithin(t, clk.created, "the stream to subscribe")

	run := &sseRun{w: w, done: done}
	run.stop = func() {
		cancel()
		w.release()
		<-done
	}
	t.Cleanup(run.stop)
	return run
}

// sseEvent is one parsed server-sent event. The handler writes each event with a
// single Fprintf, so one chunk is one event.
type sseEvent struct {
	id   string
	name string
	data map[string]any
}

func parseSSE(t *testing.T, chunk string) sseEvent {
	t.Helper()

	var ev sseEvent
	for line := range strings.SplitSeq(strings.TrimRight(chunk, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "id: "):
			ev.id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			ev.name = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev.data); err != nil {
				t.Fatalf("decode SSE data %q: %v", line, err)
			}
		}
	}
	if ev.name == "" {
		t.Fatalf("chunk %q carries no event name", chunk)
	}
	return ev
}

// positionEvent is a fully populated location event, so that a shape assertion
// covers every optional field the console reads.
func positionEvent(deviceID canonical.DeviceID, seq uint16) canonical.Event {
	occurred := testStart().Add(-3 * time.Second)
	return canonical.Event{
		TenantID:   "acme",
		DeviceID:   deviceID,
		Kind:       canonical.EventKindPosition,
		ProfileID:  "vendor/front-rear",
		OccurredAt: occurred,
		ReceivedAt: testStart(),
		ClockSkew:  occurred.Sub(testStart()),
		Sequence:   seq,
		Position: &canonical.Position{
			Latitude:   22.547,
			Longitude:  114.085,
			AltitudeM:  30,
			SpeedKPH:   60,
			HeadingDeg: 90,
			Fixed:      true,
			Unknown: []canonical.RawTLV{
				{ID: 0xE7, Value: []byte{1, 2}},
				{ID: 0xE8, Value: []byte{3}},
			},
		},
		Alarms: []canonical.Alarm{
			{Kind: canonical.AlarmKindSOS, Severity: canonical.SeverityCritical},
		},
	}
}

// TestStreamDeliversAnEventAndDetaches is the core subscriber lifecycle: attach,
// receive, detach. A subscriber that is not removed on disconnect is a goroutine
// and a channel leaked per console tab, which on a long-lived gateway is an
// out-of-memory kill weeks after anyone touched the console.
func TestStreamDeliversAnEventAndDetaches(t *testing.T) {
	t.Parallel()

	clk := newTickClock()
	srv, _ := newAPI(t, func(c *api.Config) { c.Clock = clk })
	run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, nil)

	if got := srv.Stats().Subscribers.Load(); got != 1 {
		t.Fatalf("subscribers = %d after attach, want 1", got)
	}

	if err := srv.Publish(t.Context(), positionEvent(testIMEI, 7)); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	ev := parseSSE(t, recvWithin(t, run.w.writes, "the position event"))
	if ev.name != "position" {
		t.Errorf("event name = %q, want \"position\"", ev.name)
	}
	// The identifier is what EventSource replays from after a reconnect, so an
	// event without one silently costs the console its resume point.
	if ev.id != "1" {
		t.Errorf("event id = %q, want \"1\"", ev.id)
	}
	if got := ev.data["device_id"]; got != testIMEI {
		t.Errorf("device_id = %v, want %q", got, testIMEI)
	}

	run.stop()
	if got := srv.Stats().Subscribers.Load(); got != 0 {
		t.Errorf("subscribers = %d after detach, want 0", got)
	}

	// The response has to declare itself as an event stream and defeat proxy
	// buffering, or the console receives nothing until the connection ends —
	// which looks exactly like the gateway being dead.
	for header, want := range map[string]string{
		"Content-Type":      "text/event-stream",
		"Cache-Control":     "no-cache",
		"Connection":        "keep-alive",
		"X-Accel-Buffering": "no",
	} {
		if got := run.w.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
}

// TestStreamEventShape pins the JSON contract with the console. These payloads
// are pasted into vendor conversations, so a renamed or dropped field is a
// breaking change to an artefact outside this repository.
func TestStreamEventShape(t *testing.T) {
	t.Parallel()

	clk := newTickClock()
	srv, _ := newAPI(t, func(c *api.Config) { c.Clock = clk })
	run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, nil)

	if err := srv.Publish(t.Context(), positionEvent(testIMEI, 42)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	ev := parseSSE(t, recvWithin(t, run.w.writes, "the position event"))

	occurred := testStart().Add(-3 * time.Second)
	for field, want := range map[string]any{
		"kind":        "position",
		"device_id":   testIMEI,
		"tenant_id":   "acme",
		"profile_id":  "vendor/front-rear",
		"occurred_at": occurred.Format(time.RFC3339Nano),
		"received_at": testStart().Format(time.RFC3339Nano),
		// Negative skew: the device clock is behind the gateway's. Reported as a
		// number rather than a duration string so the console can chart it.
		"clock_skew_seconds": float64(-3),
		"sequence":           float64(42),
		"lat":                22.547,
		"lon":                114.085,
		"speed_kph":          float64(60),
		"heading":            float64(90),
		"fixed":              true,
		// The count, not the bytes: an unrecognised TLV is a device-profile
		// signal, and the payload belongs in the archived frame.
		"unknown_tlvs": float64(2),
	} {
		if got := ev.data[field]; got != want {
			t.Errorf("%s = %v (%T), want %v", field, got, got, want)
		}
	}

	alarms, ok := ev.data["alarms"].([]any)
	if !ok || len(alarms) != 1 || alarms[0] != "sos" {
		t.Errorf("alarms = %v, want [\"sos\"]", ev.data["alarms"])
	}
}

// TestStreamLifecycleEventShape covers the other payload the console renders. A
// lifecycle event carries no position, and the position fields must be absent
// rather than sent as zeroes the console would draw on a map at null island.
func TestStreamLifecycleEventShape(t *testing.T) {
	t.Parallel()

	clk := newTickClock()
	srv, _ := newAPI(t, func(c *api.Config) { c.Clock = clk })
	run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, nil)

	if err := srv.Publish(t.Context(), canonical.Event{
		DeviceID:   testIMEI,
		Kind:       canonical.EventKindLifecycle,
		ReceivedAt: testStart(),
		Lifecycle:  &canonical.Lifecycle{Transition: canonical.LifecycleAuthRejected, Reason: "unknown credential"},
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	ev := parseSSE(t, recvWithin(t, run.w.writes, "the lifecycle event"))
	if ev.name != "lifecycle" {
		t.Errorf("event name = %q, want \"lifecycle\"", ev.name)
	}
	if got := ev.data["transition"]; got != "auth_rejected" {
		t.Errorf("transition = %v, want \"auth_rejected\"", got)
	}
	for _, absent := range []string{"lat", "lon", "speed_kph", "heading", "fixed", "occurred_at"} {
		if _, present := ev.data[absent]; present {
			t.Errorf("%s present on a lifecycle event: %v", absent, ev.data)
		}
	}
}

// TestStreamFilters covers the query parameters a console tab uses to watch one
// device or one kind. A filter that leaks other devices' events is a privacy
// problem as much as a usability one, and a filter that drops the events it was
// asked for makes the console look broken.
func TestStreamFilters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		query string
		// wanted is the device id of the single event expected through.
		wanted canonical.DeviceID
	}{
		{name: "no filter", query: "", wanted: otherIMEI},
		{name: "device filter", query: "?device=" + testIMEI, wanted: testIMEI},
		{name: "kind filter", query: "?kinds=position", wanted: testIMEI},
		{name: "several kinds", query: "?kinds=alarm,position", wanted: testIMEI},
		{name: "kind and device", query: "?kinds=position&device=" + testIMEI, wanted: testIMEI},
		// An empty element must not become a filter that matches nothing.
		{name: "trailing comma", query: "?kinds=position,", wanted: testIMEI},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clk := newTickClock()
			srv, _ := newAPI(t, func(c *api.Config) { c.Clock = clk })
			run := runSSE(t, srv.Handler(), "/api/v1/stream"+tc.query, clk, nil)

			// A lifecycle event for a second device, which every filter above
			// except the unfiltered one must exclude, followed by the position
			// event they must all admit. Publishing both and asserting the first
			// one through is what proves exclusion without a timing guess.
			if err := srv.Publish(t.Context(), canonical.Event{
				DeviceID: otherIMEI, Kind: canonical.EventKindLifecycle, ReceivedAt: testStart(),
				Lifecycle: &canonical.Lifecycle{Transition: canonical.LifecycleConnected},
			}); err != nil {
				t.Fatalf("Publish: %v", err)
			}
			if err := srv.Publish(t.Context(), positionEvent(testIMEI, 1)); err != nil {
				t.Fatalf("Publish: %v", err)
			}

			ev := parseSSE(t, recvWithin(t, run.w.writes, "the first admitted event"))
			if got := ev.data["device_id"]; got != string(tc.wanted) {
				t.Errorf("first event is from %v, want %q", got, tc.wanted)
			}
		})
	}
}

// TestSlowSubscriberLosesEventsRatherThanStallingThePublisher is the single most
// important property of this package.
//
// Publish is called from a device connection goroutine. If a console tab that
// stopped reading could block it, one stalled browser would back-pressure into
// device ingest and the gateway would stop reading frames off the sockets of an
// entire fleet. Events must be lost, the loss must be counted, and the publisher
// must never wait.
func TestSlowSubscriberLosesEventsRatherThanStallingThePublisher(t *testing.T) {
	t.Parallel()

	clk := newTickClock()
	srv, _ := newAPI(t, func(c *api.Config) {
		c.Clock = clk
		// One slot, so the arithmetic below is exact rather than approximate.
		c.SubscriberQueue = 1
	})

	gate := make(chan struct{})
	run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, gate)

	// The first event is taken off the queue and the handler blocks writing it,
	// which leaves the queue empty and the subscriber unable to drain.
	if err := srv.Publish(t.Context(), positionEvent(testIMEI, 1)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	recvWithin(t, run.w.writes, "the stream to block on its first write")

	// One event fills the queue; the next two have nowhere to go.
	const queued, dropped = 1, 2
	errs := make([]error, 0, queued+dropped)
	ctx := t.Context()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range queued + dropped {
			errs = append(errs, srv.Publish(ctx, positionEvent(testIMEI, uint16(i+2))))
		}
	}()
	recvWithin(t, done, "Publish to return while a console is stalled")

	for i, err := range errs {
		// A dropped event is not an error to the caller: the device connection
		// has nothing useful to do about a slow browser.
		if err != nil {
			t.Errorf("Publish %d = %v, want nil", i, err)
		}
	}
	if got := srv.Stats().EventsDropped.Load(); got != dropped {
		t.Errorf("events_dropped = %d, want %d", got, dropped)
	}
	if got := srv.Stats().EventsPublished.Load(); got != queued+dropped+1 {
		t.Errorf("events_published = %d, want %d", got, queued+dropped+1)
	}

	// Releasing the console lets the queued event through, proving the stream
	// recovers rather than being poisoned by the drop.
	run.w.release()
	recvWithin(t, run.w.writes, "the queued event once the console resumes")
}

// TestKeepaliveKeepsAnIdleStreamOpen covers the comment frame. Without it an
// idle stream is torn down by any intermediary with an idle timeout, and the
// console reconnects in a loop while showing nothing.
func TestKeepaliveKeepsAnIdleStreamOpen(t *testing.T) {
	t.Parallel()

	clk := newTickClock()
	srv, _ := newAPI(t, func(c *api.Config) {
		c.Clock = clk
		c.Keepalive = 5 * time.Second
	})
	run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, nil)

	clk.Advance(5 * time.Second)
	got := recvWithin(t, run.w.writes, "the keepalive comment")

	// A comment frame, so EventSource ignores it rather than dispatching an
	// event the console has no handler for.
	if got != ": keepalive\n\n" {
		t.Errorf("keepalive = %q, want a comment frame", got)
	}

	// It repeats: one keepalive would satisfy a proxy once and never again.
	clk.Advance(5 * time.Second)
	if second := recvWithin(t, run.w.writes, "the second keepalive"); second != ": keepalive\n\n" {
		t.Errorf("second keepalive = %q", second)
	}
}

// TestStreamEndsWhenTheClientGoesAway covers the two writes that can fail. A
// handler that ignored a write error would spin forever against a dead socket,
// holding a subscriber slot and a goroutine for a tab that closed.
func TestStreamEndsWhenTheClientGoesAway(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// provoke triggers a write on a stream that is already failing.
		provoke func(t *testing.T, srv *api.Server, clk *tickClock)
	}{
		{
			name: "on an event write",
			provoke: func(t *testing.T, srv *api.Server, _ *tickClock) {
				t.Helper()
				if err := srv.Publish(t.Context(), positionEvent(testIMEI, 1)); err != nil {
					t.Fatalf("Publish: %v", err)
				}
			},
		},
		{
			name: "on a keepalive write",
			provoke: func(t *testing.T, _ *api.Server, clk *tickClock) {
				t.Helper()
				clk.Advance(api.DefaultKeepalive)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clk := newTickClock()
			srv, _ := newAPI(t, func(c *api.Config) { c.Clock = clk })
			run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, nil)

			run.w.failWrites()
			tc.provoke(t, srv, clk)

			recvWithin(t, run.done, "the stream to end after a failed write")
			if got := srv.Stats().Subscribers.Load(); got != 0 {
				t.Errorf("subscribers = %d after the client went away, want 0", got)
			}
		})
	}
}

// TestUnrenderableEventDoesNotKillTheStream pins that one bad event costs one
// event. A device reporting a non-finite coordinate must not silently end the
// live feed for every device on the console.
func TestUnrenderableEventDoesNotKillTheStream(t *testing.T) {
	t.Parallel()

	clk := newTickClock()
	srv, _ := newAPI(t, func(c *api.Config) { c.Clock = clk })
	run := runSSE(t, srv.Handler(), "/api/v1/stream", clk, nil)

	bad := positionEvent(testIMEI, 1)
	bad.Position.Latitude = math.NaN() // JSON has no encoding for this
	if err := srv.Publish(t.Context(), bad); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := srv.Publish(t.Context(), positionEvent(otherIMEI, 2)); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	ev := parseSSE(t, recvWithin(t, run.w.writes, "the event that follows the unrenderable one"))
	if got := ev.data["device_id"]; got != otherIMEI {
		t.Errorf("device_id = %v, want the second event %q", got, otherIMEI)
	}
	// The sequence is not consumed by an event that was never sent, so the
	// console's resume point stays contiguous with what it actually received.
	if ev.id != "1" {
		t.Errorf("event id = %q, want \"1\": a dropped event must not burn an id", ev.id)
	}
}

// noFlushWriter is a ResponseWriter that cannot flush.
type noFlushWriter struct {
	hdr    http.Header
	body   bytes.Buffer
	status int
}

func (n *noFlushWriter) Header() http.Header {
	if n.hdr == nil {
		n.hdr = make(http.Header)
	}
	return n.hdr
}
func (n *noFlushWriter) Write(p []byte) (int, error) { return n.body.Write(p) }
func (n *noFlushWriter) WriteHeader(status int)      { n.status = status }

// TestStreamRefusesAWriterThatCannotFlush pins the guard that stops the handler
// subscribing to a connection it can never deliver on. Without it the request
// would hang until its context died while a subscriber slot was held open.
func TestStreamRefusesAWriterThatCannotFlush(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	w := &noFlushWriter{}
	srv.Handler().ServeHTTP(w, httptest.NewRequestWithContext(
		t.Context(), http.MethodGet, "/api/v1/stream", http.NoBody))

	if w.status != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.status, http.StatusInternalServerError)
	}
	if !strings.Contains(w.body.String(), "streaming unsupported") {
		t.Errorf("body = %q, want it to say why", w.body.String())
	}
	if got := srv.Stats().Subscribers.Load(); got != 0 {
		t.Errorf("subscribers = %d, want the refused request to hold none", got)
	}
}

// TestStreamOverRealHTTP is the same feed through a real connection, an actual
// http.Flusher and a real client. The in-process tests above use a hand-written
// ResponseWriter; this one is what proves the framing survives net/http's own
// chunked-transfer handling, which is what a browser actually reads.
func TestStreamOverRealHTTP(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/stream", http.NoBody)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", got)
	}

	// The response header only arrives after the handler flushed it, and the
	// handler subscribes before writing it, so the subscription is live here.
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
	}()

	if err := srv.Publish(ctx, positionEvent(testIMEI, 5)); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	var sawData bool
	for range 4 {
		line := recvWithin(t, lines, "an SSE line")
		if strings.HasPrefix(line, "data: ") {
			sawData = true
			if !strings.Contains(line, testIMEI) {
				t.Errorf("data line = %q, want the published device", line)
			}
			break
		}
	}
	if !sawData {
		t.Error("no data line arrived over a real connection")
	}

	// Closing the client must release the subscriber: the handler's only signal
	// is the request context, and a leak here is per abandoned browser tab.
	cancel()
	_ = resp.Body.Close()
	waitForSubscribers(t, srv, 0)
}

// waitForSubscribers waits for the subscriber count to settle, because the
// handler's teardown runs on its own goroutine after the client disconnects and
// there is no channel to observe from outside the package.
func waitForSubscribers(t *testing.T, srv *api.Server, want int64) {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for srv.Stats().Subscribers.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("subscribers = %d, want %d", srv.Stats().Subscribers.Load(), want)
		}
		// Yield rather than sleep: the teardown is already running.
		runtime.Gosched()
	}
}

// TestConcurrentPublishAndReads is the race-detector test. Publish runs on every
// device connection goroutine while operators refresh the console, so the
// subscriber map, the finding ring and the counters are all touched from many
// goroutines at once. This test exists to be run under -race.
func TestConcurrentPublishAndReads(t *testing.T) {
	t.Parallel()

	srv, reg := newAPI(t, nil)
	bindDevice(t, reg, testIMEI, "s1", testCompiledProfile())

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	const (
		streams    = 3
		publishers = 4
		readers    = 4
		perWorker  = 50
	)

	// Live subscribers, so publishing is contending with real stream writers
	// rather than with an empty subscriber map.
	for range streams {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/stream", http.NoBody)
		if err != nil {
			t.Fatalf("build stream request: %v", err)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		go func() {
			if _, cerr := io.Copy(io.Discard, resp.Body); cerr != nil {
				return // the stream ended, which is how this test tears down
			}
		}()
	}

	var wg sync.WaitGroup
	for range publishers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWorker {
				if perr := srv.Publish(ctx, positionEvent(testIMEI, uint16(i))); perr != nil {
					return
				}
			}
		}()
	}
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWorker {
				for _, path := range []string{"/api/v1/stats", "/api/v1/devices", "/api/v1/findings", "/healthz"} {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+path, http.NoBody)
					if err != nil {
						return
					}
					resp, derr := ts.Client().Do(req)
					if derr != nil {
						return
					}
					if _, cerr := io.Copy(io.Discard, resp.Body); cerr != nil {
						_ = resp.Body.Close()
						return
					}
					_ = resp.Body.Close()
				}
			}
		}()
	}

	wg.Wait()

	if got, want := srv.Stats().EventsPublished.Load(), int64(publishers*perWorker); got != want {
		t.Errorf("events_published = %d, want %d", got, want)
	}
}

// TestPublishWithNoSubscribers pins that the counter still moves when nobody is
// watching. The published count is how an operator distinguishes "the gateway is
// receiving nothing" from "the console is not subscribed".
func TestPublishWithNoSubscribers(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	if err := srv.Publish(t.Context(), positionEvent(testIMEI, 1)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if got := srv.Stats().EventsPublished.Load(); got != 1 {
		t.Errorf("events_published = %d, want 1", got)
	}
	if got := srv.Stats().EventsDropped.Load(); got != 0 {
		t.Errorf("events_dropped = %d, want 0: nobody was listening to drop it from", got)
	}
}

// The API server is wired into the gateway as an event sink. Pinning the
// interface here means a signature drift is a failure in this package rather
// than a surprise in main.go, where nothing else is under test.
var _ interface {
	Publish(ctx context.Context, ev canonical.Event) error
} = (*api.Server)(nil)
