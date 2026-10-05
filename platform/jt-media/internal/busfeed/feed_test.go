package busfeed

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/bus"
	"github.com/dashcams/platform/jt-runtime/clock"
)

const (
	testIMEI      = "861234567890123"
	otherIMEI     = "861234567890124"
	testTenant    = "default"
	testInterval  = 2 * time.Second
	receiveBudget = 10 * time.Second
)

func testStart() time.Time { return time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC) }

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// fakeSource hands the Feed an exact sequence of snapshots. A real hub cannot
// be made to show a stream vanishing and reappearing between two consecutive
// observations on demand, and that transition is the one this feed exists to
// get right.
type fakeSource struct {
	mu    sync.Mutex
	infos []hub.StreamInfo
}

func (s *fakeSource) Streams() []hub.StreamInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]hub.StreamInfo, len(s.infos))
	copy(out, s.infos)
	return out
}

func (s *fakeSource) set(infos ...hub.StreamInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.infos = infos
}

// flakyBus fails every publish while broken is set, so a broker outage and its
// recovery can be exercised without a broker.
type flakyBus struct {
	bus.Bus
	broken atomic.Bool
}

var errBrokerDown = errors.New("broker down")

func (b *flakyBus) Publish(ctx context.Context, subject string, payload []byte) error {
	if b.broken.Load() {
		return errBrokerDown
	}
	return b.Bus.Publish(ctx, subject, payload)
}

// received is one delivered message with the subject it arrived on.
type received struct {
	subject string
	env     StreamEnvelope
}

// harness wires a Feed to a MemoryBus and collects what it publishes.
type harness struct {
	t    *testing.T
	clk  *clock.Fake
	mem  *bus.MemoryBus
	bus  *flakyBus
	src  *fakeSource
	feed *Feed
	msgs chan received
	errs chan error
}

func newHarness(t *testing.T, mutate func(*Config)) *harness {
	t.Helper()

	h := &harness{
		t:    t,
		clk:  clock.NewFake(testStart()),
		mem:  bus.NewMemoryBus(bus.MemoryConfig{}),
		src:  &fakeSource{},
		msgs: make(chan received, 128),
		errs: make(chan error, 8),
	}
	h.bus = &flakyBus{Bus: h.mem}

	ctx := t.Context()
	// The collector decodes on the bus's goroutine, so a decode failure is
	// carried back to the test goroutine rather than failing from here: t.Fatal
	// outside the test goroutine does not fail the test it belongs to.
	sub, err := h.mem.Subscribe(ctx, bus.SubjectAllEvents,
		bus.SubscribeOptions{Delivery: bus.DeliveryEphemeral},
		func(_ context.Context, msg bus.Message) error {
			env, derr := DecodeStreamEvent(msg.Payload)
			if derr != nil {
				// A payload that will not decode will never decode, so it is
				// acknowledged and reported to the test goroutine rather than
				// negatively acknowledged into an endless redelivery.
				h.errs <- derr
				return nil //nolint:nilerr // an undecodable payload must not be retried forever
			}
			h.msgs <- received{subject: msg.Subject, env: env}
			return nil
		})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	t.Cleanup(func() {
		if uerr := sub.Unsubscribe(); uerr != nil {
			t.Errorf("unsubscribe: %v", uerr)
		}
	})

	cfg := Config{
		Bus:      h.bus,
		Source:   h.src,
		TenantID: testTenant,
		Node:     sampleNode(),
		Interval: testInterval,
		Clock:    h.clk,
		Logger:   discardLogger(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	h.feed, err = New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

// start runs the Feed and blocks until its first observation is published.
func (h *harness) start() {
	h.t.Helper()
	if err := h.feed.Start(h.t.Context()); err != nil {
		h.t.Fatalf("Start: %v", err)
	}
	h.t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), receiveBudget)
		defer cancel()
		if cerr := h.feed.Close(closeCtx); cerr != nil {
			h.t.Errorf("close feed: %v", cerr)
		}
	})
	<-h.feed.Ready()
}

// tick advances the clock by one interval and returns once the observation it
// triggered has finished.
//
// Waiting is what makes every assertion after it ordered rather than hopeful.
// The observation counter is incremented after the tick's last publish, and
// MemoryBus queues a message before Publish returns, so anything the Feed
// published for this tick is already queued by the time tick returns. It also
// keeps a second advance from discarding a tick the Feed has not consumed yet,
// which a fake ticker's single-slot channel would silently do.
func (h *harness) tick() {
	h.t.Helper()

	before := h.feed.Stats().Observations
	h.clk.Advance(testInterval)
	deadline := time.Now().Add(receiveBudget)
	for h.feed.Stats().Observations == before {
		if time.Now().After(deadline) {
			h.t.Fatal("the feed did not complete an observation after a tick")
		}
		runtime.Gosched()
	}
}

// recv collects exactly n messages, failing on a decode error or a stall.
func (h *harness) recv(n int) []received {
	h.t.Helper()

	out := make([]received, 0, n)
	deadline := time.NewTimer(receiveBudget)
	defer deadline.Stop()
	for range n {
		select {
		case msg := <-h.msgs:
			out = append(out, msg)
		case err := <-h.errs:
			h.t.Fatalf("collector could not decode a payload: %v", err)
		case <-deadline.C:
			h.t.Fatalf("timed out after %d of %d messages: %+v", len(out), n, out)
		}
	}
	return out
}

// expectSilence proves nothing was published. It is checked by round-tripping a
// sentinel publish through the same subscription rather than by waiting: if the
// sentinel arrives first, everything the Feed published before it has too.
func (h *harness) expectSilence() {
	h.t.Helper()

	env := sampleEnvelope(KindStreamEnded, ReasonNodeShutdown)
	env.DeviceID = "000000000000000"
	payload, err := EncodeStreamEvent(env)
	if err != nil {
		h.t.Fatalf("encode sentinel: %v", err)
	}
	subject, err := bus.EventSubject(testTenant, "000000000000000", bus.EventTopicMedia)
	if err != nil {
		h.t.Fatalf("sentinel subject: %v", err)
	}
	if perr := h.mem.Publish(h.t.Context(), subject, payload); perr != nil {
		h.t.Fatalf("publish sentinel: %v", perr)
	}
	got := h.recv(1)
	if got[0].env.DeviceID != "000000000000000" {
		h.t.Fatalf("expected silence, got %+v", got[0].env)
	}
}

// info builds a hub snapshot for a live stream.
func info(terminal string, channel uint8, started time.Time) hub.StreamInfo {
	return hub.StreamInfo{
		Key:         hub.StreamKey{TerminalID: terminal, Channel: channel},
		TerminalID:  terminal,
		Channel:     channel,
		Codec:       "h264",
		HasVideo:    true,
		FLVCapable:  true,
		StartedAt:   started,
		LastFrameAt: started,
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
		want error
	}{
		{
			name: "no bus",
			cfg:  Config{Source: &fakeSource{}, TenantID: testTenant, Node: NodeWire{ID: "media-1"}},
			want: ErrNoBus,
		},
		{
			name: "no source",
			cfg: Config{
				Bus: bus.NewMemoryBus(bus.MemoryConfig{}), TenantID: testTenant,
				Node: NodeWire{ID: "media-1"},
			},
			want: ErrNoSource,
		},
		{
			name: "empty tenant",
			cfg: Config{
				Bus: bus.NewMemoryBus(bus.MemoryConfig{}), Source: &fakeSource{},
				Node: NodeWire{ID: "media-1"},
			},
			want: bus.ErrInvalidSubject,
		},
		{
			name: "tenant with a dot would split into extra subject tokens",
			cfg: Config{
				Bus: bus.NewMemoryBus(bus.MemoryConfig{}), Source: &fakeSource{},
				TenantID: "acme.eu", Node: NodeWire{ID: "media-1"},
			},
			want: bus.ErrInvalidSubject,
		},
		{
			name: "node id with a dot",
			cfg: Config{
				Bus: bus.NewMemoryBus(bus.MemoryConfig{}), Source: &fakeSource{},
				TenantID: testTenant, Node: NodeWire{ID: "media-1.local"},
			},
			want: bus.ErrInvalidSubject,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f, err := New(tc.cfg)
			if err == nil {
				t.Fatalf("New = %v, want error %v", f, tc.want)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("error %v does not wrap %v", err, tc.want)
			}
		})
	}
}

func TestNewAppliesDefaults(t *testing.T) {
	t.Parallel()

	f, err := New(Config{
		Bus:      bus.NewMemoryBus(bus.MemoryConfig{}),
		Source:   &fakeSource{},
		TenantID: testTenant,
		Node:     NodeWire{ID: "media-1"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if f.cfg.Interval != DefaultInterval {
		t.Errorf("Interval = %v, want %v", f.cfg.Interval, DefaultInterval)
	}
	if f.cfg.PublishTimeout != DefaultPublishTimeout {
		t.Errorf("PublishTimeout = %v, want %v", f.cfg.PublishTimeout, DefaultPublishTimeout)
	}
	if f.cfg.ShutdownTimeout != DefaultShutdownTimeout {
		t.Errorf("ShutdownTimeout = %v, want %v", f.cfg.ShutdownTimeout, DefaultShutdownTimeout)
	}
	if f.cfg.Clock == nil || f.cfg.Logger == nil {
		t.Error("clock and logger must default rather than stay nil")
	}
}

// TestFeedAnnouncesStreamsLiveAtStart covers the case a media node restarting
// into a fleet that is already streaming produces: the Feed must announce what
// is live now, not wait an interval to notice it.
func TestFeedAnnouncesStreamsLiveAtStart(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.src.set(info(testIMEI, 1, testStart()))
	h.start()

	got := h.recv(1)
	if got[0].subject != "evt.default."+testIMEI+".media" {
		t.Errorf("subject = %q", got[0].subject)
	}
	if got[0].env.Kind != KindStreamStarted {
		t.Errorf("kind = %q, want %q", got[0].env.Kind, KindStreamStarted)
	}
	if got[0].env.Node.ID != sampleNode().ID {
		t.Errorf("node id = %q, want %q", got[0].env.Node.ID, sampleNode().ID)
	}
	if got[0].env.Node.IngestTCPPort != sampleNode().IngestTCPPort {
		t.Errorf("ingest port = %d, want %d", got[0].env.Node.IngestTCPPort, sampleNode().IngestTCPPort)
	}
	if got[0].env.Stream.Channel != 1 {
		t.Errorf("channel = %d, want 1", got[0].env.Stream.Channel)
	}
	if !got[0].env.ObservedAt.Equal(testStart()) {
		t.Errorf("observed_at = %v, want the injected clock's %v", got[0].env.ObservedAt, testStart())
	}
}

func TestFeedLifecycle(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.start()
	h.expectSilence()

	// A stream appears.
	h.src.set(info(testIMEI, 1, testStart()))
	h.tick()
	if got := h.recv(1); got[0].env.Kind != KindStreamStarted {
		t.Fatalf("kind = %q, want %q", got[0].env.Kind, KindStreamStarted)
	}

	// Counters advance and nothing else does: no message is worth spending.
	busy := info(testIMEI, 1, testStart())
	busy.Frames = 500
	busy.Bytes = 1 << 20
	busy.KeyFrames = 10
	busy.LastFrameAt = testStart().Add(20 * time.Second)
	h.src.set(busy)
	h.tick()
	h.expectSilence()

	// A viewer joins: the stream's shape changed, so it is announced, and the
	// counters accumulated in silence ride along with it.
	watched := busy
	watched.Subscribers = 1
	h.src.set(watched)
	h.tick()
	got := h.recv(1)
	if got[0].env.Kind != KindStreamUpdated {
		t.Fatalf("kind = %q, want %q", got[0].env.Kind, KindStreamUpdated)
	}
	if got[0].env.Stream.Subscribers != 1 {
		t.Errorf("subscribers = %d, want 1", got[0].env.Stream.Subscribers)
	}
	if got[0].env.Stream.Frames != 500 {
		t.Errorf("frames = %d, want the silently accumulated 500", got[0].env.Stream.Frames)
	}

	// The stream disappears.
	h.src.set()
	h.tick()
	got = h.recv(1)
	if got[0].env.Kind != KindStreamEnded {
		t.Fatalf("kind = %q, want %q", got[0].env.Kind, KindStreamEnded)
	}
	if got[0].env.Reason != ReasonGone {
		t.Errorf("reason = %q, want %q", got[0].env.Reason, ReasonGone)
	}
	if got[0].env.Stream.Frames != 500 {
		t.Errorf("final counters lost: frames = %d, want 500", got[0].env.Stream.Frames)
	}

	// A stream that already ended is not announced again on every later tick.
	h.tick()
	h.expectSilence()

	stats := h.feed.Stats()
	if stats.Started != 1 || stats.Updated != 1 || stats.Ended != 1 {
		t.Errorf("stats = %+v, want 1 of each transition", stats)
	}
	if stats.Published != stats.Started+stats.Updated+stats.Ended {
		t.Errorf("published %d does not equal the sum of transitions in %+v", stats.Published, stats)
	}
	if stats.Failed != 0 || stats.Rejected != 0 {
		t.Errorf("stats = %+v, want no failures or rejections", stats)
	}
	if stats.Observations < 5 {
		t.Errorf("observations = %d, want at least the five ticks taken", stats.Observations)
	}
}

// TestFeedShapeChanges pins exactly which fields are worth a message. The
// counters are deliberately absent from this table: including them would make
// the Feed emit one message per stream per tick forever.
func TestFeedShapeChanges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*hub.StreamInfo)
		want   bool
	}{
		{name: "codec established", mutate: func(i *hub.StreamInfo) { i.Codec = "h265" }, want: true},
		{name: "audio appears", mutate: func(i *hub.StreamInfo) { i.HasAudio = true }, want: true},
		{name: "video appears", mutate: func(i *hub.StreamInfo) { i.HasVideo = false }, want: true},
		{name: "flv capability", mutate: func(i *hub.StreamInfo) { i.FLVCapable = false }, want: true},
		{name: "viewer joins", mutate: func(i *hub.StreamInfo) { i.Subscribers = 3 }, want: true},
		{name: "frames", mutate: func(i *hub.StreamInfo) { i.Frames = 9 }, want: false},
		{name: "key frames", mutate: func(i *hub.StreamInfo) { i.KeyFrames = 9 }, want: false},
		{name: "bytes", mutate: func(i *hub.StreamInfo) { i.Bytes = 9 }, want: false},
		{name: "dropped frames", mutate: func(i *hub.StreamInfo) { i.DroppedFrames = 9 }, want: false},
		{
			name:   "last frame time",
			mutate: func(i *hub.StreamInfo) { i.LastFrameAt = i.LastFrameAt.Add(time.Minute) },
			want:   false,
		},
		{name: "nothing", mutate: func(*hub.StreamInfo) {}, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prev := info(testIMEI, 1, testStart())
			next := prev
			tc.mutate(&next)
			if got := shapeChanged(prev, next); got != tc.want {
				t.Errorf("shapeChanged = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestFeedAnnouncesReconnectAsEndThenStart is the transition a device dropping
// and redialling produces. Without the explicit end, a consumer would carry the
// dead stream's start time and counters forward and never learn there is a seam
// in what it was following.
func TestFeedAnnouncesReconnectAsEndThenStart(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.src.set(info(testIMEI, 1, testStart()))
	h.start()
	h.recv(1)

	restarted := info(testIMEI, 1, testStart().Add(time.Minute))
	h.src.set(restarted)
	h.tick()

	got := h.recv(2)
	if got[0].env.Kind != KindStreamEnded || got[0].env.Reason != ReasonRestarted {
		t.Errorf("first message = %q/%q, want %q/%q",
			got[0].env.Kind, got[0].env.Reason, KindStreamEnded, ReasonRestarted)
	}
	if !got[0].env.Stream.StartedAt.Equal(testStart()) {
		t.Errorf("the end must describe the old stream, got started_at %v", got[0].env.Stream.StartedAt)
	}
	if got[1].env.Kind != KindStreamStarted {
		t.Errorf("second message = %q, want %q", got[1].env.Kind, KindStreamStarted)
	}
	if !got[1].env.Stream.StartedAt.Equal(restarted.StartedAt) {
		t.Errorf("the start must describe the new stream, got started_at %v", got[1].env.Stream.StartedAt)
	}

	// The new generation is now the one being tracked, so nothing repeats.
	h.tick()
	h.expectSilence()
}

// TestFeedNeverPublishesAnUnroutableStream is the security property: a terminal
// identifier that is not a device token must not reach a subject, because one
// containing a dot or a wildcard would widen a subscription across a tenant
// boundary.
func TestFeedNeverPublishesAnUnroutableStream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		terminal string
	}{
		{name: "demo identifier", terminal: "demo0"},
		{name: "dot would split the subject", terminal: "8612345.7890123"},
		{name: "wildcard would widen the subscription", terminal: "*"},
		{name: "trailing wildcard would match a whole tenant", terminal: ">"},
		{name: "short identifier is not an imei", terminal: "12345"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.src.set(info(tc.terminal, 1, testStart()))
			h.start()
			h.expectSilence()

			// Still silent while live, and silent when it ends: no start was
			// announced, so an end would be the first a consumer heard of it.
			h.tick()
			h.expectSilence()
			h.src.set()
			h.tick()
			h.expectSilence()

			if stats := h.feed.Stats(); stats.Rejected == 0 || stats.Published != 0 {
				t.Errorf("stats = %+v, want rejections and no publishes", stats)
			}
		})
	}
}

// TestFeedMixesRoutableAndUnroutableStreams proves one bad device does not mute
// the good ones sharing the node.
func TestFeedMixesRoutableAndUnroutableStreams(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.src.set(info("demo0", 1, testStart()), info(testIMEI, 2, testStart()))
	h.start()

	got := h.recv(1)
	if got[0].env.DeviceID != testIMEI {
		t.Fatalf("device id = %q, want the routable %q", got[0].env.DeviceID, testIMEI)
	}
	h.expectSilence()

	if stats := h.feed.Stats(); stats.Rejected != 1 || stats.Started != 1 {
		t.Errorf("stats = %+v, want one rejection and one start", stats)
	}
}

// TestFeedRetriesAfterABrokerOutage is why a failed publish does not advance
// the Feed's memory: the transition is re-derived from the next snapshot rather
// than being lost with the message that could not be sent.
func TestFeedRetriesAfterABrokerOutage(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.bus.broken.Store(true)
	h.src.set(info(testIMEI, 1, testStart()))
	h.start()
	h.expectSilence()

	// Several ticks pass with the broker down. Nothing is published and nothing
	// is remembered as published.
	h.tick()
	h.expectSilence()
	if stats := h.feed.Stats(); stats.Failed < 2 || stats.Published != 0 {
		t.Fatalf("stats = %+v, want failures and no publishes", stats)
	}

	h.bus.broken.Store(false)
	h.tick()
	got := h.recv(1)
	if got[0].env.Kind != KindStreamStarted {
		t.Errorf("kind = %q, want the retried %q", got[0].env.Kind, KindStreamStarted)
	}

	// And exactly once: the retry must not also re-announce on later ticks.
	h.tick()
	h.expectSilence()
}

// TestFeedRetriesAFailedEnd covers the same retry rule on the transition that
// matters most, because an end that is lost leaves a consumer sending viewers
// to a node with no frames.
func TestFeedRetriesAFailedEnd(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.src.set(info(testIMEI, 1, testStart()))
	h.start()
	h.recv(1)

	h.bus.broken.Store(true)
	h.src.set()
	h.tick()
	h.expectSilence()

	h.bus.broken.Store(false)
	h.tick()
	got := h.recv(1)
	if got[0].env.Kind != KindStreamEnded || got[0].env.Reason != ReasonGone {
		t.Errorf("message = %q/%q, want %q/%q",
			got[0].env.Kind, got[0].env.Reason, KindStreamEnded, ReasonGone)
	}
}

// TestFeedCloseEndsEveryLiveStream is the restart-safety property: a media node
// that goes away without saying so leaves every consumer believing its streams
// are still playable.
func TestFeedCloseEndsEveryLiveStream(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.src.set(info(testIMEI, 1, testStart()), info(otherIMEI, 4, testStart()))
	h.start()
	h.recv(2)

	closeCtx, cancel := context.WithTimeout(t.Context(), receiveBudget)
	defer cancel()
	if err := h.feed.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	got := h.recv(2)
	// The end announcements iterate a map, so assert on the set rather than on
	// an order the implementation does not promise.
	devices := []string{got[0].env.DeviceID, got[1].env.DeviceID}
	sort.Strings(devices)
	if devices[0] != testIMEI || devices[1] != otherIMEI {
		t.Errorf("ended devices = %v, want both live streams", devices)
	}
	for _, m := range got {
		if m.env.Kind != KindStreamEnded || m.env.Reason != ReasonNodeShutdown {
			t.Errorf("message = %q/%q, want %q/%q",
				m.env.Kind, m.env.Reason, KindStreamEnded, ReasonNodeShutdown)
		}
	}

	// Close is idempotent and announces nothing a second time.
	if err := h.feed.Close(closeCtx); err != nil {
		t.Errorf("second Close: %v", err)
	}
	h.expectSilence()
}

// TestFeedEndsEveryLiveStreamOnContextCancellation is the safety net for a
// caller who wired the signal context straight in: the end announcements still
// go out, under a context detached from the dead one.
func TestFeedEndsEveryLiveStreamOnContextCancellation(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.src.set(info(testIMEI, 1, testStart()))

	ctx, cancel := context.WithCancel(t.Context())
	if err := h.feed.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-h.feed.Ready()
	h.recv(1)

	cancel()
	got := h.recv(1)
	if got[0].env.Kind != KindStreamEnded || got[0].env.Reason != ReasonNodeShutdown {
		t.Errorf("message = %q/%q, want %q/%q",
			got[0].env.Kind, got[0].env.Reason, KindStreamEnded, ReasonNodeShutdown)
	}

	// Close on an already-exited Feed returns without blocking.
	closeCtx, ccancel := context.WithTimeout(context.Background(), receiveBudget)
	defer ccancel()
	if err := h.feed.Close(closeCtx); err != nil {
		t.Errorf("Close after cancellation: %v", err)
	}
}

// TestFeedCloseHonoursItsDeadline proves a shutdown cannot be hung by a broker
// that has accepted the connection and then gone quiet. The Feed's goroutine is
// parked inside a publish when Close is called, so Close cannot be handing the
// work over to it — it has to give up on its own deadline instead.
func TestFeedCloseHonoursItsDeadline(t *testing.T) {
	t.Parallel()

	bb := &blockingBus{entered: make(chan struct{}), release: make(chan struct{})}
	h := newHarness(t, func(cfg *Config) {
		cfg.Bus = bb
		// A hung broker, not a slow one: without this the publish would give up
		// on its own timeout and the Feed would never be parked when Close
		// arrives, which is the situation under test.
		cfg.PublishTimeout = time.Hour
	})
	h.src.set(info(testIMEI, 1, testStart()))
	if err := h.feed.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-bb.entered

	closeCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.feed.Close(closeCtx); !errors.Is(err, context.Canceled) {
		t.Errorf("Close = %v, want context.Canceled", err)
	}

	// Releasing the broker lets the Feed reach its shutdown path, and a second
	// Close with a real budget then observes it terminate.
	close(bb.release)
	drainCtx, dcancel := context.WithTimeout(t.Context(), receiveBudget)
	defer dcancel()
	if err := h.feed.Close(drainCtx); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// blockingBus never returns from its first publish until it is released,
// standing in for a broker that has accepted the TCP connection and then gone
// quiet. entered closes when the Feed's goroutine is parked inside it.
type blockingBus struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockingBus) Publish(ctx context.Context, _ string, _ []byte) error {
	b.once.Do(func() { close(b.entered) })
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (*blockingBus) Subscribe(context.Context, string, bus.SubscribeOptions, bus.Handler) (bus.Subscription, error) {
	return nil, bus.ErrBusClosed
}
func (*blockingBus) Drain(context.Context) error { return nil }
func (*blockingBus) Close() error                { return nil }

func TestFeedStartIsSingleUse(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	h.start()

	if err := h.feed.Start(t.Context()); !errors.Is(err, ErrStarted) {
		t.Errorf("second Start = %v, want %v", err, ErrStarted)
	}

	closeCtx, cancel := context.WithTimeout(t.Context(), receiveBudget)
	defer cancel()
	if err := h.feed.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := h.feed.Start(t.Context()); !errors.Is(err, ErrStarted) {
		t.Errorf("Start after Close = %v, want %v", err, ErrStarted)
	}
}

func TestFeedCloseWithoutStart(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	if err := h.feed.Close(t.Context()); err != nil {
		t.Errorf("Close on an unstarted feed = %v, want nil", err)
	}
	if stats := h.feed.Stats(); stats != (Stats{}) {
		t.Errorf("stats = %+v, want the zero value", stats)
	}
}

// TestFeedAgainstARealHub is the integration check: the diff is driven by an
// actual hub rather than by handcrafted snapshots, so a change to StreamInfo's
// meaning shows up here.
func TestFeedAgainstARealHub(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	hb := hub.New(hub.Config{}, h.clk)
	t.Cleanup(func() {
		if cerr := hb.Close(); cerr != nil {
			t.Errorf("close hub: %v", cerr)
		}
	})

	feed, err := New(Config{
		Bus:      h.bus,
		Source:   hb,
		TenantID: testTenant,
		Node:     sampleNode(),
		Interval: testInterval,
		Clock:    h.clk,
		Logger:   discardLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.feed = feed
	h.start()
	h.expectSilence()

	pub, err := hb.Publisher(t.Context(), hub.StreamKey{TerminalID: testIMEI, Channel: 1})
	if err != nil {
		t.Fatalf("Publisher: %v", err)
	}
	frame := mediatest.VideoFrame(au.CodecH264, 0, true, 512)
	frame.Params = mediatest.H264Params(1280, 720)
	if perr := pub.Publish(t.Context(), frame); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}

	h.tick()
	got := h.recv(1)
	if got[0].env.Kind != KindStreamStarted {
		t.Fatalf("kind = %q, want %q", got[0].env.Kind, KindStreamStarted)
	}
	if got[0].env.Stream.Codec != "h264" || !got[0].env.Stream.HasVideo || !got[0].env.Stream.FLVCapable {
		t.Errorf("stream = %+v, want an FLV-capable h264 video stream", got[0].env.Stream)
	}
	if got[0].env.Stream.Frames != 1 || got[0].env.Stream.KeyFrames != 1 {
		t.Errorf("counters = %d frames / %d key frames, want 1 and 1",
			got[0].env.Stream.Frames, got[0].env.Stream.KeyFrames)
	}

	if cerr := pub.Close(); cerr != nil {
		t.Fatalf("publisher Close: %v", cerr)
	}
	h.tick()
	got = h.recv(1)
	if got[0].env.Kind != KindStreamEnded || got[0].env.Reason != ReasonGone {
		t.Errorf("message = %q/%q, want %q/%q",
			got[0].env.Kind, got[0].env.Reason, KindStreamEnded, ReasonGone)
	}
}
