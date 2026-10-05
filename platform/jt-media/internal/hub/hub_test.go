package hub_test

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
)

func testHub(t *testing.T, cfg hub.Config) *hub.Hub {
	t.Helper()
	h := hub.New(cfg, clock.NewFake(time.Unix(1700000000, 0)))
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func videoFrame(pts time.Duration, key bool) *hub.Frame {
	return &hub.Frame{
		Kind:  hub.KindVideo,
		Codec: au.CodecH264,
		PTS:   pts,
		DTS:   pts,
		Key:   key,
		Data:  []byte{0x00, 0x00, 0x00, 0x02, 0x65, byte(pts / time.Millisecond)},
	}
}

// publish hands a frame to the publisher, failing the test on error.
func publish(t *testing.T, pub *hub.Publisher, f *hub.Frame) {
	t.Helper()
	if err := pub.Publish(context.Background(), f); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
}

// recordSink collects frames. It is the simplest possible [hub.Sink], which is
// itself the point: a delivery transport is two methods.
type recordSink struct {
	mu     sync.Mutex
	frames []*hub.Frame
	closed bool
	// block, when non-nil, is waited on before each write, which is how a
	// stalled browser is simulated.
	block <-chan struct{}
	// err, when non-nil, is returned from the first write.
	err error
	// wrote is signalled after every accepted write, so a test can wait on
	// delivery happening rather than poll a wall clock for it.
	wrote chan struct{}
	// ctxs receives the context of the first write. The hub passes the
	// subscription's own context, which is the only handle a test has on it.
	ctxs chan context.Context
	// entered is signalled just before a write parks on block, so a test can
	// wait for the sink to be genuinely wedged instead of assuming it is.
	entered chan struct{}
}

func (r *recordSink) WriteFrame(ctx context.Context, f *hub.Frame) error {
	if r.ctxs != nil {
		select {
		case r.ctxs <- ctx:
		default:
		}
	}
	if r.block != nil {
		if r.entered != nil {
			select {
			case r.entered <- struct{}{}:
			default:
			}
		}
		<-r.block
	}
	if r.err != nil {
		return r.err
	}
	r.mu.Lock()
	r.frames = append(r.frames, f)
	r.mu.Unlock()

	if r.wrote != nil {
		// Non-blocking: the channel is a wake-up, not a queue. A waiter that is
		// already awake does not need a second nudge, and a sink must never
		// block on whether anyone is listening.
		select {
		case r.wrote <- struct{}{}:
		default:
		}
	}
	return nil
}

func (r *recordSink) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return nil
}

func (r *recordSink) snapshot() []*hub.Frame {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*hub.Frame, len(r.frames))
	copy(out, r.frames)
	return out
}

func (r *recordSink) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// waitFor polls until cond holds, failing the test rather than hanging
// forever. Polling is used rather than the fake clock because what is being
// awaited is another goroutine's progress, not the passage of time.
// waitFrames blocks until the sink has accepted at least n frames.
//
// Event-driven rather than polled. The delivery it waits on is genuinely
// asynchronous — real publisher and subscriber goroutines — so it cannot be
// driven by the fake clock; but waiting on the write itself, instead of
// spinning against a two-second wall-clock budget, is what stops this test from
// failing purely because the machine was busy running the rest of the suite.
func waitFrames(t *testing.T, what string, sink *recordSink, n int) {
	t.Helper()

	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()

	for {
		if len(sink.snapshot()) >= n {
			return
		}
		select {
		case <-sink.wrote:
		case <-timeout.C:
			t.Fatalf("timed out waiting for %s: got %d of %d frames", what, len(sink.snapshot()), n)
		}
	}
}

// waitForPTS blocks until the sink has been handed the frame with this
// presentation timestamp.
//
// Waiting for a *specific* frame rather than for a count is what makes a
// delivery assertion independent of the scheduler. How many frames a subscriber
// catches during a burst depends entirely on when its goroutine happened to
// run; that a frame published into a queue known to be empty arrives is a
// property of the hub alone. The frame is matched by timestamp rather than by
// pointer because the hub hands a joiner a copy carrying the parameter sets.
func waitForPTS(t *testing.T, what string, sink *recordSink, pts time.Duration) {
	t.Helper()

	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()

	has := func() bool {
		for _, f := range sink.snapshot() {
			if f.PTS == pts {
				return true
			}
		}
		return false
	}
	for {
		if has() {
			return
		}
		select {
		case <-sink.wrote:
		case <-timeout.C:
			t.Fatalf("timed out waiting for %s: frame at %v never arrived", what, pts)
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestGOPCacheDeliversKeyFrameFirstToLateSubscriber(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "864000000000001", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	params := &au.ParamSets{SPS: []byte{0x67, 0x42}, PPS: []byte{0x68, 0xCE}}

	// A key frame, three inter frames, then the subscriber joins mid-GOP.
	first := videoFrame(0, true)
	first.Params = params
	publish(t, pub, first)
	for i := 1; i <= 3; i++ {
		publish(t, pub, videoFrame(time.Duration(i)*40*time.Millisecond, false))
	}

	stream, ok := h.Stream(pub.Key())
	if !ok {
		t.Fatal("Stream() not found")
	}
	sink := &recordSink{}
	cancel, err := stream.Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()

	waitFor(t, "the GOP backlog", func() bool { return len(sink.snapshot()) == 4 })

	got := sink.snapshot()
	if !got[0].Key {
		t.Error("first frame delivered is not a key frame; a viewer would see nothing until the next one")
	}
	if got[0].Params == nil {
		t.Error("first frame carries no parameter sets; the muxer cannot write a header")
	}
	if !got[0].Params.Equal(params) {
		t.Error("first frame carries the wrong parameter sets")
	}
	if got[0].PTS != 0 || got[3].PTS != 120*time.Millisecond {
		t.Errorf("backlog timestamps = %v..%v, want the whole GOP in order", got[0].PTS, got[3].PTS)
	}

	// Live frames continue after the backlog, in order.
	publish(t, pub, videoFrame(160*time.Millisecond, false))
	waitFor(t, "the live frame", func() bool { return len(sink.snapshot()) == 5 })
	if got := sink.snapshot()[4].PTS; got != 160*time.Millisecond {
		t.Errorf("live frame PTS = %v, want 160ms", got)
	}
}

func TestGOPCacheResetsOnKeyFrame(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "dev", Channel: 0})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}

	for i := range 10 {
		f := videoFrame(time.Duration(i)*40*time.Millisecond, i%5 == 0)
		publish(t, pub, f)
	}
	if got := pub.Info().GOPFrames; got != 5 {
		t.Errorf("GOPFrames = %d, want 5 (only the current group of pictures is retained)", got)
	}
}

func TestSubscriberJoiningBeforeFirstKeyFrameGetsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "dev", Channel: 0})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	publish(t, pub, videoFrame(0, false))

	sink := &recordSink{}
	cancel, err := pub.Stream().Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()

	publish(t, pub, videoFrame(40*time.Millisecond, true))
	waitFor(t, "the first key frame", func() bool { return len(sink.snapshot()) == 1 })
	got := sink.snapshot()
	if len(got) != 1 || !got[0].Key {
		t.Fatalf("delivered %d frames, want exactly the key frame", len(got))
	}
}

func TestSlowSubscriberIsDroppedForwardAndNeverBlocksThePublisher(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{QueueFrames: 4})

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "slow", Channel: 2})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}

	release := make(chan struct{})
	// Unwedging must be idempotent and must happen on EVERY exit path. Without
	// this, an assertion failure below deadlocks instead of reporting: t.Fatalf
	// unwinds into the deferred cancel, which waits for the subscriber
	// goroutine, which is still blocked inside the wedged sink. A test that
	// hangs on failure costs a CI timeout and tells nobody why.
	var releaseOnce sync.Once
	unwedge := func() { releaseOnce.Do(func() { close(release) }) }

	slow := &recordSink{block: release, wrote: make(chan struct{}, 1), entered: make(chan struct{}, 1)}
	fast := &recordSink{wrote: make(chan struct{}, 1)}

	stream := pub.Stream()
	slowCancel, err := stream.Subscribe(ctx, slow)
	if err != nil {
		t.Fatalf("Subscribe(slow) error = %v", err)
	}
	defer slowCancel()
	// Registered after slowCancel so it runs BEFORE it: defers unwind last in,
	// first out, and the subscriber cannot exit until the sink is released.
	defer unwedge()

	// Wedge the slow sink on a known frame before anything else happens.
	//
	// Waiting for it to be inside the write is what makes the resumption
	// assertion at the end sound. Without it the sink might never have been
	// scheduled during the burst, in which case the final overflow drains its
	// queue, releasing it delivers nothing, and the test waits out its timeout
	// on a scheduling accident rather than on the hub.
	first := videoFrame(0, true)
	first.Params = &au.ParamSets{SPS: []byte{0x67}, PPS: []byte{0x68}}
	publish(t, pub, first)
	select {
	case <-slow.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the slow sink was never handed a frame to wedge on")
	}

	fastCancel, err := stream.Subscribe(ctx, fast)
	if err != nil {
		t.Fatalf("Subscribe(fast) error = %v", err)
	}
	defer fastCancel()

	// Publish far more than the queue depth while the slow sink is wedged. The
	// deadline is the assertion: a publisher that blocks on a consumer would
	// never finish, and this is what one stalled browser stalling a device
	// would look like.
	const total = 500
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; i <= total; i++ {
			if perr := pub.Publish(ctx, videoFrame(time.Duration(i)*40*time.Millisecond, i%25 == 0)); perr != nil {
				return
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("publisher blocked on a slow consumer")
	}

	info := pub.Info()
	if info.Frames != total+1 {
		t.Errorf("Frames = %d, want %d", info.Frames, total+1)
	}
	if info.DroppedFrames == 0 {
		t.Error("no frames dropped for the slow subscriber; the queue is not bounded")
	}

	// The wedged subscriber has recorded nothing: it is still parked inside its
	// first write, which is what "stalled" means here.
	if got := len(slow.snapshot()); got != 0 {
		t.Fatalf("wedged subscriber recorded %d frames while blocked", got)
	}

	// A stalled consumer does not stall a healthy one.
	//
	// This is asserted with frames published *after* the burst, not with what
	// the fast subscriber caught during it. Nothing about the burst is
	// schedulable: under GOMAXPROCS=1 the publishing goroutine can run all 500
	// frames before either subscriber is scheduled once, and because the last
	// overflow drains a queue and waits for the next key frame, both sinks
	// legitimately end up holding nothing. A test that asserted on that count
	// spent thirty seconds in its timeout to report a scheduling accident.
	//
	// A subscriber attached now starts with an empty queue, and each frame is
	// waited for before the next is published, so the queue is never full when
	// a frame is offered and every one of them must be delivered. That makes
	// the assertion a statement about the hub rather than about the machine.
	healthy := &recordSink{wrote: make(chan struct{}, 1)}
	healthyCancel, err := stream.Subscribe(ctx, healthy)
	if err != nil {
		t.Fatalf("Subscribe(healthy) error = %v", err)
	}
	defer healthyCancel()

	const after = 5
	for i := range after {
		pts := time.Duration(total+1+i) * 40 * time.Millisecond
		publish(t, pub, videoFrame(pts, true))
		waitForPTS(t, "the healthy subscriber to keep receiving while the other is wedged", healthy, pts)
	}
	if len(healthy.snapshot()) < after {
		t.Errorf("healthy subscriber received %d frames, want at least %d", len(healthy.snapshot()), after)
	}
	if len(healthy.snapshot()) <= len(slow.snapshot()) {
		t.Errorf("healthy subscriber received %d frames and the wedged one %d; the stall was not contained",
			len(healthy.snapshot()), len(slow.snapshot()))
	}

	// Once the slow sink unblocks it records the frame it was parked on, and
	// that frame is a key frame: a subscriber is only ever joined at a
	// random-access point, because mid-GOP delivery decodes to garbage.
	unwedge()
	waitFrames(t, "the slow subscriber to resume", slow, 1)
	if !slow.snapshot()[0].Key {
		t.Error("slow subscriber resumed on a non-key frame")
	}
}

func TestSubscribeCancelDoesNotLeakGoroutines(t *testing.T) {
	ctx := context.Background()
	h := hub.New(hub.Config{}, clock.NewFake(time.Unix(0, 0)))

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "leak", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	publish(t, pub, videoFrame(0, true))

	settle()
	before := runtime.NumGoroutine()

	sinks := make([]*recordSink, 0, 32)
	for range 32 {
		sink := &recordSink{}
		cancel, err := pub.Stream().Subscribe(ctx, sink)
		if err != nil {
			t.Fatalf("Subscribe() error = %v", err)
		}
		sinks = append(sinks, sink)
		// cancel blocks until the subscriber goroutine has exited and the sink
		// has been closed, so nothing can outlive this call.
		cancel()
		if !sink.isClosed() {
			t.Fatal("cancel returned before the sink was closed")
		}
	}
	if len(sinks) != 32 {
		t.Fatalf("subscribed %d times, want 32", len(sinks))
	}

	if err := h.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	settle()
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("goroutines = %d after 32 subscribe/cancel cycles, want at most %d", after, before)
	}
	if got := pub.Info().Subscribers; got != 0 {
		t.Errorf("Subscribers = %d, want 0", got)
	}
}

func TestSubscriptionEndsWhenSinkFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "fail", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	publish(t, pub, videoFrame(0, true))

	sink := &recordSink{err: errors.New("client gone")}
	cancel, err := pub.Stream().Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()

	waitFor(t, "the failed sink to detach", func() bool { return pub.Info().Subscribers == 0 })
	if !sink.isClosed() {
		t.Error("sink was not closed after its write failed")
	}
}

func TestSubscriptionEndsWithContext(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "ctx", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}

	subCtx, subCancel := context.WithCancel(ctx)
	sink := &recordSink{}
	cancel, err := pub.Stream().Subscribe(subCtx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()

	subCancel()
	waitFor(t, "the cancelled subscription to detach", func() bool { return pub.Info().Subscribers == 0 })
}

func TestPublisherLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{MaxStreams: 1, MaxSubscribers: 1})

	key := hub.StreamKey{TerminalID: "a", Channel: 1}
	pub, err := h.Publisher(ctx, key)
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	if _, dupErr := h.Publisher(ctx, key); !errors.Is(dupErr, hub.ErrStreamExists) {
		t.Errorf("duplicate Publisher() error = %v, want ErrStreamExists", dupErr)
	}
	if _, limitErr := h.Publisher(ctx, hub.StreamKey{TerminalID: "b", Channel: 1}); !errors.Is(limitErr, hub.ErrTooManyStreams) {
		t.Errorf("Publisher() over the limit error = %v, want ErrTooManyStreams", limitErr)
	}

	cancel, err := pub.Stream().Subscribe(ctx, &recordSink{})
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()
	if _, err := pub.Stream().Subscribe(ctx, &recordSink{}); !errors.Is(err, hub.ErrTooManySubscribers) {
		t.Errorf("Subscribe() over the limit error = %v, want ErrTooManySubscribers", err)
	}
	if _, err := pub.Stream().Subscribe(ctx, nil); !errors.Is(err, hub.ErrNilSink) {
		t.Errorf("Subscribe(nil) error = %v, want ErrNilSink", err)
	}
}

func TestPublisherCloseRemovesStream(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})
	key := hub.StreamKey{TerminalID: "gone", Channel: 3}
	pub, err := h.Publisher(ctx, key)
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	if h.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", h.Len())
	}
	if err := pub.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if _, ok := h.Stream(key); ok {
		t.Error("Stream() still resolves after the publisher closed")
	}
	if err := pub.Publish(ctx, videoFrame(0, true)); !errors.Is(err, hub.ErrClosed) {
		t.Errorf("Publish() after Close error = %v, want ErrClosed", err)
	}
	if _, err := pub.Stream().Subscribe(ctx, &recordSink{}); !errors.Is(err, hub.ErrClosed) {
		t.Errorf("Subscribe() after Close error = %v, want ErrClosed", err)
	}
	// Closing twice is safe, because a device reconnect races a shutdown.
	if err := pub.Close(); err != nil {
		t.Errorf("second Close() error = %v", err)
	}
}

func TestHubClosedRejectsPublishers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := hub.New(hub.Config{}, nil)
	if err := h.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if _, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "x"}); !errors.Is(err, hub.ErrClosed) {
		t.Errorf("Publisher() on a closed hub error = %v, want ErrClosed", err)
	}
}

func TestPublishValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "v", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	if err := pub.Publish(ctx, nil); !errors.Is(err, hub.ErrNilFrame) {
		t.Errorf("Publish(nil) error = %v, want ErrNilFrame", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := pub.Publish(cancelled, videoFrame(0, true)); !errors.Is(err, context.Canceled) {
		t.Errorf("Publish() with a cancelled context error = %v, want context.Canceled", err)
	}
	if _, err := h.Publisher(cancelled, hub.StreamKey{TerminalID: "w"}); !errors.Is(err, context.Canceled) {
		t.Errorf("Publisher() with a cancelled context error = %v, want context.Canceled", err)
	}
}

func TestStreamsListingIsOrderedAndDescribesTheStream(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})

	for _, k := range []hub.StreamKey{
		{TerminalID: "b", Channel: 1},
		{TerminalID: "a", Channel: 2},
		{TerminalID: "a", Channel: 1},
	} {
		pub, err := h.Publisher(ctx, k)
		if err != nil {
			t.Fatalf("Publisher(%v) error = %v", k, err)
		}
		publish(t, pub, videoFrame(0, true))
		if err := pub.Publish(ctx, &hub.Frame{Kind: hub.KindAudio, Data: []byte{0xD5}}); err != nil {
			t.Fatalf("Publish(audio) error = %v", err)
		}
	}

	list := h.Streams()
	if len(list) != 3 {
		t.Fatalf("Streams() = %d entries, want 3", len(list))
	}
	want := []string{"a/1", "a/2", "b/1"}
	for i, w := range want {
		if got := list[i].Key.String(); got != w {
			t.Errorf("Streams()[%d] = %q, want %q", i, got, w)
		}
	}
	first := list[0]
	if first.Codec != au.CodecH264.String() || !first.HasVideo || !first.HasAudio || !first.FLVCapable {
		t.Errorf("stream info = %+v, want an H.264 stream with audio and FLV capability", first)
	}
	if first.Frames != 2 || first.KeyFrames != 1 {
		t.Errorf("Frames/KeyFrames = %d/%d, want 2/1", first.Frames, first.KeyFrames)
	}
}

func TestAudioOnlyStreamCachesASlidingWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{GOPMaxFrames: 3})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "audio", Channel: 9})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	for i := range 10 {
		f := &hub.Frame{Kind: hub.KindAudio, PTS: time.Duration(i) * 20 * time.Millisecond, Data: []byte{byte(i)}}
		publish(t, pub, f)
	}
	if got := pub.Info().GOPFrames; got != 3 {
		t.Fatalf("GOPFrames = %d, want 3", got)
	}

	sink := &recordSink{}
	cancel, err := pub.Stream().Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()
	waitFor(t, "the audio backlog", func() bool { return len(sink.snapshot()) == 3 })
	if got := sink.snapshot()[0].Data[0]; got != 7 {
		t.Errorf("first buffered audio frame = %d, want 7 (the oldest of the last three)", got)
	}
}

func TestGOPCacheSealsWhenBoundsAreExceeded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{GOPMaxFrames: 3})
	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "big", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	for i := range 10 {
		publish(t, pub, videoFrame(time.Duration(i)*40*time.Millisecond, i == 0))
	}
	if got := pub.Info().GOPFrames; got != 0 {
		t.Errorf("GOPFrames = %d, want 0: a partial GOP decodes to corruption and is worse than none", got)
	}
}

func TestKindString(t *testing.T) {
	t.Parallel()
	for kind, want := range map[hub.Kind]string{
		hub.KindVideo:   "video",
		hub.KindAudio:   "audio",
		hub.KindUnknown: "unknown",
		hub.Kind(9):     "Kind(9)",
	} {
		if got := kind.String(); got != want {
			t.Errorf("Kind(%d).String() = %q, want %q", uint8(kind), got, want)
		}
	}
}

func TestFrameSize(t *testing.T) {
	t.Parallel()
	var nilFrame *hub.Frame
	if got := nilFrame.Size(); got != 0 {
		t.Errorf("(*Frame)(nil).Size() = %d, want 0", got)
	}
	if got := (&hub.Frame{Data: []byte{1, 2, 3}}).Size(); got != 3 {
		t.Errorf("Size() = %d, want 3", got)
	}
}

// settle gives exited goroutines a chance to be reaped before counting.
func settle() {
	for range 5 {
		runtime.Gosched()
		time.Sleep(2 * time.Millisecond)
	}
	runtime.GC()
}

// TestCancelledSubscriptionDrainsItsQueue covers the tail of a subscription.
//
// A cancelled subscription used to return immediately, abandoning whatever was
// already queued for it. For a viewer closing a tab that is harmless. For a
// recording it is lost footage: stopping one cancels its subscription, and up
// to QueueFrames of video — seconds of it — disappeared between the operator
// pressing stop and the file being sealed, with no way for the recorder to
// recover frames the hub had dropped on its behalf.
func TestCancelledSubscriptionDrainsItsQueue(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := testHub(t, hub.Config{QueueFrames: 16})

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "drain", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}

	stream, ok := h.Stream(hub.StreamKey{TerminalID: "drain", Channel: 1})
	if !ok {
		t.Fatal("Stream() not found")
	}

	// Wedge the sink so frames pile up in the queue rather than being written
	// out as they arrive. That is the state a stop has to survive.
	release := make(chan struct{})
	var releaseOnce sync.Once
	unwedge := func() { releaseOnce.Do(func() { close(release) }) }
	defer unwedge()

	sink := &recordSink{block: release}
	subCtx, cancel := context.WithCancel(ctx)
	done, err := stream.Subscribe(subCtx, sink)
	if err != nil {
		cancel()
		t.Fatalf("Subscribe() error = %v", err)
	}

	const queued = 6
	for i := range queued {
		if perr := pub.Publish(ctx, videoFrame(time.Duration(i)*time.Millisecond, i == 0)); perr != nil {
			cancel()
			t.Fatalf("Publish(%d): %v", i, perr)
		}
	}

	// Let the queue fill, then release and cancel. The subscriber is inside the
	// wedged write; cancelling now is exactly the race a stop hits.
	unwedge()
	cancel()
	done()

	if got := len(sink.snapshot()); got < queued {
		t.Errorf("sink received %d of %d published frames; the queue was abandoned on cancel", got, queued)
	}
}

// TestDeclaredCodecIsKnownBeforeTheFirstFrame is the hub half of the H.265
// defect.
//
// Every consumer that picks a container asks the stream what it carries, and
// all of them can ask before a frame has arrived: a viewer clicks as soon as
// the console lists a device, and an operator starts a recording the same way.
// A codec learned from the first video frame is "unknown" for that whole
// window, and "unknown" was treated as H.264 everywhere downstream. JT/T 1078
// names the codec in the media header's payload type, so the hub can and must
// know it from the moment the stream exists.
func TestDeclaredCodecIsKnownBeforeTheFirstFrame(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, tc := range []struct {
		name           string
		opts           []hub.PublisherOption
		wantCodec      au.Codec
		wantFLVCapable bool
	}{
		{"h265 declared", []hub.PublisherOption{hub.WithVideoCodec(au.CodecH265)}, au.CodecH265, false},
		{"h264 declared", []hub.PublisherOption{hub.WithVideoCodec(au.CodecH264)}, au.CodecH264, true},
		// Audio has no video codec to be wrong about, and FLV carries G.711.
		{"audio only", []hub.PublisherOption{hub.WithAudioOnly()}, au.CodecUnknown, true},
		// Nothing declared: the honest answer is "not FLV-capable", because
		// this stream might be either codec. Claiming capability that cannot
		// be verified is what put an FLV player in front of H.265.
		{"undeclared", nil, au.CodecUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := testHub(t, hub.Config{})
			pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "decl", Channel: 1}, tc.opts...)
			if err != nil {
				t.Fatalf("Publisher() error = %v", err)
			}

			// Not one frame has been published.
			info := pub.Info()
			if info.Codec != tc.wantCodec.String() || info.VideoCodec() != tc.wantCodec {
				t.Errorf("Codec = %q (%v), want %v", info.Codec, info.VideoCodec(), tc.wantCodec)
			}
			if info.FLVCapable != tc.wantFLVCapable {
				t.Errorf("FLVCapable = %v, want %v", info.FLVCapable, tc.wantFLVCapable)
			}
			if info.HasVideo || info.HasAudio {
				t.Errorf("stream reports media before any frame: %+v", info)
			}
		})
	}
}

// TestDeclaredCodecSurvivesADisagreeingFrame checks that a declaration is
// authoritative. The container decisions downstream were already taken from it,
// so a frame that claims otherwise must not flip it half way through and leave
// a recording's moov describing a codec its samples are not.
func TestDeclaredCodecSurvivesADisagreeingFrame(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "stubborn", Channel: 1},
		hub.WithVideoCodec(au.CodecH265))
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	publish(t, pub, videoFrame(0, true)) // videoFrame claims H.264

	if got := pub.Info().VideoCodec(); got != au.CodecH265 {
		t.Errorf("Codec = %v after a disagreeing frame, want the declared %v", got, au.CodecH265)
	}
	if pub.Info().FLVCapable {
		t.Error("FLVCapable = true for a declared H.265 stream")
	}
}

// TestJoinerWaitsForAKeyFrameWhenTheCacheIsEmpty covers the joiner that has
// nothing to be primed with.
//
// The GOP cache is empty before the first key frame and again after an overrun
// seals it. A subscriber created in either state used to be handed the very
// next frame whatever it was, which starts a decoder mid-GOP: a smeared or
// green picture for up to a full key-frame interval, arriving by the live path
// instead of the cache the sealing exists to keep clean.
func TestJoinerWaitsForAKeyFrameWhenTheCacheIsEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// A three-frame bound that ten frames overrun, which seals the cache.
	h := testHub(t, hub.Config{GOPMaxFrames: 3})

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "midgop", Channel: 1},
		hub.WithVideoCodec(au.CodecH264))
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	for i := range 10 {
		publish(t, pub, videoFrame(time.Duration(i)*40*time.Millisecond, i == 0))
	}
	if got := pub.Info().GOPFrames; got != 0 {
		t.Fatalf("GOPFrames = %d, want the cache sealed by the overrun", got)
	}

	sink := &recordSink{wrote: make(chan struct{}, 1)}
	cancel, err := pub.Stream().Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer cancel()

	// Two P-frames, which nothing could decode from cold, then the key frame
	// that is the first legal join point.
	const key = 12 * 40 * time.Millisecond
	publish(t, pub, videoFrame(10*40*time.Millisecond, false))
	publish(t, pub, videoFrame(11*40*time.Millisecond, false))
	publish(t, pub, videoFrame(key, true))

	waitForPTS(t, "the joiner's first decodable frame", sink, key)
	got := sink.snapshot()
	if !got[0].Key {
		t.Fatalf("joiner was handed a non-key frame at %v first; a decoder starting there produces garbage",
			got[0].PTS)
	}
	if got[0].PTS != key {
		t.Errorf("first delivered frame is at %v, want the key frame at %v", got[0].PTS, key)
	}
}

// TestSinkFailureCancelsTheSubscriptionContext covers a context leak.
//
// Subscribe derives the subscription's context from the caller's, and a child
// that is never cancelled stays in its parent's children map for as long as the
// parent lives. A viewer always cancels through its handler's defer, but a
// subscription that ends because the sink failed ends from inside the hub — and
// the recorder's parent is the process context, so every recording that died on
// a sink error left one behind for the lifetime of the node.
func TestSinkFailureCancelsTheSubscriptionContext(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := testHub(t, hub.Config{})

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "leakctx", Channel: 1},
		hub.WithVideoCodec(au.CodecH264))
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}

	sink := &recordSink{err: errors.New("client gone"), ctxs: make(chan context.Context, 1)}
	cancel, err := pub.Stream().Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	// Deferred, so the assertion below sees only what the hub did on its own.
	defer cancel()

	publish(t, pub, videoFrame(0, true))

	var sctx context.Context
	select {
	case sctx = <-sink.ctxs:
	case <-time.After(10 * time.Second):
		t.Fatal("the sink was never written to")
	}
	select {
	case <-sctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the subscription's context was never cancelled after the sink failed; it stays in its parent's children map")
	}
}
