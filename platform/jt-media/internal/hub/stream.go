package hub

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// stream is one device channel's fan-out state.
//
// Every field is guarded by mu, including the subscribers' queue bookkeeping.
// Publishing therefore takes exactly one lock and performs only non-blocking
// channel sends, which is what bounds the time a device's read loop can spend
// inside the hub regardless of how many viewers are attached or how slow they
// are.
type stream struct {
	key     StreamKey
	cfg     Config
	clk     clock.Clock
	onClose func()

	mu     sync.Mutex
	closed bool

	codec au.Codec
	// codecDeclared records that codec came from the stream's owner at setup
	// rather than from a frame. A declared codec is never overwritten: see
	// [WithVideoCodec].
	codecDeclared bool
	// audioOnly records that the stream was declared to carry no video, which
	// is what separates "there is no video codec" from "the video codec is not
	// known yet".
	audioOnly bool
	hasVideo  bool
	hasAudio  bool
	params    *au.ParamSets
	gop       gopCache

	subs      map[uint64]*subscriber
	nextSubID uint64

	startedAt   time.Time
	lastFrameAt time.Time
	frames      uint64
	keyFrames   uint64
	bytes       uint64
	dropped     uint64
}

var _ Stream = (*stream)(nil)

func newStream(key StreamKey, cfg Config, clk clock.Clock, decl streamDecl, onClose func()) *stream {
	return &stream{
		key:           key,
		cfg:           cfg,
		clk:           clk,
		onClose:       onClose,
		codec:         decl.codec,
		codecDeclared: decl.codec != au.CodecUnknown,
		audioOnly:     decl.audioOnly,
		gop: gopCache{
			maxFrames: cfg.GOPMaxFrames,
			maxBytes:  cfg.GOPMaxBytes,
		},
		subs:      make(map[uint64]*subscriber),
		startedAt: clk.Now(),
	}
}

// Info implements [Stream].
func (s *stream) Info() StreamInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	dropped := s.dropped
	for _, sub := range s.subs {
		dropped += sub.dropped
	}
	return StreamInfo{
		Key:           s.key,
		TerminalID:    s.key.TerminalID,
		Channel:       s.key.Channel,
		Codec:         s.codec.String(),
		HasVideo:      s.hasVideo,
		HasAudio:      s.hasAudio,
		FLVCapable:    s.flvCapable(),
		StartedAt:     s.startedAt,
		LastFrameAt:   s.lastFrameAt,
		Frames:        s.frames,
		KeyFrames:     s.keyFrames,
		Bytes:         s.bytes,
		Subscribers:   len(s.subs),
		DroppedFrames: dropped,
		GOPFrames:     len(s.gop.frames),
		GOPBytes:      s.gop.bytes,
	}
}

// flvCapable reports whether HTTP-FLV can carry this stream. The caller holds
// mu.
//
// The only stream FLV can carry as video is H.264: there is no codec
// identifier for HEVC (see internal/mux/flv), and a stream whose codec is not
// yet known might be either. Answering "capable" for an unknown codec is what
// made the console offer an FLV player for an H.265 channel, which the muxer
// then refuses frame by frame — a 200 OK with an empty body, indistinguishable
// from a broken pipeline and precisely the failure the FLV package exists to
// prevent.
//
// A stream declared audio-only is the one case where the absence of a video
// codec is information rather than the lack of it, and FLV carries G.711.
func (s *stream) flvCapable() bool {
	switch s.codec {
	case au.CodecH264:
		return true
	case au.CodecH265:
		return false
	case au.CodecUnknown:
		return s.audioOnly
	default:
		return false
	}
}

// publish records the frame and offers it to every subscriber.
func (s *stream) publish(ctx context.Context, f *Frame) error {
	if f == nil {
		return ErrNilFrame
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("hub: publish %s: %w", s.key, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("hub: publish %s: %w", s.key, ErrClosed)
	}

	s.frames++
	if n := f.Size(); n > 0 {
		s.bytes += uint64(n)
	}
	s.lastFrameAt = s.clk.Now()

	switch f.Kind {
	case KindVideo:
		s.hasVideo = true
		if !s.codecDeclared && f.Codec != au.CodecUnknown {
			// Only an undeclared stream — a replayer, a demo generator, a test —
			// learns its codec here. Learning it this late is the defect
			// [WithVideoCodec] exists to close, so a declared codec stands.
			s.codec = f.Codec
			s.codecDeclared = true
		}
		if f.Key {
			s.keyFrames++
		}
	case KindAudio:
		s.hasAudio = true
	case KindUnknown:
		// Published with no kind set: still fanned out, but it contributes no
		// codec or key-frame information and cannot anchor a GOP.
	}

	if f.Params != nil {
		s.params = f.Params
	}

	s.gop.add(f, s.hasVideo)

	for _, sub := range s.subs {
		sub.offer(f, s.params, s.hasVideo)
	}
	return nil
}

// Subscribe implements [Stream].
func (s *stream) Subscribe(ctx context.Context, sink Sink) (func(), error) {
	if sink == nil {
		return nil, ErrNilSink
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("hub: subscribe %s: %w", s.key, err)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("hub: subscribe %s: %w", s.key, ErrClosed)
	}
	if len(s.subs) >= s.cfg.MaxSubscribers {
		s.mu.Unlock()
		return nil, fmt.Errorf("hub: subscribe %s: %w", s.key, ErrTooManySubscribers)
	}

	sctx, scancel := context.WithCancel(ctx)
	s.nextSubID++
	id := s.nextSubID
	sub := &subscriber{
		id:     id,
		sink:   sink,
		ch:     make(chan *Frame, s.cfg.QueueFrames),
		ctx:    sctx,
		cancel: scancel,
		done:   make(chan struct{}),
		// A joiner has no decoder configuration yet, so the first frame it
		// sees must carry the parameter sets even though they did not change.
		needParams: true,
	}
	s.subs[id] = sub

	// Prime the subscriber from the GOP cache while still holding the lock, so
	// no live frame can slip in ahead of the backlog.
	backlog := s.gop.snapshot()
	if len(backlog) > 0 && s.params != nil {
		backlog[0] = backlog[0].withParams(s.params)
		sub.needParams = false
	}
	if len(backlog) == 0 {
		// Nothing to prime the joiner with: the stream has not produced a key
		// frame yet, or its GOP cache was sealed by an overrun. Delivering the
		// very next frame whatever it is starts a decoder in the middle of a
		// GOP, which is a smeared or green picture until the next key frame —
		// the same corruption the cache is emptied to avoid, arriving by the
		// live path instead. Waiting for the next random-access point is the
		// recovery an overflowing subscriber already gets, for the same reason.
		sub.needKey = true
	}
	s.mu.Unlock()

	go sub.run(backlog, func() { s.detach(id) })

	var once sync.Once
	return func() {
		once.Do(sub.cancel)
		<-sub.done
	}, nil
}

// detach removes a subscriber that has exited, accumulating its drop count so
// the stream's totals survive the subscription.
func (s *stream) detach(id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sub, ok := s.subs[id]; ok {
		s.dropped += sub.dropped
		delete(s.subs, id)
	}
}

// close ends the stream and waits for every subscriber goroutine to exit.
func (s *stream) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	subs := make([]*subscriber, 0, len(s.subs))
	for _, sub := range s.subs {
		subs = append(subs, sub)
	}
	s.gop.reset()
	s.mu.Unlock()

	// Cancelling outside the lock matters: each subscriber's goroutine calls
	// detach on its way out, which needs the same lock.
	for _, sub := range subs {
		sub.cancel()
		<-sub.done
	}
	if s.onClose != nil {
		s.onClose()
	}
}

// subscriber is one attached [Sink] plus its bounded queue.
//
// The queue fields are written only by the publishing goroutine under the
// stream lock; the run goroutine touches only ch, ctx, done and the sink.
type subscriber struct {
	id     uint64
	sink   Sink
	ch     chan *Frame
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// needKey suppresses delivery until the next key frame, after an
	// overflow. Handing a decoder the middle of a GOP produces smeared
	// garbage, so resynchronising is the only recovery that looks like video.
	needKey bool
	// needParams forces the next delivered frame to carry the decoder
	// configuration.
	needParams bool

	dropped   uint64
	overflows uint64
}

// offer enqueues f without ever blocking the publisher.
func (s *subscriber) offer(f *Frame, params *au.ParamSets, streamHasVideo bool) {
	if s.needKey {
		// An audio-only stream has no key frames, so any frame resynchronises.
		isKey := f.Kind == KindVideo && f.Key
		if streamHasVideo && !isKey {
			s.dropped++
			return
		}
		s.needKey = false
	}
	if s.needParams && params != nil {
		f = f.withParams(params)
		s.needParams = false
	}

	select {
	case s.ch <- f:
		return
	default:
	}

	// Overflow. Discard everything queued rather than delivering a stale
	// backlog that would put the viewer further and further behind, and wait
	// for a clean join point.
	drained := 0
	for draining := true; draining; {
		select {
		case <-s.ch:
			drained++
		default:
			draining = false
		}
	}
	s.dropped += uint64(drained) + 1
	s.overflows++
	s.needKey = true
	s.needParams = true
}

// run drives the sink until the subscription ends.
func (s *subscriber) run(backlog []*Frame, onExit func()) {
	// LIFO: the sink is closed first, then the subscriber is detached, then the
	// subscription's context is cancelled, and done is closed last so a
	// canceller that waits on it observes a fully torn-down subscription.
	//
	// Cancelling on every exit path — not only when somebody called the cancel
	// function — is what keeps the context tree from growing. The subscription
	// context is a child of the caller's, and a child that is never cancelled
	// stays in its parent's children map for the parent's whole life. A viewer
	// always cancels through the handler's defer, but a sink that fails ends
	// the subscription from in here, and the recorder's parent is the process
	// context: every recording that ended on a sink error leaked one for the
	// lifetime of the node.
	defer close(s.done)
	defer s.cancel()
	defer onExit()
	defer func() { _ = s.sink.Close() }()

	for _, f := range backlog {
		if s.ctx.Err() != nil {
			return
		}
		if err := s.sink.WriteFrame(s.ctx, f); err != nil {
			return
		}
	}
	for {
		select {
		case <-s.ctx.Done():
			s.drain(s.ctx)
			return
		case f := <-s.ch:
			if err := s.sink.WriteFrame(s.ctx, f); err != nil {
				return
			}
		}
	}
}

// drainBudget bounds the post-cancellation drain, so that a wedged sink cannot
// hold a subscription's teardown open indefinitely.
const drainBudget = 2 * time.Second

// drain writes frames already queued when the subscription was cancelled.
//
// For a viewer this rarely matters — a cancelled subscription is usually a
// closed tab, and the writes fail on the first dead socket. For a recording it
// matters a great deal: stopping one cancels its subscription, and everything
// still sitting in the queue is footage. Without this, up to QueueFrames of
// video — seconds of it — vanished between an operator stopping a recording and
// the file being sealed, and the recorder had no way to recover frames the hub
// had already dropped on its behalf.
//
// The writes use a detached context because s.ctx is cancelled by definition
// here, so every WriteFrame against it would fail before writing anything.
func (s *subscriber) drain(parent context.Context) {
	if len(s.ch) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), drainBudget)
	defer cancel()

	for {
		select {
		case f := <-s.ch:
			if err := s.sink.WriteFrame(ctx, f); err != nil {
				return
			}
		default:
			return
		}
	}
}

// gopCache retains the frames since the most recent key frame.
//
// It holds the *current* group of pictures rather than the previous complete
// one on purpose: replaying a completed GOP would hand a joiner up to a full
// key-frame interval of already-stale video, adding exactly the latency the
// cache exists to remove. What a joiner needs is a decodable starting point,
// and the newest key frame is the freshest one available.
type gopCache struct {
	maxFrames int
	maxBytes  int

	frames []*Frame
	bytes  int
	// sealed means the cache exceeded its bounds and holds nothing usable
	// until the next key frame restarts it. A partial GOP is worse than none:
	// it decodes to visible corruption.
	sealed   bool
	overruns uint64
}

func (g *gopCache) add(f *Frame, streamHasVideo bool) {
	isKey := f.Kind == KindVideo && f.Key
	if isKey {
		g.reset()
	}

	if !streamHasVideo {
		// Audio-only stream: there is no key frame to anchor on, so keep a
		// sliding window instead of sealing permanently.
		g.frames = append(g.frames, f)
		g.bytes += f.Size()
		for len(g.frames) > 1 && (len(g.frames) > g.maxFrames || g.bytes > g.maxBytes) {
			g.bytes -= g.frames[0].Size()
			g.frames = append(g.frames[:0], g.frames[1:]...)
		}
		return
	}

	if g.sealed || (len(g.frames) == 0 && !isKey) {
		// Nothing to anchor on yet: a joiner must wait for the next key frame.
		return
	}
	if len(g.frames)+1 > g.maxFrames || g.bytes+f.Size() > g.maxBytes {
		g.reset()
		g.sealed = true
		g.overruns++
		return
	}
	g.frames = append(g.frames, f)
	g.bytes += f.Size()
}

// snapshot returns a copy of the cached frames. The copy matters: reset reuses
// the backing array, and a subscriber reads its backlog without the lock.
func (g *gopCache) snapshot() []*Frame {
	if len(g.frames) == 0 {
		return nil
	}
	out := make([]*Frame, len(g.frames))
	copy(out, g.frames)
	return out
}

func (g *gopCache) reset() {
	g.frames = g.frames[:0]
	g.bytes = 0
	g.sealed = false
}

func sortInfos(v []StreamInfo) {
	sort.Slice(v, func(i, j int) bool {
		if v[i].TerminalID != v[j].TerminalID {
			return v[i].TerminalID < v[j].TerminalID
		}
		return v[i].Channel < v[j].Channel
	})
}
