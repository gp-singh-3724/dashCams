package busfeed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-runtime/bus"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Feed errors.
var (
	// ErrNoBus indicates a Feed configured without a transport.
	ErrNoBus = errors.New("busfeed: no bus")
	// ErrNoSource indicates a Feed configured without a stream source.
	ErrNoSource = errors.New("busfeed: no source")
	// ErrStarted indicates Start was called on a Feed that is already running
	// or has been closed. Two loops over one last-published map would race and
	// would double-announce every transition.
	ErrStarted = errors.New("busfeed: already started")
)

// Defaults for [Config].
const (
	// DefaultInterval is how often the hub is sampled. Two seconds because
	// that is roughly a device's key-frame interval and comfortably below the
	// human timescale on which a stream is started or a viewer clicks play,
	// while being long enough that the hub's read lock is taken rarely
	// compared with the rate at which frames take it.
	DefaultInterval = 2 * time.Second
	// DefaultPublishTimeout bounds one publish. It is what turns a hung broker
	// into a retried transition rather than a Feed goroutine parked forever.
	DefaultPublishTimeout = 5 * time.Second
	// DefaultShutdownTimeout bounds the final end-of-stream announcements when
	// the Feed's own context is cancelled rather than Close being called. See
	// [Feed.Close] for why that path exists at all.
	DefaultShutdownTimeout = 5 * time.Second
)

// Source supplies stream snapshots. [hub.Hub] satisfies it.
//
// It is an interface rather than a *hub.Hub so that the Feed can be exercised
// against a source that produces an exact sequence of snapshots — including
// ones a real hub makes hard to arrange, such as a stream vanishing and
// reappearing between two consecutive observations.
type Source interface {
	// Streams returns a snapshot of every live stream on the node.
	Streams() []hub.StreamInfo
}

// Config configures a [Feed].
type Config struct {
	// Bus is the transport. Required.
	Bus bus.Bus
	// Source supplies stream snapshots. Required.
	Source Source
	// TenantID scopes every subject this Feed publishes. It must be a valid
	// subject token; the media plane has no per-stream tenant of its own
	// because a device's tenancy is control-plane knowledge.
	TenantID string
	// Node identifies and locates this media node. Node.ID must be a valid
	// subject token — build it with [NodeToken].
	Node NodeWire
	// Interval is the hub sampling period. Zero takes [DefaultInterval].
	Interval time.Duration
	// PublishTimeout bounds one publish. Zero takes [DefaultPublishTimeout].
	PublishTimeout time.Duration
	// ShutdownTimeout bounds the final announcements on a cancelled context.
	// Zero takes [DefaultShutdownTimeout].
	ShutdownTimeout time.Duration
	// Clock supplies time. Nil takes the system clock.
	Clock clock.Clock
	// Logger receives rejection and failure warnings. Nil takes
	// [slog.Default].
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Interval <= 0 {
		c.Interval = DefaultInterval
	}
	if c.PublishTimeout <= 0 {
		c.PublishTimeout = DefaultPublishTimeout
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = DefaultShutdownTimeout
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// Stats is a snapshot of [Feed] activity.
type Stats struct {
	// Observations counts completed hub samples, including the one taken at
	// Start. A flat value means the Feed's goroutine is wedged.
	Observations int64
	// Started, Updated and Ended count published transitions by kind.
	Started int64
	Updated int64
	Ended   int64
	// Published counts messages the bus accepted, and equals the sum of the
	// three above.
	Published int64
	// Failed counts publishes the bus rejected or that timed out. These are
	// retried on the next observation, so a rising value is a broker-health
	// signal rather than a count of lost transitions.
	Failed int64
	// Rejected counts streams that can never be published: a terminal
	// identifier that is not a routable device token, or a payload that will
	// not encode. Unlike Failed these are not retried, because retrying a
	// defect only produces the same defect at the tick rate.
	Rejected int64
}

// entry is the Feed's memory of one stream as last published.
//
// It is owned exclusively by the Feed's goroutine and needs no lock.
type entry struct {
	// info is the snapshot the last published message described.
	info hub.StreamInfo
	// unroutable records that this stream's terminal identifier cannot be a
	// subject token. The flag exists so an orphan stream is diagnosed once
	// rather than once per tick for the whole time it is live, and so that no
	// end is announced for a start that was never announced.
	unroutable bool
}

// Feed publishes media-plane stream lifecycle onto the event bus.
//
// It samples [Source] on a ticker, diffs each snapshot against what it last
// published, and emits the difference. See the package documentation for why it
// polls rather than being called back, and why publishing here is synchronous
// and unqueued.
//
// The diff is deliberately insensitive to the ingest counters. Frames, bytes
// and key frames advance on every frame, so a Feed that treated any change as
// worth announcing would emit one message per live stream per tick, forever —
// the fleet's frame rate re-expressed as bus traffic, for information no
// consumer asked for at that resolution. Only the stream's shape triggers an
// update: its codec, which tracks it carries, whether it is FLV-capable, and
// how many viewers it has. The counters still ride along in every message, so
// they are never more than one tick stale in the last envelope a consumer saw.
//
// A Feed is safe for concurrent use by its owner: Start, Close and Stats may be
// called from any goroutine.
type Feed struct {
	cfg Config

	ready chan struct{}
	done  chan struct{}
	// stopped is closed by Close to ask the Feed's goroutine to make its final
	// end announcements. Signalling rather than doing it in Close keeps every
	// publish in this package on one goroutine, so there is exactly one
	// publisher and prev needs no lock.
	stopped chan struct{}

	mu      sync.Mutex
	started bool
	closed  bool
	// shutdownCtx is the budget Close gave the final announcements. It is read
	// by the Feed's goroutine after stopped closes, and is only ever written
	// before that, so the mutex is the whole synchronisation.
	shutdownCtx context.Context //nolint:containedctx // a shutdown budget handed across goroutines, not a request

	// prev is owned by the Feed's goroutine after Start.
	prev map[hub.StreamKey]entry

	observations atomic.Int64
	nStarted     atomic.Int64
	nUpdated     atomic.Int64
	nEnded       atomic.Int64
	published    atomic.Int64
	failed       atomic.Int64
	rejected     atomic.Int64
}

// New validates cfg and returns a Feed that is not yet running.
//
// The tenant and node tokens are checked here rather than at the first publish
// so that a misconfigured node fails at startup, where an operator is watching,
// instead of silently announcing nothing for the rest of its life.
func New(cfg Config) (*Feed, error) {
	if cfg.Bus == nil {
		return nil, ErrNoBus
	}
	if cfg.Source == nil {
		return nil, ErrNoSource
	}
	if err := bus.ValidateToken("tenant id", cfg.TenantID); err != nil {
		return nil, fmt.Errorf("busfeed: config: %w", err)
	}
	if err := bus.ValidateToken("node id", cfg.Node.ID); err != nil {
		return nil, fmt.Errorf("busfeed: config: %w", err)
	}
	return &Feed{
		cfg:     cfg.withDefaults(),
		ready:   make(chan struct{}),
		done:    make(chan struct{}),
		stopped: make(chan struct{}),
		prev:    make(map[hub.StreamKey]entry),
	}, nil
}

// Ready is closed once the Feed has taken and published its first observation.
//
// It exists so a caller — a test especially — has a deterministic point after
// which the ticker is registered and the initial announcements have been made.
// Advancing a [clock.Fake] before that point would fire a ticker that does not
// exist yet. It is never closed if Start was not called.
func (f *Feed) Ready() <-chan struct{} { return f.ready }

// Start begins sampling on ctx.
//
// ctx bounds the Feed's whole lifetime, not a request. Pass a context that
// outlives the signal handler — context.WithoutCancel of the signal context is
// the intended shape — because a media node keeps serving live streams while
// its HTTP server drains after SIGTERM, and a Feed that stopped at the signal
// would report every one of them as ended seconds before it was true.
func (f *Feed) Start(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started || f.closed {
		return ErrStarted
	}
	f.started = true
	go f.run(ctx)
	return nil
}

// run is the Feed's only goroutine. Every publish in this package happens on
// it, which is what keeps the bus off the ingest and delivery paths.
func (f *Feed) run(ctx context.Context) {
	defer close(f.done)

	// The ticker is created before Ready is closed so that a test which waits
	// on Ready and then advances a fake clock cannot advance past a ticker that
	// has not been registered yet.
	ticker := f.cfg.Clock.NewTicker(f.cfg.Interval)
	defer ticker.Stop()

	// The first observation is taken immediately rather than one interval in.
	// A Feed started after ingest is already accepting connections would
	// otherwise leave streams that are live right now unannounced for a full
	// interval.
	f.observe(ctx)
	close(f.ready)

	for {
		select {
		case <-f.stopped:
			// The shutdown budget comes from Close, not from this loop's
			// lifetime context, precisely because that context may be the one
			// that is already dead.
			//nolint:contextcheck // the caller's shutdown budget, handed over deliberately
			f.announceShutdown(f.shutdownContext())
			return
		case <-ctx.Done():
			// The lifetime context died without Close being called. The end
			// announcements still have to go out — a consumer that never sees
			// them keeps sending viewers to a node with no frames — so they are
			// made under a context detached from the dead one. This is the
			// safety net for a caller who wired the signal context straight in;
			// the intended path is Close.
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.cfg.ShutdownTimeout)
			f.announceShutdown(sctx)
			cancel()
			return
		case <-ticker.C():
			f.observe(ctx)
		}
	}
}

// observe samples the source once and publishes the difference.
func (f *Feed) observe(ctx context.Context) {
	infos := f.cfg.Source.Streams()
	live := make(map[hub.StreamKey]struct{}, len(infos))
	for _, info := range infos {
		live[info.Key] = struct{}{}
		f.reconcile(ctx, info)
	}
	// Anything the Feed still remembers but the node no longer holds has
	// ended. Deleting during the range is safe and keeps the map bounded by
	// the number of live streams plus whatever is currently failing to publish.
	for key, e := range f.prev {
		if _, ok := live[key]; ok {
			continue
		}
		if f.emitEnd(ctx, key, e, ReasonGone) {
			delete(f.prev, key)
		}
	}
	f.observations.Add(1)
}

// reconcile publishes whatever one live stream's snapshot implies.
func (f *Feed) reconcile(ctx context.Context, info hub.StreamInfo) {
	e, known := f.prev[info.Key]
	switch {
	case !known:
		f.emitStart(ctx, info)

	case e.unroutable:
		// Diagnosed already. Keep the snapshot current so the entry still
		// reflects reality for Stats and for the end path, but say nothing.
		f.prev[info.Key] = entry{info: info, unroutable: true}

	case !info.StartedAt.Equal(e.info.StartedAt):
		// Same device and channel, different stream: the device dropped and
		// redialled between two observations. Announcing only an update would
		// leave a consumer carrying the dead stream's start time and counters
		// forward across a reconnect, and it would never learn that the
		// recording it was following has a seam in it. The end is published
		// first so the pair is unambiguous in subject order.
		if f.emitEnd(ctx, info.Key, e, ReasonRestarted) {
			delete(f.prev, info.Key)
			f.emitStart(ctx, info)
		}

	case shapeChanged(e.info, info):
		f.emitUpdate(ctx, info)

	default:
		// Counters moved and nothing else did. Remember the fresher snapshot
		// so the next message carries it, but do not spend a message on it.
		f.prev[info.Key] = entry{info: info}
	}
}

// shapeChanged reports whether anything a consumer would act on has changed.
//
// The ingest counters are excluded on purpose; see [Feed].
func shapeChanged(prev, next hub.StreamInfo) bool {
	return prev.Codec != next.Codec ||
		prev.HasVideo != next.HasVideo ||
		prev.HasAudio != next.HasAudio ||
		prev.FLVCapable != next.FLVCapable ||
		prev.Subscribers != next.Subscribers
}

// emitStart announces a new stream and commits it to the Feed's memory.
func (f *Feed) emitStart(ctx context.Context, info hub.StreamInfo) {
	sent, routable := f.emit(ctx, KindStreamStarted, "", info)
	if sent {
		f.nStarted.Add(1)
	}
	f.commit(info, sent, routable)
}

// emitUpdate announces a change of shape.
func (f *Feed) emitUpdate(ctx context.Context, info hub.StreamInfo) {
	sent, routable := f.emit(ctx, KindStreamUpdated, "", info)
	if sent {
		f.nUpdated.Add(1)
	}
	f.commit(info, sent, routable)
}

// commit records the outcome of announcing a live stream.
//
// The three cases are the whole retry policy. A published transition advances
// the Feed's memory. A stream that can never be routed is remembered as such so
// it is diagnosed once rather than every tick. Anything else — a broker that
// refused or timed out — leaves the memory untouched, so the next observation
// derives the same transition from a fresher snapshot and tries again.
func (f *Feed) commit(info hub.StreamInfo, sent, routable bool) {
	switch {
	case sent:
		f.prev[info.Key] = entry{info: info}
	case !routable:
		f.prev[info.Key] = entry{info: info, unroutable: true}
	default:
	}
}

// emitEnd announces the end of a stream and reports whether the Feed may
// forget it. An unroutable stream is forgotten silently: no start was ever
// announced for it, so an end would be the first a consumer heard of it.
func (f *Feed) emitEnd(ctx context.Context, key hub.StreamKey, e entry, reason EndReason) bool {
	if e.unroutable {
		return true
	}
	sent, routable := f.emit(ctx, KindStreamEnded, reason, e.info)
	if sent {
		f.nEnded.Add(1)
		f.cfg.Logger.DebugContext(ctx, "media stream ended",
			slog.String("stream", key.String()),
			slog.String("reason", string(reason)))
	}
	return sent || !routable
}

// emit builds, encodes and publishes one envelope.
//
// sent reports whether the bus accepted it. routable reports whether it could
// ever be published at all, which is the difference between a transient broker
// failure worth retrying and a stream this node can never announce.
func (f *Feed) emit(ctx context.Context, kind StreamEventKind, reason EndReason, info hub.StreamInfo) (sent, routable bool) {
	// The device token is validated by the bus's own rules rather than by
	// anything local, so a terminal identifier carrying a dot or a wildcard —
	// which would widen a subscription across a tenant boundary — cannot reach
	// a subject.
	subject, err := bus.EventSubject(f.cfg.TenantID, info.TerminalID, bus.EventTopicMedia)
	if err != nil {
		f.rejected.Add(1)
		f.cfg.Logger.WarnContext(ctx, "media stream not routable",
			slog.String("stream", info.Key.String()),
			slog.String("kind", string(kind)),
			slog.String("error", err.Error()))
		return false, false
	}

	env := StreamEnvelope{
		Version:    bus.WireVersion,
		Kind:       kind,
		TenantID:   f.cfg.TenantID,
		DeviceID:   info.TerminalID,
		ObservedAt: f.cfg.Clock.Now().UTC(),
		Reason:     reason,
		Node:       f.cfg.Node,
		Stream:     newStreamWire(info),
	}
	payload, err := EncodeStreamEvent(env)
	if err != nil {
		f.rejected.Add(1)
		f.cfg.Logger.WarnContext(ctx, "media stream not encodable",
			slog.String("stream", info.Key.String()),
			slog.String("error", err.Error()))
		return false, false
	}

	pctx, cancel := context.WithTimeout(ctx, f.cfg.PublishTimeout)
	defer cancel()
	if perr := f.cfg.Bus.Publish(pctx, subject, payload); perr != nil {
		f.failed.Add(1)
		f.cfg.Logger.WarnContext(ctx, "media stream publish failed",
			slog.String("subject", subject),
			slog.String("kind", string(kind)),
			slog.String("error", perr.Error()))
		return false, true
	}
	f.published.Add(1)
	return true, true
}

// announceShutdown ends every stream the Feed announced as started.
//
// It does not re-sample the source. A stream that began since the last
// observation was never announced as started, so announcing its end would be
// the first and only thing a consumer ever heard about it — a stream that ends
// without having begun. Entries are dropped whether or not the publish
// succeeded, because there is no next observation to retry on.
func (f *Feed) announceShutdown(ctx context.Context) {
	for key, e := range f.prev {
		f.emitEnd(ctx, key, e, ReasonNodeShutdown)
		delete(f.prev, key)
	}
}

// Close stops the Feed and announces the end of every stream it had reported as
// live.
//
// That final burst is the whole reason Close takes a context: a media node that
// restarts without it leaves every consumer believing its streams are still
// playable, and the console keeps offering a player for a node that has no
// frames until something else times out. ctx is the budget for that burst.
//
// Close is idempotent and safe to call on a Feed that was never started. A
// second call waits for the same termination rather than returning early, so a
// caller that gave the first one too small a budget can retry with a larger
// one.
func (f *Feed) Close(ctx context.Context) error {
	f.mu.Lock()
	first := !f.closed
	f.closed = true
	started := f.started
	if first {
		f.shutdownCtx = ctx
	}
	f.mu.Unlock()

	// A Feed that never ran has no goroutine to stop and nothing to announce.
	if !started {
		return nil
	}
	if first {
		close(f.stopped)
	}

	select {
	case <-f.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// shutdownContext returns the budget Close gave the final announcements.
//
// It is never nil on this path: Close writes it under the mutex before closing
// stopped, and the goroutine only calls this after observing that close.
func (f *Feed) shutdownContext() context.Context {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shutdownCtx
}

// Stats returns a snapshot of Feed activity.
func (f *Feed) Stats() Stats {
	return Stats{
		Observations: f.observations.Load(),
		Started:      f.nStarted.Load(),
		Updated:      f.nUpdated.Load(),
		Ended:        f.nEnded.Load(),
		Published:    f.published.Load(),
		Failed:       f.failed.Load(),
		Rejected:     f.rejected.Load(),
	}
}
