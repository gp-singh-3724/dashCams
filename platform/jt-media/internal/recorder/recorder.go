package recorder

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
	"github.com/dashcams/platform/jt-runtime/objstore"
)

// Errors reported by the recorder.
var (
	// ErrInvalidArgument reports a recorder constructed with unusable
	// configuration.
	ErrInvalidArgument = errors.New("recorder: invalid argument")
	// ErrDisabled reports a call on a nil recorder, which is how a media node
	// started without an object store carries "recording is off". It is an
	// error rather than a silent no-op because an operator who asked for a
	// recording and got nothing must learn it now, not during the review.
	ErrDisabled = errors.New("recorder: recording is not configured")
	// ErrClosed reports a recorder that has shut down.
	ErrClosed = errors.New("recorder: closed")
	// ErrRunning reports a second call to Run.
	ErrRunning = errors.New("recorder: already running")
	// ErrAlreadyRecording reports a stream that is already being recorded.
	// Two recorders on one stream would write two segment lineages of the same
	// footage and double the bill for it.
	ErrAlreadyRecording = errors.New("recorder: already recording")
	// ErrNotRecording reports a stop for a stream that is not being recorded.
	ErrNotRecording = errors.New("recorder: not recording")
	// ErrCodecUnknown reports a stream whose video codec the node cannot state.
	// Recording it would mean guessing a sample entry, and a wrong guess stores
	// footage no player can open; see codecOf.
	ErrCodecUnknown = errors.New("recorder: stream video codec is not known")
)

// SegmentExt is the extension every stored segment carries. It is .mp4 rather
// than .m4s because each object is a complete file, not a fragment that needs
// an initialisation segment fetched from somewhere else.
const SegmentExt = ".mp4"

// Defaults for [Config].
const (
	// DefaultKeyPrefix namespaces recordings inside the media bucket, so the
	// bucket's lifecycle rules and IAM policies can address them as a unit and
	// so that a bucket shared with anything else stays legible.
	DefaultKeyPrefix = "recordings/"
	// DefaultNodeID names a media node whose identifier was not supplied.
	DefaultNodeID = "media"
	// DefaultSegmentDuration is the wall-clock roll trigger. Thirty seconds is
	// the compromise between object count and loss: it is the amount of
	// footage a crashing node loses, and at one PUT per stream per thirty
	// seconds the request bill stays irrelevant next to the storage bill.
	DefaultSegmentDuration = 30 * time.Second
	// DefaultSegmentBytes is the size roll trigger. It bounds the memory one
	// recording holds and keeps a segment inside a single PUT rather than a
	// multipart upload. A high-bitrate channel hits this before the duration.
	DefaultSegmentBytes = 8 << 20
	// DefaultQueueDepth bounds sealed segments awaiting upload. Deeper buys
	// nothing: an object store eight segments behind is not catching up inside
	// the window that matters, and the memory is real.
	DefaultQueueDepth = 8
	// DefaultPutTimeout bounds one segment upload.
	DefaultPutTimeout = 30 * time.Second
	// DefaultShutdownFlush bounds the final drain. A node that cannot write
	// its last segments within this is being killed regardless, and hanging on
	// exit is worse than losing them.
	DefaultShutdownFlush = 15 * time.Second
	// DefaultRecentSegments is how many written segments [Recorder.Segments]
	// remembers. It is a ring rather than a list because a node recording for
	// a week must not accumulate one entry per segment forever; the durable
	// record of what was written is the bucket listing and the log.
	DefaultRecentSegments = 256
)

// hardCapFactor bounds an open segment when key frames stop arriving.
//
// A segment may only be rolled at a key frame, because the next segment has to
// start at one to be independently playable. A device that stops emitting key
// frames would therefore grow the open segment without limit. At this multiple
// of the size trigger the segment is sealed anyway and frames are discarded
// until the stream offers a random-access point — the same drop-forward
// bargain the hub makes for a slow viewer, for the same reason: a segment that
// cannot be decoded from its first byte is not worth the bytes it costs.
const hardCapFactor = 2

// Streams is the narrow view of the hub the recorder needs.
//
// It is an interface for the same reason [httpd.Streams] is: the recorder's
// tests drive a real hub or a stub as they please, and the hub can grow without
// dragging this package along.
type Streams interface {
	// Stream returns the live stream for key.
	Stream(key hub.StreamKey) (hub.Stream, bool)
}

// Config configures a [Recorder].
type Config struct {
	// Streams resolves stream keys to live streams. Required.
	Streams Streams
	// Sink is where sealed segments are written. Required.
	Sink objstore.Sink
	// Clock drives the duration roll. Nil means the system clock. Injected so
	// that rolling is tested by advancing a fake rather than by sleeping.
	Clock clock.Clock
	// Logger reports uploads, drops and write failures. Nil discards them.
	Logger *slog.Logger
	// NodeID appears in every segment key so that two media nodes sharing a
	// bucket never collide and an operator can tell which node recorded a
	// clip. Empty means [DefaultNodeID].
	NodeID string
	// KeyPrefix is prepended to every key. Empty means [DefaultKeyPrefix]; a
	// prefix not ending in "/" gets one.
	KeyPrefix string
	// SegmentDuration is the wall-clock roll trigger. Zero means
	// [DefaultSegmentDuration].
	SegmentDuration time.Duration
	// SegmentBytes is the size roll trigger. Zero means
	// [DefaultSegmentBytes].
	SegmentBytes int
	// QueueDepth bounds sealed segments awaiting upload. Zero means
	// [DefaultQueueDepth].
	QueueDepth int
	// PutTimeout bounds one upload. Zero means [DefaultPutTimeout].
	PutTimeout time.Duration
	// ShutdownFlush bounds the final drain. Zero means
	// [DefaultShutdownFlush].
	ShutdownFlush time.Duration
	// RecentSegments is how many written segments are remembered for
	// [Recorder.Segments]. Zero means [DefaultRecentSegments].
	RecentSegments int
	// Fragments tunes the fMP4 muxer that produces the moof/mdat pairs inside
	// a segment. A zero value means the muxer's own defaults, which is what
	// live delivery uses.
	Fragments fmp4.SegmentConfig
}

// Stats is cumulative recorder activity.
type Stats struct {
	// Active is the number of streams being recorded right now.
	Active int `json:"active"`
	// Started and Stopped count recordings begun and ended, so a control
	// plane can tell a recording that ended on request from one that ended
	// because the device disconnected: Stopped rises either way, Started does
	// not.
	Started uint64 `json:"started"`
	Stopped uint64 `json:"stopped"`
	// Frames is video frames that reached a segment. A frame the muxer has
	// accepted but not yet cut into a fragment is not counted, and a frame in a
	// fragment that no segment could start from never is: the counter answers
	// "how much footage was stored", which is the only question worth asking of
	// it after an incident.
	Frames uint64 `json:"frames"`
	// Skipped is video frames that were not stored — video from before the
	// first key frame, video before parameter sets arrived, and video in
	// fragments discarded for having no random-access point.
	Skipped uint64 `json:"skipped"`
	// AudioDropped is audio frames declined. JT/T 1078 audio is G.711, which
	// no browser can decode out of an MP4 track; see the fmp4 package.
	AudioDropped uint64 `json:"audio_dropped"`
	// Resyncs is the number of times the hub signalled that it had dropped
	// this recorder's queue. Each one is a gap in the recording, and each one
	// forced a segment boundary so that the gap falls between files rather
	// than inside one. Non-zero means the object store or the node is behind.
	Resyncs uint64 `json:"resyncs"`
	// Fragments is moof/mdat pairs written into segments.
	Fragments uint64 `json:"fragments"`
	// DiscardedFragments is fragments thrown away because no segment could
	// legally start at them: they did not begin on a key frame.
	DiscardedFragments uint64 `json:"discarded_fragments"`
	// RollsDeferred is size or duration rolls postponed because the stream had
	// not yet offered a key frame to start the next segment on. Nothing is
	// lost; the segment simply runs long.
	RollsDeferred uint64 `json:"rolls_deferred"`
	// Sealed is segments closed and handed to the writer.
	Sealed uint64 `json:"sealed"`
	// Written and BytesWritten count what the object store accepted.
	Written      uint64 `json:"written"`
	BytesWritten uint64 `json:"bytes_written"`
	// Dropped and BytesDropped count sealed segments discarded because the
	// upload queue was full — the object store is slower than the stream.
	// This is lost footage, so any non-zero value is worth an alert.
	Dropped      uint64 `json:"dropped"`
	BytesDropped uint64 `json:"bytes_dropped"`
	// WriteErrors is uploads that failed outright.
	WriteErrors uint64 `json:"write_errors"`
}

// SegmentInfo describes one segment that reached the object store, so that an
// operator can find a recording without listing a bucket.
type SegmentInfo struct {
	// Key is the object key.
	Key string `json:"key"`
	// Stream identifies the camera it came from.
	Stream hub.StreamKey `json:"stream"`
	// StartedAt and EndedAt bracket the segment in wall-clock time, read from
	// the injected clock when the segment was opened and sealed.
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	// MediaDuration is the span the samples themselves cover. It differs from
	// EndedAt minus StartedAt whenever frames were missing.
	MediaDuration time.Duration `json:"media_duration"`
	// Bytes is the stored object's size.
	Bytes int `json:"bytes"`
	// Fragments is the number of moof/mdat pairs in it.
	Fragments int `json:"fragments"`
}

// RecordingInfo is a point-in-time snapshot of one running recording.
type RecordingInfo struct {
	// Stream identifies the camera.
	Stream hub.StreamKey `json:"stream"`
	// StartedAt is when recording began.
	StartedAt time.Time `json:"started_at"`
	// LastFrameAt is when the most recent frame was muxed. A recording whose
	// last frame is old is attached to a stream that stopped producing.
	LastFrameAt time.Time `json:"last_frame_at"`
	// Frames is video frames stored in this recording's segments, sealed or
	// open. Frames still buffered in the muxer are counted when the fragment
	// they land in is accepted, and never if it is discarded.
	Frames uint64 `json:"frames"`
	// Segments and Bytes count what this recording has sealed.
	Segments uint64 `json:"segments"`
	Bytes    uint64 `json:"bytes"`
	// OpenSegment is the key the segment currently being filled will be
	// stored under, or empty between segments.
	OpenSegment string `json:"open_segment"`
	// OpenBytes is how much of it is buffered so far.
	OpenBytes int `json:"open_bytes"`
}

// storedObject is a sealed segment on its way to the sink.
type storedObject struct {
	info SegmentInfo
	data []byte
}

// counters holds the recorder's cumulative statistics.
//
// They are atomics because every recording's subscriber goroutine updates them
// concurrently with the writer goroutine and with whatever reads [Stats].
type counters struct {
	started      atomic.Uint64
	stopped      atomic.Uint64
	frames       atomic.Uint64
	skipped      atomic.Uint64
	audioDropped atomic.Uint64
	resyncs      atomic.Uint64
	fragments    atomic.Uint64
	discarded    atomic.Uint64
	deferred     atomic.Uint64
	sealed       atomic.Uint64
	written      atomic.Uint64
	bytesWritten atomic.Uint64
	dropped      atomic.Uint64
	bytesDropped atomic.Uint64
	writeErrors  atomic.Uint64
}

// Recorder records selected live streams to an object store.
//
// Every method is safe on a nil receiver, so a media node started without an
// object store holds a nil *Recorder and needs no branch anywhere it is used.
//
// Lock order is one rule: mu is never held across a call into a recording's
// own lock, and a recording never takes mu while holding its own. Recordings
// are collected under mu and then inspected or cancelled without it.
type Recorder struct {
	streams Streams
	sink    objstore.Sink
	clk     clock.Clock
	log     *slog.Logger

	prefix   string
	node     string
	runToken string
	frag     fmp4.SegmentConfig
	maxAge   time.Duration
	maxBytes int
	hardCap  int
	putTO    time.Duration
	flushTO  time.Duration

	queue chan storedObject

	mu     sync.RWMutex
	active map[hub.StreamKey]*recording

	recentMu sync.Mutex
	recent   []SegmentInfo
	recentAt int

	runOnce  sync.Once
	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
	// ready closes once the writer loop is live. It removes the only startup
	// race the recorder has: a caller that launches Run in a goroutine and
	// then immediately shuts down would otherwise be shutting down a writer
	// that had never been scheduled.
	ready  chan struct{}
	closed atomic.Bool
	// finalErr is the final drain's outcome, written before done is closed and
	// read after it, so the channel close is the only synchronisation needed.
	// Close returns it because a final segment that never reached the object
	// store is lost footage and an operator must see it in the exit path.
	finalErr error

	stat counters
}

// recording is one active subscription plus the sink driving it.
type recording struct {
	sink   *segmentSink
	cancel func()
}

// New returns a recorder writing to cfg.Sink.
//
// It records nothing until [Recorder.Start] names a stream, and it uploads
// nothing until [Recorder.Run] is driving it — segments sealed before then wait
// in the bounded queue, which keeps startup ordering forgiving.
func New(cfg Config) (*Recorder, error) {
	if cfg.Streams == nil {
		return nil, fmt.Errorf("%w: nil streams", ErrInvalidArgument)
	}
	if cfg.Sink == nil {
		return nil, fmt.Errorf("%w: nil sink", ErrInvalidArgument)
	}

	// A per-process token keeps keys unique across restarts. Without it the
	// first segment after a restart collides with the first segment of the
	// previous run, and the overwrite destroys footage that is already
	// referenced elsewhere.
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, fmt.Errorf("recorder: read entropy: %w", err)
	}

	maxBytes := orDefaultInt(cfg.SegmentBytes, DefaultSegmentBytes)
	r := &Recorder{
		streams:  cfg.Streams,
		sink:     cfg.Sink,
		clk:      cfg.Clock,
		log:      cfg.Logger,
		prefix:   normalisePrefix(cfg.KeyPrefix),
		node:     sanitiseKeyPart(orDefaultString(cfg.NodeID, DefaultNodeID)),
		runToken: hex.EncodeToString(b[:]),
		frag:     cfg.Fragments,
		maxAge:   orDefaultDuration(cfg.SegmentDuration, DefaultSegmentDuration),
		maxBytes: maxBytes,
		hardCap:  hardCapFactor * maxBytes,
		putTO:    orDefaultDuration(cfg.PutTimeout, DefaultPutTimeout),
		flushTO:  orDefaultDuration(cfg.ShutdownFlush, DefaultShutdownFlush),
		queue:    make(chan storedObject, orDefaultInt(cfg.QueueDepth, DefaultQueueDepth)),
		active:   make(map[hub.StreamKey]*recording),
		recent:   make([]SegmentInfo, 0, orDefaultInt(cfg.RecentSegments, DefaultRecentSegments)),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		ready:    make(chan struct{}),
	}
	if r.clk == nil {
		r.clk = clock.System{}
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	return r, nil
}

// Start begins recording the stream identified by key.
//
// It attaches a muxer to the hub as an ordinary subscriber, so recording
// neither sees nor affects anything ingest or the other viewers do. The stream
// must already be published: there is no queue of intentions here, because a
// recording that silently waits for a device that never connects is
// indistinguishable from one that is running.
//
// ctx bounds the subscription in addition to the recorder's own lifetime. Pass
// the process context, not a request's: a recording outlives whatever asked
// for it.
func (r *Recorder) Start(ctx context.Context, key hub.StreamKey) error {
	if r == nil {
		return ErrDisabled
	}
	if r.closed.Load() {
		return fmt.Errorf("recorder: start %s: %w", key, ErrClosed)
	}

	stream, ok := r.streams.Stream(key)
	if !ok {
		return fmt.Errorf("recorder: start %s: %w", key, hub.ErrStreamNotFound)
	}
	info := stream.Info()

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.active[key]; dup {
		return fmt.Errorf("recorder: start %s: %w", key, ErrAlreadyRecording)
	}

	c, cerr := codecOf(info)
	if cerr != nil {
		return fmt.Errorf("recorder: start %s: %w", key, cerr)
	}

	sink := newSegmentSink(r, key, c)
	cancel, err := stream.Subscribe(ctx, sink)
	if err != nil {
		return fmt.Errorf("recorder: start %s: %w", key, err)
	}
	r.active[key] = &recording{sink: sink, cancel: cancel}
	r.stat.started.Add(1)

	r.log.InfoContext(ctx, "recording started",
		slog.String("stream", key.String()),
		slog.String("codec", c.String()),
	)
	return nil
}

// codecOf picks the MP4 sample entry for a stream.
//
// There is deliberately no fallback. This used to answer H.264 for anything
// that was not literally "h265", including a stream whose codec was not known
// yet — and a subscription is attached the moment an operator asks to record,
// which is routinely before the first frame. An H.265 stream written into an
// avc1 track is not a degraded recording: ffprobe reads one back as a 4x10
// H.264 clip and no player will open it, so the footage was captured, billed,
// stored and lost. Refusing to start is recoverable; storing that is not.
//
// The ingest plane declares the codec when it opens the stream (see
// internal/pipeline), so in production this only refuses a stream that carries
// no video at all — an audio-only channel, which an MP4 recording could not
// hold anyway.
func codecOf(info hub.StreamInfo) (au.Codec, error) {
	switch c := info.VideoCodec(); c {
	case au.CodecH264, au.CodecH265:
		return c, nil
	case au.CodecUnknown:
		return au.CodecUnknown, fmt.Errorf("%w: stream reports codec %q", ErrCodecUnknown, info.Codec)
	default:
		return au.CodecUnknown, fmt.Errorf("%w: stream reports codec %q", ErrCodecUnknown, info.Codec)
	}
}

// Stop ends the recording of key.
//
// It returns once the subscription's goroutine has exited and the trailing
// segment has been sealed and queued, so a caller that stops a recording and
// then shuts the process down cannot lose the last segment. It does not wait
// for the upload; [Recorder.Close] does that.
func (r *Recorder) Stop(key hub.StreamKey) error {
	if r == nil {
		return ErrDisabled
	}
	rec, ok := r.take(key)
	if !ok {
		return fmt.Errorf("recorder: stop %s: %w", key, ErrNotRecording)
	}
	// Outside the lock on purpose: cancel blocks until the sink has been
	// closed, and closing the sink calls back in to clear the same map.
	rec.cancel()
	return nil
}

// take removes and returns a recording.
func (r *Recorder) take(key hub.StreamKey) (*recording, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.active[key]
	if ok {
		delete(r.active, key)
	}
	return rec, ok
}

// finish clears a recording that ended on its own — because the device
// disconnected, the hub closed, or the sink failed — so that a later Start on
// the same stream is accepted rather than reported as a duplicate.
//
// The identity check matters: Stop has already removed its own entry by the
// time the sink closes, and a Start that raced it must not be undone.
func (r *Recorder) finish(key hub.StreamKey, s *segmentSink) {
	r.mu.Lock()
	if rec, ok := r.active[key]; ok && rec.sink == s {
		delete(r.active, key)
	}
	r.mu.Unlock()
	r.stat.stopped.Add(1)
}

// Recording reports whether key is being recorded.
func (r *Recorder) Recording(key hub.StreamKey) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.active[key]
	return ok
}

// Recordings returns a snapshot of every running recording.
func (r *Recorder) Recordings() []RecordingInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	sinks := make([]*segmentSink, 0, len(r.active))
	for _, rec := range r.active {
		sinks = append(sinks, rec.sink)
	}
	r.mu.RUnlock()

	// Snapshotting outside the lock keeps the rule that mu is never held while
	// a recording's own lock is taken.
	out := make([]RecordingInfo, 0, len(sinks))
	for _, s := range sinks {
		out = append(out, s.Info())
	}
	sortRecordings(out)
	return out
}

// Segments returns the most recently written segments, oldest first.
//
// This is how an operator locates footage without listing the bucket: each
// entry carries the key and the wall-clock range it covers. It is bounded; see
// [DefaultRecentSegments].
func (r *Recorder) Segments() []SegmentInfo {
	if r == nil {
		return nil
	}
	r.recentMu.Lock()
	defer r.recentMu.Unlock()

	out := make([]SegmentInfo, 0, len(r.recent))
	// The ring's oldest entry sits at recentAt once it has wrapped.
	out = append(out, r.recent[r.recentAt:]...)
	out = append(out, r.recent[:r.recentAt]...)
	return out
}

// remember records a written segment in the bounded ring.
func (r *Recorder) remember(info SegmentInfo) {
	r.recentMu.Lock()
	defer r.recentMu.Unlock()

	if len(r.recent) < cap(r.recent) {
		r.recent = append(r.recent, info)
		return
	}
	r.recent[r.recentAt] = info
	r.recentAt = (r.recentAt + 1) % len(r.recent)
}

// Stats returns cumulative counters. It is nil-safe.
func (r *Recorder) Stats() Stats {
	if r == nil {
		return Stats{}
	}
	r.mu.RLock()
	active := len(r.active)
	r.mu.RUnlock()

	return Stats{
		Active:             active,
		Started:            r.stat.started.Load(),
		Stopped:            r.stat.stopped.Load(),
		Frames:             r.stat.frames.Load(),
		Skipped:            r.stat.skipped.Load(),
		AudioDropped:       r.stat.audioDropped.Load(),
		Resyncs:            r.stat.resyncs.Load(),
		Fragments:          r.stat.fragments.Load(),
		DiscardedFragments: r.stat.discarded.Load(),
		RollsDeferred:      r.stat.deferred.Load(),
		Sealed:             r.stat.sealed.Load(),
		Written:            r.stat.written.Load(),
		BytesWritten:       r.stat.bytesWritten.Load(),
		Dropped:            r.stat.dropped.Load(),
		BytesDropped:       r.stat.bytesDropped.Load(),
		WriteErrors:        r.stat.writeErrors.Load(),
	}
}

// enqueue hands a sealed segment to the writer without ever blocking.
//
// It runs on a hub subscriber goroutine, so blocking here would make the
// recorder a slow consumer and cost live frames. A segment that finds the queue
// full is dropped whole and counted: the recording gains a gap, every segment
// that was written stays playable, and no viewer notices.
func (r *Recorder) enqueue(obj storedObject) {
	r.stat.sealed.Add(1)
	select {
	case r.queue <- obj:
	default:
		r.stat.dropped.Add(1)
		r.stat.bytesDropped.Add(uint64(len(obj.data)))
		r.log.Warn("recording segment dropped, object store is behind",
			slog.String("segment_key", obj.info.Key),
			slog.String("stream", obj.info.Stream.String()),
			slog.Int("segment_bytes", len(obj.data)),
		)
	}
}

// Run uploads sealed segments until ctx is cancelled or [Recorder.Close] is
// called, then flushes everything still held and returns.
//
// It blocks, so a caller runs it the way it runs the ingest and HTTP servers.
// A second call reports [ErrRunning] rather than starting a second writer:
// segments must reach the object store in the order they were sealed, which is
// the order an operator listing a prefix reads them in.
func (r *Recorder) Run(ctx context.Context) error {
	if r == nil {
		return nil
	}
	claimed := false
	r.runOnce.Do(func() { claimed = true })
	if !claimed {
		// Close claimed the writer for its own inline drain. That ordering is
		// legitimate — a process can shut down before this goroutine is ever
		// scheduled — so it is not an error, and reporting one would make a
		// clean shutdown log a failure. A second concurrent Run is a different
		// thing entirely and does report.
		if r.closed.Load() {
			return nil
		}
		return ErrRunning
	}
	defer close(r.done)
	close(r.ready)

	for {
		select {
		case <-ctx.Done():
			r.finalErr = r.shutdown(ctx)
			return r.finalErr
		case <-r.stop:
			r.finalErr = r.shutdown(ctx)
			return r.finalErr
		case obj := <-r.queue:
			r.writeLogged(ctx, obj)
		}
	}
}

// Ready returns a channel closed once [Recorder.Run] is driving the writer.
//
// Waiting on it after launching Run removes the startup race: without it a
// process that starts a recorder and immediately stops again can tear down a
// writer goroutine that has not yet been scheduled.
func (r *Recorder) Ready() <-chan struct{} {
	if r == nil {
		// A nil recorder never becomes ready and a caller blocking on it would
		// hang forever. A closed channel is the honest answer: there is nothing
		// left to wait for.
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return r.ready
}

// Close stops every recording, seals their trailing segments and drains the
// upload queue.
//
// It is idempotent, nil-safe and safe to call without [Recorder.Run]. Not
// calling it is the failure worth stating plainly: an unflushed final segment
// is footage that was captured and then thrown away.
func (r *Recorder) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.closed.Store(true)

	neverRan := false
	// Claiming runOnce here is what makes Close safe without Run: no writer can
	// be launched afterwards, so the inline drain below owns the queue.
	r.runOnce.Do(func() { neverRan = true })
	r.stopOnce.Do(func() { close(r.stop) })

	if neverRan {
		defer close(r.done)
		return r.shutdown(ctx)
	}
	select {
	case <-r.done:
		return r.finalErr
	case <-ctx.Done():
		return fmt.Errorf("recorder: shutdown: %w", ctx.Err())
	}
}

// shutdown ends every recording and writes everything still held.
//
// The uploads run under a context detached from ctx but bounded by
// ShutdownFlush. Detached on purpose: shutdown is normally SIGTERM, and writing
// the last segments into an already-cancelled context would fail every one of
// them at exactly the moment they matter most.
//
// Recordings are torn down on their own goroutine while this one keeps draining
// the queue. That ordering is the whole point: tearing them down first would
// seal every trailing segment into a queue nobody is emptying, and the ones
// that did not fit would be dropped — losing precisely the footage the final
// flush exists to save.
//
// If the budget runs out first this returns anyway and leaves that goroutine
// running. Abandoning it is deliberate: the process is on its way out, and a
// shutdown that hangs is worse than one that reports lost segments.
func (r *Recorder) shutdown(ctx context.Context) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.flushTO)
	defer cancel()

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		r.stopAll()
	}()

	var firstErr error
	for draining := true; draining; {
		select {
		case obj := <-r.queue:
			if err := r.write(fctx, obj); err != nil && firstErr == nil {
				firstErr = err
			}
		case <-stopped:
			draining = false
		case <-fctx.Done():
			// The flush budget is the bound on shutdown, so it has to be a bound
			// here too. stopAll cancels recordings one at a time and each may
			// spend up to the hub's drain budget writing out what was queued for
			// it, so a node with many recordings can genuinely outlive
			// ShutdownFlush. Without this case that loop would keep waiting, Run
			// would never return, r.done would never close, and the caller's
			// wg.Wait would block for ever — a hang at SIGTERM, which is the one
			// place a process must not hang.
			r.log.ErrorContext(ctx, "final recording flush timed out; trailing segments may be lost",
				slog.Duration("budget", r.flushTO))
			if firstErr == nil {
				firstErr = fmt.Errorf("recorder: shutdown: %w", fctx.Err())
			}
			// Nothing below can write with an expired context, so report what is
			// known rather than turning every queued segment into its own error.
			return firstErr
		}
	}
	for {
		select {
		case obj := <-r.queue:
			if err := r.write(fctx, obj); err != nil && firstErr == nil {
				firstErr = err
			}
		default:
			if firstErr != nil {
				r.log.ErrorContext(ctx, "final recording flush failed",
					slog.String("error", firstErr.Error()))
			}
			return firstErr
		}
	}
}

// stopAll ends every running recording, sealing each trailing segment.
func (r *Recorder) stopAll() {
	r.mu.Lock()
	recs := make([]*recording, 0, len(r.active))
	for _, rec := range r.active {
		recs = append(recs, rec)
	}
	r.active = make(map[hub.StreamKey]*recording)
	r.mu.Unlock()

	// Cancelling outside the lock matters: each sink calls finish on its way
	// out, which needs the same lock.
	for _, rec := range recs {
		rec.cancel()
	}
}

// write uploads one segment.
func (r *Recorder) write(ctx context.Context, obj storedObject) error {
	pctx, cancel := context.WithTimeout(ctx, r.putTO)
	defer cancel()

	if err := r.sink.Put(pctx, obj.info.Key, obj.data); err != nil {
		r.stat.writeErrors.Add(1)
		return fmt.Errorf("recorder: write segment %q: %w", obj.info.Key, err)
	}
	r.stat.written.Add(1)
	r.stat.bytesWritten.Add(uint64(len(obj.data)))
	r.remember(obj.info)
	return nil
}

// writeLogged uploads and reports the outcome.
//
// A failed upload is counted and the segment discarded rather than retried
// indefinitely into memory, for the same reason the gateway's archive discards
// one: unbounded retry is an unbounded queue with extra steps. Surviving a
// sustained object-store outage without loss needs an on-disk spool, which is a
// different component with its own durability story.
func (r *Recorder) writeLogged(ctx context.Context, obj storedObject) {
	if err := r.write(ctx, obj); err != nil {
		r.log.ErrorContext(ctx, "recording segment upload failed",
			slog.String("segment_key", obj.info.Key),
			slog.String("stream", obj.info.Stream.String()),
			slog.Int("segment_bytes", len(obj.data)),
			slog.String("error", err.Error()),
		)
		return
	}
	r.log.InfoContext(ctx, "recording segment written",
		slog.String("segment_key", obj.info.Key),
		slog.String("stream", obj.info.Stream.String()),
		slog.Time("started_at", obj.info.StartedAt),
		slog.Duration("media_duration", obj.info.MediaDuration),
		slog.Int("segment_bytes", len(obj.data)),
	)
}

// segmentKey names one stored segment.
//
// The hour partition comes first so the bucket sorts chronologically and so a
// lifecycle rule or a prefix-scoped IAM policy can address a time range; the
// stream comes next so one camera's footage is a single prefix; and the
// filename carries the node, a millisecond timestamp, the run token and a
// sequence number, which together make the key unique and every object
// attributable without opening it.
func (r *Recorder) segmentKey(key hub.StreamKey, at time.Time, seq uint64) string {
	utc := at.UTC()
	return fmt.Sprintf("%s%s%s/ch%d/%s-%sZ-%s-%06d%s",
		r.prefix,
		utc.Format("2006/01/02/15/"),
		sanitiseKeyPart(key.TerminalID),
		key.Channel,
		r.node,
		utc.Format("20060102T150405.000"),
		r.runToken,
		seq,
		SegmentExt,
	)
}

// unknownTerminal names a stream whose terminal identifier is empty or is made
// entirely of characters that may not appear in a key.
const unknownTerminal = "unknown"

// sanitiseKeyPart reduces a device-supplied identifier to characters that are
// safe in an object key.
//
// Terminal identifiers arrive from the device. A JT/T 808 terminal phone number
// is BCD digits and a vendor IMEI is alphanumeric, so in normal operation this
// changes nothing — but "the device names the object" is a path-traversal
// primitive the moment a vendor sends something unexpected, and [objstore] is
// the last line of defence rather than the only one.
func sanitiseKeyPart(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, c := range []byte(s) {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-', c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return unknownTerminal
	}
	return b.String()
}

// sortRecordings orders snapshots by stream so listings and logs are stable.
func sortRecordings(v []RecordingInfo) {
	slices.SortFunc(v, func(a, b RecordingInfo) int {
		if c := strings.Compare(a.Stream.TerminalID, b.Stream.TerminalID); c != 0 {
			return c
		}
		return int(a.Stream.Channel) - int(b.Stream.Channel)
	})
}

// normalisePrefix returns a key prefix that ends in a separator.
func normalisePrefix(p string) string {
	if p == "" {
		return DefaultKeyPrefix
	}
	if p[len(p)-1] != '/' {
		return p + "/"
	}
	return p
}

func orDefaultInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func orDefaultDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func orDefaultString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
