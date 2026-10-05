package archive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"

	"github.com/dashcams/platform/jt-runtime/objstore"
)

// Defaults for [Config].
const (
	// DefaultSegmentBytes is the size roll trigger. Four mebibytes is roughly
	// four thousand JT/T 808 frames, so it amortises one object-store request
	// across four thousand of them, and it uploads as a single PUT rather than
	// as a multipart sequence.
	DefaultSegmentBytes = 4 << 20
	// DefaultSegmentAge is the time roll trigger. It bounds how long a frame
	// sits only in memory on a quiet fleet, where the size trigger may not
	// fire for hours. It is also the window of frames a crashing gateway
	// loses, which is what stops it being much larger.
	DefaultSegmentAge = time.Minute
	// DefaultQueueDepth is how many sealed segments may await upload. With the
	// default segment size this caps the archive's backlog at 32 MiB. Deeper
	// buys nothing: if the object store is more than eight segments behind,
	// it is not coming back within the window that matters.
	DefaultQueueDepth = 8
	// DefaultMaxFrameBytes matches the transport's own frame ceiling. Anything
	// larger cannot have come off the wire.
	DefaultMaxFrameBytes = 4096
	// DefaultPutTimeout bounds one segment upload. Longer than this and the
	// queue is filling anyway, so failing fast and counting it beats holding
	// the single writer goroutine on a socket that is not coming back.
	DefaultPutTimeout = 30 * time.Second
	// DefaultShutdownFlush bounds the final drain. A gateway that cannot write
	// its last segments within this is being killed regardless, and hanging on
	// exit is worse than losing them.
	DefaultShutdownFlush = 15 * time.Second
	// DefaultKeyPrefix namespaces segments inside the bucket, so the capture
	// bucket's lifecycle rules and IAM policies can address them as a unit.
	DefaultKeyPrefix = "frames/"
)

// Config configures an [Archiver].
type Config struct {
	// Sink is where sealed segments are written. Required.
	Sink objstore.Sink
	// Clock drives the age-based roll. Nil means the system clock. Injected so
	// that rolling is tested by advancing a fake rather than by sleeping.
	Clock clock.Clock
	// Logger reports upload failures and drops, which no caller can observe:
	// Archive returns a reference, never an error.
	Logger *slog.Logger
	// NodeID appears in every segment key, so that segments from two gateways
	// sharing a bucket never collide and so that an operator can tell which
	// node wrote a capture. Empty uses "gateway".
	NodeID string
	// KeyPrefix is prepended to every key. Empty means [DefaultKeyPrefix]; a
	// prefix not ending in "/" gets one.
	KeyPrefix string
	// SegmentBytes is the size roll trigger. Zero means
	// [DefaultSegmentBytes].
	SegmentBytes int
	// SegmentAge is the time roll trigger. Zero means [DefaultSegmentAge].
	SegmentAge time.Duration
	// QueueDepth bounds sealed segments awaiting upload. Zero means
	// [DefaultQueueDepth].
	QueueDepth int
	// MaxFrameBytes caps one archived frame. Zero means
	// [DefaultMaxFrameBytes].
	MaxFrameBytes int
	// PutTimeout bounds one upload. Zero means [DefaultPutTimeout].
	PutTimeout time.Duration
	// ShutdownFlush bounds the final drain. Zero means
	// [DefaultShutdownFlush].
	ShutdownFlush time.Duration
}

// Stats is cumulative archiver activity.
type Stats struct {
	// Accepted is frames that were given a reference, and so are guaranteed a
	// place in a segment.
	Accepted int64
	// Dropped is frames refused because the upload queue was full or the
	// archiver was shutting down. Their events carry the zero
	// [canonical.RawRef] rather than a reference to bytes nobody wrote, so a
	// non-zero value here is lost fidelity, never a dangling pointer.
	Dropped int64
	// Oversize is frames refused for exceeding MaxFrameBytes. Non-zero means
	// the transport's frame ceiling and the archive's disagree.
	Oversize int64
	// Sealed is segments closed and handed to the writer.
	Sealed int64
	// Written is segments the sink accepted.
	Written int64
	// WriteErrors is uploads that failed. This is the one case where an event
	// can reference bytes that do not exist, so any non-zero value is an
	// alert rather than a statistic.
	WriteErrors int64
	// BytesWritten is segment bytes the sink accepted.
	BytesWritten int64
	// RollsDeferred is age-based rolls skipped because the writer queue was
	// full. Nothing is lost; the segment simply stays open and gets older.
	RollsDeferred int64
}

// sealedSegment is a finished segment on its way to the sink.
type sealedSegment struct {
	key     string
	data    []byte
	records int
}

// Archiver batches raw frames into segments and uploads them.
//
// Every method is safe on a nil receiver, which is how a gateway configured
// without an archive avoids a branch on the hot path — the same shape
// capture.Recorder uses.
type Archiver struct {
	sink     objstore.Sink
	clk      clock.Clock
	log      *slog.Logger
	prefix   string
	node     string
	runToken string
	segBytes int
	segAge   time.Duration
	maxFrame int
	putTO    time.Duration
	shutdown time.Duration

	// mu guards the open segment. It is held only for a bounded memory copy
	// and some arithmetic — never across I/O — because it serialises every
	// device connection goroutine in the process. Serialising them is not
	// incidental: one segment implies one running offset, and a running offset
	// implies a single point of allocation.
	mu       sync.Mutex
	buf      []byte
	key      string
	records  int
	openedAt time.Time
	segSeq   uint64
	// sealedOff is set once the final drain has taken the open segment, so a
	// connection goroutine racing shutdown cannot start a segment that will
	// never be written and hand out references into it.
	sealedOff bool

	queue chan sealedSegment

	startOnce sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
	done      chan struct{}
	// ready closes once the writer's roll ticker exists, so a test advancing
	// an injected clock cannot race its registration.
	ready  chan struct{}
	closed atomic.Bool
	// finalErr is the final drain's outcome, written by the writer goroutine
	// before it closes done and read by Close afterwards — the channel close
	// is the happens-before edge, so no lock is needed. Close returns it
	// because main logs what its closers report, and a final segment that did
	// not reach the object store is the one failure an operator must see: every
	// event decoded from it references bytes that do not exist.
	finalErr error

	accepted      atomic.Int64
	dropped       atomic.Int64
	oversize      atomic.Int64
	sealed        atomic.Int64
	written       atomic.Int64
	writeErrors   atomic.Int64
	bytesWritten  atomic.Int64
	rollsDeferred atomic.Int64
	// reportedDrops lets the writer log a burst of drops once per roll
	// interval rather than once per frame, so an overloaded object store does
	// not take the log pipeline with it.
	reportedDrops int64
}

// New returns an archiver writing to cfg.Sink.
//
// It is not running until [Archiver.Start]; frames archived before then
// accumulate in memory and are written once the writer starts, which keeps
// startup ordering forgiving.
func New(cfg Config) (*Archiver, error) {
	if cfg.Sink == nil {
		return nil, fmt.Errorf("%w: nil sink", ErrInvalidArgument)
	}
	segBytes := orDefaultInt(cfg.SegmentBytes, DefaultSegmentBytes)
	maxFrame := orDefaultInt(cfg.MaxFrameBytes, DefaultMaxFrameBytes)
	// A frame that cannot fit in an empty segment would roll the segment
	// forever without ever being stored, so the two limits are checked against
	// each other at construction rather than discovered as a livelock.
	if got := segmentHeaderLen + recordHeaderLen + maxFrame; segBytes < got {
		return nil, fmt.Errorf("%w: segment size %d cannot hold one %d-byte frame, need %d",
			ErrInvalidArgument, segBytes, maxFrame, got)
	}

	// A per-process token keeps keys unique across restarts. Without it the
	// first segment after a restart collides with the first segment of the
	// previous run, and the overwrite silently invalidates every reference
	// already published against it.
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, fmt.Errorf("archive: read entropy: %w", err)
	}

	a := &Archiver{
		sink:     cfg.Sink,
		clk:      cfg.Clock,
		log:      cfg.Logger,
		prefix:   normalisePrefix(cfg.KeyPrefix),
		node:     orDefaultString(cfg.NodeID, defaultNodeID),
		runToken: hex.EncodeToString(b[:]),
		segBytes: segBytes,
		segAge:   orDefaultDuration(cfg.SegmentAge, DefaultSegmentAge),
		maxFrame: maxFrame,
		putTO:    orDefaultDuration(cfg.PutTimeout, DefaultPutTimeout),
		shutdown: orDefaultDuration(cfg.ShutdownFlush, DefaultShutdownFlush),
		queue:    make(chan sealedSegment, orDefaultInt(cfg.QueueDepth, DefaultQueueDepth)),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		ready:    make(chan struct{}),
	}
	if a.clk == nil {
		a.clk = clock.System{}
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	return a, nil
}

// defaultNodeID names a gateway whose node identifier was not supplied.
const defaultNodeID = "gateway"

// Start launches the writer goroutine. It is idempotent and nil-safe.
func (a *Archiver) Start(ctx context.Context) {
	if a == nil {
		return
	}
	a.startOnce.Do(func() { go a.run(ctx) })
}

// Ready returns a channel closed once the writer is running and its roll timer
// is armed. Waiting on it before advancing an injected clock removes the only
// startup race the archiver has.
func (a *Archiver) Ready() <-chan struct{} {
	if a == nil {
		// A nil archiver never becomes ready, and a caller blocking on it
		// would hang forever; a closed channel is the honest answer, because
		// there is nothing left to wait for.
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return a.ready
}

// Archive copies f into the open segment and returns the reference that will
// locate it.
//
// It never blocks on I/O and never fails. A frame it cannot take — because the
// upload queue is full, the frame is impossibly large, or the archiver is
// shutting down — is counted and the zero [canonical.RawRef] is returned. The
// caller attaches whatever it gets to its event, so a dropped frame produces an
// event with no reference rather than an event referencing bytes that were
// never written.
//
// Archive implements [FrameArchiver].
func (a *Archiver) Archive(ctx context.Context, f Frame) canonical.RawRef {
	if a == nil || a.closed.Load() {
		return canonical.RawRef{}
	}
	if len(f.Bytes) == 0 {
		return canonical.RawRef{}
	}
	if len(f.Bytes) > a.maxFrame {
		a.oversize.Add(1)
		a.dropped.Add(1)
		// Rare enough to log every time: the transport caps frames below this,
		// so reaching it means the two limits have drifted apart.
		a.log.WarnContext(ctx, "frame too large to archive",
			slog.Int("frame_bytes", len(f.Bytes)),
			slog.Int("max_frame_bytes", a.maxFrame))
		return canonical.RawRef{}
	}

	at := f.At
	if at.IsZero() {
		at = a.clk.Now()
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.sealedOff {
		a.dropped.Add(1)
		return canonical.RawRef{}
	}
	// The roll is attempted before the offset is allocated. That ordering is
	// the whole guarantee: if the writer queue has no room the frame is
	// dropped and the open segment is left exactly as it was, so no reference
	// has been issued into a segment with a hole in it.
	if a.key != "" && len(a.buf)+recordHeaderLen+len(f.Bytes) > a.segBytes && !a.sealLocked() {
		a.dropped.Add(1)
		return canonical.RawRef{}
	}
	if a.key == "" {
		a.openLocked(at)
	}

	offset := int64(len(a.buf)) + recordHeaderLen
	a.buf = appendRecord(a.buf, f, at)
	a.records++
	a.accepted.Add(1)

	//nolint:gosec // len(f.Bytes) is refused above maxFrame earlier in this function
	return canonical.RawRef{CaptureID: a.key, Offset: offset, Length: int32(len(f.Bytes))}
}

// openLocked starts a new segment. The caller holds mu.
func (a *Archiver) openLocked(now time.Time) {
	a.segSeq++
	a.key = a.segmentKey(now, a.segSeq)
	// Allocated at full segment size once, so that appending frames never
	// reallocates and copies megabytes while a connection goroutine waits on
	// the mutex.
	a.buf = appendSegmentHeader(make([]byte, 0, a.segBytes), now)
	a.records = 0
	a.openedAt = now
}

// sealLocked hands the open segment to the writer, reporting whether it could.
// The caller holds mu.
//
// A false result means the writer queue is full. The segment stays open and
// intact, so the caller's only correct response is to refuse the frame that
// triggered the roll — never to append past the size limit, and never to
// discard bytes that references already point at.
func (a *Archiver) sealLocked() bool {
	if a.key == "" || a.records == 0 {
		return true
	}
	sealSegment(a.buf, a.records)
	select {
	case a.queue <- sealedSegment{key: a.key, data: a.buf, records: a.records}:
		a.sealed.Add(1)
		// Ownership of buf passes to the writer, so the next segment gets a
		// fresh allocation. Reusing it would be a use-after-hand-off that
		// corrupts a segment already queued for upload.
		a.buf, a.key, a.records = nil, "", 0
		return true
	default:
		return false
	}
}

// takeOpenLocked removes the open segment for the final drain. The caller
// holds mu.
func (a *Archiver) takeOpenLocked() (sealedSegment, bool) {
	a.sealedOff = true
	if a.key == "" || a.records == 0 {
		return sealedSegment{}, false
	}
	sealSegment(a.buf, a.records)
	s := sealedSegment{key: a.key, data: a.buf, records: a.records}
	a.buf, a.key, a.records = nil, "", 0
	a.sealed.Add(1)
	return s, true
}

// segmentKey names a segment.
//
// The hour partition is what makes the archive operable: S3 lifecycle rules and
// prefix-scoped IAM both work on key prefixes, and an operator answering "what
// did this fleet send between 03:00 and 04:00" lists one prefix instead of the
// bucket. The node and run tokens make the key unique across gateways and
// across restarts of the same gateway.
func (a *Archiver) segmentKey(now time.Time, seq uint64) string {
	return fmt.Sprintf("%s%s%s-%s-%06d%s",
		a.prefix, now.UTC().Format("2006/01/02/15/"), a.node, a.runToken, seq, SegmentExt)
}

// run is the single writer goroutine.
func (a *Archiver) run(ctx context.Context) {
	defer close(a.done)

	ticker := a.clk.NewTicker(a.segAge)
	defer ticker.Stop()
	close(a.ready)

	for {
		select {
		case <-ctx.Done():
			a.finaliseLogged(ctx)
			return
		case <-a.stop:
			a.finaliseLogged(ctx)
			return
		case s := <-a.queue:
			a.putLogged(ctx, s)
		case <-ticker.C():
			a.rollStale()
			a.reportDrops(ctx)
		}
	}
}

// rollStale seals the open segment once it has aged out.
//
// The check is on the roll ticker rather than on a per-segment timer because
// the archiver has exactly one open segment: a ticker at the roll interval
// bounds a segment's age at twice that interval, which is a far better trade
// than re-arming a timer under the ingest mutex on every frame.
func (a *Archiver) rollStale() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.key == "" || a.records == 0 || a.clk.Since(a.openedAt) < a.segAge {
		return
	}
	if !a.sealLocked() {
		// Nothing is lost: the segment stays open and will be sealed on the
		// next tick, or by a frame that no longer fits, or by shutdown.
		a.rollsDeferred.Add(1)
	}
}

// Close stops the writer, seals the open segment and drains the queue.
//
// It is idempotent, nil-safe and safe to call without Start. Not calling it is
// the failure mode worth stating plainly: an unflushed final segment means
// every event decoded from it references bytes that do not exist.
func (a *Archiver) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.closed.Store(true)

	neverStarted := false
	// Claiming startOnce here is what makes Close safe without Start: no
	// writer goroutine can be launched afterwards, so the inline drain below
	// owns the queue uncontended.
	a.startOnce.Do(func() { neverStarted = true })
	a.stopOnce.Do(func() { close(a.stop) })

	if neverStarted {
		defer close(a.done)
		return a.finalise(ctx)
	}
	select {
	case <-a.done:
		return a.finalErr
	case <-ctx.Done():
		return fmt.Errorf("archive: shutdown: %w", ctx.Err())
	}
}

// finalise writes everything still held, under a context detached from ctx's
// cancellation but bounded by ShutdownFlush.
//
// Detached on purpose: shutdown is normally triggered by SIGTERM, and writing
// the last segments into an already-cancelled context would fail every upload
// at exactly the moment the references to them have already been published.
func (a *Archiver) finalise(ctx context.Context) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.shutdown)
	defer cancel()

	a.reportDrops(fctx)

	a.mu.Lock()
	last, ok := a.takeOpenLocked()
	a.mu.Unlock()

	var firstErr error
	// Queued segments go first so that segments reach the sink in the order
	// they were sealed, which is the order an operator listing a prefix will
	// read them in.
	for {
		select {
		case s := <-a.queue:
			if err := a.put(fctx, s); err != nil && firstErr == nil {
				firstErr = err
			}
		default:
			if ok {
				if err := a.put(fctx, last); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			return firstErr
		}
	}
}

// finaliseLogged runs the final drain for the writer goroutine, recording the
// outcome for Close to return. It runs before done is closed, so the write to
// finalErr is ordered before any read of it.
func (a *Archiver) finaliseLogged(ctx context.Context) {
	a.finalErr = a.finalise(ctx)
	if a.finalErr != nil {
		a.log.ErrorContext(ctx, "final archive flush failed", slog.String("error", a.finalErr.Error()))
	}
}

// put uploads one segment.
func (a *Archiver) put(ctx context.Context, s sealedSegment) error {
	pctx, cancel := context.WithTimeout(ctx, a.putTO)
	defer cancel()

	if err := a.sink.Put(pctx, s.key, s.data); err != nil {
		a.writeErrors.Add(1)
		return fmt.Errorf("archive: write segment %q: %w", s.key, err)
	}
	a.written.Add(1)
	a.bytesWritten.Add(int64(len(s.data)))
	return nil
}

// putLogged uploads and records the outcome.
//
// A failed upload is counted and the segment discarded rather than retried
// indefinitely into memory, for the same reason internal/store discards a
// failed batch: unbounded retry is an unbounded queue with extra steps.
// Surviving a sustained object-store outage without loss needs an on-disk
// spool, which is a different component with its own durability story.
func (a *Archiver) putLogged(ctx context.Context, s sealedSegment) {
	if err := a.put(ctx, s); err != nil {
		a.log.ErrorContext(ctx, "archive segment upload failed",
			slog.String("segment_key", s.key),
			slog.Int("records", s.records),
			slog.Int("segment_bytes", len(s.data)),
			slog.String("error", err.Error()))
	}
}

// reportDrops emits one line per roll interval for a burst of drops.
func (a *Archiver) reportDrops(ctx context.Context) {
	total := a.dropped.Load()
	if total == a.reportedDrops {
		return
	}
	a.log.WarnContext(ctx, "frames dropped, archive queue full",
		slog.Int64("dropped_since_last", total-a.reportedDrops),
		slog.Int64("dropped_total", total))
	a.reportedDrops = total
}

// Stats returns cumulative counters. It is nil-safe.
func (a *Archiver) Stats() Stats {
	if a == nil {
		return Stats{}
	}
	return Stats{
		Accepted:      a.accepted.Load(),
		Dropped:       a.dropped.Load(),
		Oversize:      a.oversize.Load(),
		Sealed:        a.sealed.Load(),
		Written:       a.written.Load(),
		WriteErrors:   a.writeErrors.Load(),
		BytesWritten:  a.bytesWritten.Load(),
		RollsDeferred: a.rollsDeferred.Load(),
	}
}

// FrameArchiver is the archive as a caller on the ingest path needs it: hand
// over a frame, get back the reference to put on the event.
//
// It exists so the handler depends on the behaviour rather than on the
// implementation, and so a test can substitute one that always returns the zero
// reference. *Archiver satisfies it and is safe when nil, so the handler may
// hold the concrete type instead and pay nothing when archiving is off.
type FrameArchiver interface {
	Archive(ctx context.Context, f Frame) canonical.RawRef
}

var _ FrameArchiver = (*Archiver)(nil)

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
