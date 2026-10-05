package store

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [FindingSinkConfig].
const (
	// DefaultFindingFlushInterval is how often coalesced findings are written.
	// Longer than the event sink's, because findings are diagnostic rather
	// than operational: nobody watches them in real time, and a longer window
	// coalesces harder.
	DefaultFindingFlushInterval = 10 * time.Second
	// DefaultMaxFindingKeys bounds distinct in-memory findings. Findings are
	// supposed to be low-cardinality — one per unknown message id, one per
	// unmapped TLV — but the key is derived from device input, and a device
	// emitting random message ids would otherwise grow this map without limit.
	DefaultMaxFindingKeys = 4096
	// DefaultFindingFlushKeys triggers an early flush once this many distinct
	// findings are pending.
	DefaultFindingFlushKeys = 512
)

// FindingSinkConfig configures a [FindingSink].
type FindingSinkConfig struct {
	// Store is where findings are upserted. Required.
	Store *Store
	// Clock drives the flush interval. Nil means the system clock.
	Clock clock.Clock
	// Logger reports flush failures. Nil means [slog.Default].
	Logger *slog.Logger
	// FlushInterval is the time trigger. Zero means
	// [DefaultFindingFlushInterval].
	FlushInterval time.Duration
	// MaxKeys bounds distinct pending findings. Zero means
	// [DefaultMaxFindingKeys].
	MaxKeys int
	// FlushKeys is the cardinality trigger for an early flush. Zero means
	// [DefaultFindingFlushKeys].
	FlushKeys int
	// ShutdownFlush bounds the final flush. Zero means
	// [DefaultShutdownFlush].
	ShutdownFlush time.Duration
}

// findingKey is the coalescing key, matching the table's unique constraint.
type findingKey struct {
	imei string
	key  string
}

// FindingSinkStats is cumulative sink activity.
type FindingSinkStats struct {
	// Recorded is finding occurrences observed.
	Recorded int64
	// Coalesced is occurrences folded into an existing pending row — the
	// saving this sink exists for.
	Coalesced int64
	// Dropped is occurrences discarded because the distinct-key cap was hit.
	Dropped int64
	// Flushes and FlushErrors count write cycles.
	Flushes     int64
	FlushErrors int64
	// Pending is how many distinct findings are buffered right now.
	Pending int
}

// FindingSink is a coalescing, non-blocking [handler.FindingSink].
//
// Findings arrive at traffic rate: a vendor sending one undocumented TLV in
// every position report produces one finding per device per ten seconds, which
// across a fleet is thousands per second — all of them the same fact. Writing
// a row per occurrence would bury the one thing the table exists to say.
//
// So occurrences are folded in memory into one entry per (device, key) with a
// count, and flushed on an interval or once enough distinct keys accumulate.
// The database sees one statement per distinct finding per flush window,
// adding a count, and a finding seen ten thousand times remains one row.
//
// Record never blocks and never fails, because the handler calls it from the
// frame decode path with nowhere to report an error to. The distinct-key cap
// is what bounds memory when a device produces adversarial keys.
type FindingSink struct {
	store    *Store
	clk      clock.Clock
	log      *slog.Logger
	interval time.Duration
	maxKeys  int
	trigger  int
	shutdown time.Duration

	mu      sync.Mutex
	pending map[findingKey]*FindingRow

	startOnce sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
	done      chan struct{}
	wake      chan struct{}
	ready     chan struct{}
	closed    atomic.Bool

	recorded    atomic.Int64
	coalesced   atomic.Int64
	dropped     atomic.Int64
	flushes     atomic.Int64
	flushErrors atomic.Int64
}

// NewFindingSink returns a finding sink writing to cfg.Store.
func NewFindingSink(cfg FindingSinkConfig) (*FindingSink, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidArgument)
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &FindingSink{
		store:    cfg.Store,
		clk:      cfg.Clock,
		log:      cfg.Logger,
		interval: orDefaultDuration(cfg.FlushInterval, DefaultFindingFlushInterval),
		maxKeys:  orDefaultInt(cfg.MaxKeys, DefaultMaxFindingKeys),
		trigger:  orDefaultInt(cfg.FlushKeys, DefaultFindingFlushKeys),
		shutdown: orDefaultDuration(cfg.ShutdownFlush, DefaultShutdownFlush),
		pending:  make(map[findingKey]*FindingRow),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		wake:     make(chan struct{}, 1),
		ready:    make(chan struct{}),
	}, nil
}

// Start launches the flush goroutine. It is idempotent.
func (f *FindingSink) Start(ctx context.Context) {
	f.startOnce.Do(func() { go f.run(ctx) })
}

// Ready returns a channel closed once the flusher is running and its timer is
// armed, so a caller advancing an injected clock cannot race it.
func (f *FindingSink) Ready() <-chan struct{} { return f.ready }

// Record folds one finding occurrence into the pending set.
//
// Record implements handler.FindingSink.
func (f *FindingSink) Record(_ context.Context, deviceID, sessionID string, fd protocol.Finding) {
	if f.closed.Load() || fd.Key == "" {
		return
	}
	now := f.clk.Now().UTC()
	k := findingKey{imei: deviceID, key: fd.Key}

	f.mu.Lock()
	cur, ok := f.pending[k]
	switch {
	case ok:
		cur.Count++
		cur.LastSeen = now
		cur.Detail = fd.Detail
		cur.SessionID = sessionID
		f.coalesced.Add(1)
	case len(f.pending) >= f.maxKeys:
		f.mu.Unlock()
		f.dropped.Add(1)
		return
	default:
		f.pending[k] = &FindingRow{
			IMEI:      deviceID,
			SessionID: sessionID,
			Kind:      FindingKindName(fd.Kind),
			Key:       fd.Key,
			Detail:    fd.Detail,
			FirstSeen: now,
			LastSeen:  now,
			Count:     1,
		}
	}
	n := len(f.pending)
	f.mu.Unlock()

	f.recorded.Add(1)
	if n >= f.trigger {
		select {
		case f.wake <- struct{}{}:
		default:
		}
	}
}

// Close stops the flusher and writes whatever is pending.
func (f *FindingSink) Close(ctx context.Context) error {
	f.closed.Store(true)
	neverStarted := false
	f.startOnce.Do(func() { neverStarted = true })
	f.stopOnce.Do(func() { close(f.stop) })

	if neverStarted {
		defer close(f.done)
		return f.flushDetached(ctx)
	}
	select {
	case <-f.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("store: finding sink shutdown: %w", ctx.Err())
	}
}

// Flush writes the pending set immediately. Exported so a test, or an operator
// endpoint, can force the write without waiting for the interval.
func (f *FindingSink) Flush(ctx context.Context) error {
	rows := f.take()
	if len(rows) == 0 {
		return nil
	}
	if _, err := f.store.UpsertFindings(ctx, rows); err != nil {
		f.flushErrors.Add(1)
		return err
	}
	f.flushes.Add(1)
	return nil
}

// take swaps the pending set out under the lock.
func (f *FindingSink) take() []FindingRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pending) == 0 {
		return nil
	}
	rows := make([]FindingRow, 0, len(f.pending))
	for _, r := range f.pending {
		rows = append(rows, *r)
	}
	f.pending = make(map[findingKey]*FindingRow)
	return rows
}

// run is the flush goroutine.
func (f *FindingSink) run(ctx context.Context) {
	defer close(f.done)

	ticker := f.clk.NewTicker(f.interval)
	defer ticker.Stop()
	close(f.ready)

	for {
		select {
		case <-ctx.Done():
			f.flushLogged(ctx, f.flushDetached)
			return
		case <-f.stop:
			f.flushLogged(ctx, f.flushDetached)
			return
		case <-f.wake:
			f.flushLogged(ctx, f.Flush)
		case <-ticker.C():
			f.flushLogged(ctx, f.Flush)
		}
	}
}

// flushDetached writes the pending set under a context that survives ctx's
// cancellation, so a shutdown still records what it learned.
func (f *FindingSink) flushDetached(ctx context.Context) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.shutdown)
	defer cancel()
	return f.Flush(fctx)
}

// flushLogged runs a flush and logs any failure, since no caller can see it.
func (f *FindingSink) flushLogged(ctx context.Context, do func(context.Context) error) {
	if err := do(ctx); err != nil {
		f.log.ErrorContext(ctx, "finding flush failed", slog.String("error", err.Error()))
	}
}

// Stats returns cumulative counters.
func (f *FindingSink) Stats() FindingSinkStats {
	f.mu.Lock()
	pending := len(f.pending)
	f.mu.Unlock()
	return FindingSinkStats{
		Recorded:    f.recorded.Load(),
		Coalesced:   f.coalesced.Load(),
		Dropped:     f.dropped.Load(),
		Flushes:     f.flushes.Load(),
		FlushErrors: f.flushErrors.Load(),
		Pending:     pending,
	}
}

// FindingKindName renders a [protocol.FindingKind] for storage.
//
// The stored value is a name rather than the enum's numeric value on purpose:
// the constants are iota-ordered, so inserting a kind between two existing ones
// would silently reinterpret every historical row.
func FindingKindName(k protocol.FindingKind) string {
	switch k {
	case protocol.FindingKindUnknownMessage:
		return "unknown_message"
	case protocol.FindingKindUnknownTLV:
		return findingUnknownTLV
	case protocol.FindingKindUnmappedAlarm:
		return "unmapped_alarm"
	case protocol.FindingKindAmbiguousDialect:
		return "ambiguous_dialect"
	case protocol.FindingKindChecksumMismatch:
		return findingChecksumMismatch
	case protocol.FindingKindMalformedBody:
		return "malformed_body"
	case protocol.FindingKindQuirkObserved:
		return "quirk_observed"
	case protocol.FindingKindUnspecified:
		return LabelUnspecified
	default:
		return LabelUnspecified
	}
}

// Stored finding-kind labels that appear in more than one place.
const (
	// findingUnknownTLV is the most common finding: a vendor extra the active
	// profile does not map.
	findingUnknownTLV = "unknown_tlv"
	// findingChecksumMismatch is a frame that failed its checksum.
	findingChecksumMismatch = "checksum_mismatch"
)
