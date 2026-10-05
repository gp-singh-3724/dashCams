package store

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [EventSinkConfig].
const (
	// DefaultQueueDepth is roughly a second of a large fleet's event rate.
	// Larger buys nothing: if the writer is more than a second behind, the
	// database is in trouble and a deeper queue only delays finding out while
	// holding events that are getting staler.
	DefaultQueueDepth = 16384
	// DefaultBatchSize is the size trigger for a flush. Five hundred pipelined
	// INSERTs is one round trip and a few milliseconds of server work, which
	// keeps per-event latency low while amortising the round trip across
	// enough rows to matter.
	DefaultBatchSize = 500
	// DefaultFlushInterval is the time trigger. It bounds how long an event
	// sits unwritten on a quiet fleet, where the size trigger may never fire.
	DefaultFlushInterval = time.Second
	// DefaultShutdownFlush bounds the final flush during shutdown. A gateway
	// that cannot write its last batch within this is going to be killed
	// anyway, and hanging on exit is worse than losing a second of telemetry.
	DefaultShutdownFlush = 5 * time.Second
)

// EventSinkConfig configures an [EventSink].
type EventSinkConfig struct {
	// Store is where batches are written. Required.
	Store *Store
	// Clock drives the flush interval. Nil means the system clock. Injected so
	// that the interval flush is tested by advancing a fake clock rather than
	// by sleeping, which is what keeps the test suite fast and deterministic.
	Clock clock.Clock
	// Logger reports flush failures and drops, which no caller can observe
	// directly because Publish never fails. Nil means [slog.Default].
	Logger *slog.Logger
	// QueueDepth bounds buffered events. Zero means [DefaultQueueDepth].
	QueueDepth int
	// BatchSize is the size flush trigger. Zero means [DefaultBatchSize].
	BatchSize int
	// FlushInterval is the time flush trigger. Zero means
	// [DefaultFlushInterval].
	FlushInterval time.Duration
	// ShutdownFlush bounds the final flush. Zero means
	// [DefaultShutdownFlush].
	ShutdownFlush time.Duration
}

// EventSinkStats is cumulative sink activity.
type EventSinkStats struct {
	// Accepted is events taken onto the queue.
	Accepted int64
	// Dropped is events refused because the queue was full. Any non-zero
	// value here is an alert: it means the database could not keep up with
	// ingest and telemetry was lost.
	Dropped int64
	// Flushes is completed flush cycles.
	Flushes int64
	// FlushErrors is flush cycles that failed. The events in a failed flush
	// are gone; see [EventSink] for why they are not retried.
	FlushErrors int64
	// Locations and Alarms are rows written.
	Locations int64
	Alarms    int64
	// Invalid is events the sink could not map to any table, which means the
	// gateway produced an event with an unset kind.
	Invalid int64
}

// EventSink is a bounded, batching, non-blocking [handler.EventSink].
//
// Publish is called from device connection goroutines, so it must never block
// on the database. It appends to a fixed-size queue and returns; a single
// writer goroutine drains the queue and flushes on whichever trigger comes
// first, batch size or flush interval.
//
// When the queue is full events are dropped and counted. That is a deliberate
// choice and worth defending: the alternative — blocking Publish — pushes back
// into the socket read loop, which stops the gateway acknowledging frames,
// which makes every device in the fleet time out and reconnect at once. A
// database that is already struggling then receives a fleet-wide reconnect
// storm on top. Losing a bounded amount of telemetry and raising an alert is
// strictly better than converting a database slowdown into a fleet outage.
//
// A failed flush is counted and its batch discarded rather than retried
// indefinitely into memory, for the same reason: unbounded retry is just an
// unbounded queue with extra steps. Surviving a sustained database outage
// without loss needs an on-disk spool, which is a separate component with its
// own durability story, not a bigger slice.
type EventSink struct {
	store    *Store
	clk      clock.Clock
	log      *slog.Logger
	queue    chan canonical.Event
	batch    int
	interval time.Duration
	shutdown time.Duration

	startOnce sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
	done      chan struct{}
	// ready closes once the writer goroutine's ticker exists, so that a caller
	// advancing an injected clock cannot race the ticker's registration.
	ready  chan struct{}
	closed atomic.Bool

	accepted    atomic.Int64
	dropped     atomic.Int64
	flushes     atomic.Int64
	flushErrors atomic.Int64
	locations   atomic.Int64
	alarms      atomic.Int64
	invalid     atomic.Int64
	// reportedDrops lets the writer log a drop burst once per flush rather
	// than once per event, so the log pipeline is not the second casualty of
	// an overload.
	reportedDrops int64
}

// NewEventSink returns a sink writing to cfg.Store.
//
// The sink is not running until [EventSink.Start] is called; Publish before
// Start fills the queue and is flushed once the writer starts, which keeps
// startup ordering forgiving.
func NewEventSink(cfg EventSinkConfig) (*EventSink, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidArgument)
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &EventSink{
		store:    cfg.Store,
		clk:      cfg.Clock,
		log:      cfg.Logger,
		queue:    make(chan canonical.Event, orDefaultInt(cfg.QueueDepth, DefaultQueueDepth)),
		batch:    orDefaultInt(cfg.BatchSize, DefaultBatchSize),
		interval: orDefaultDuration(cfg.FlushInterval, DefaultFlushInterval),
		shutdown: orDefaultDuration(cfg.ShutdownFlush, DefaultShutdownFlush),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		ready:    make(chan struct{}),
	}, nil
}

// Start launches the writer goroutine. It is idempotent.
func (s *EventSink) Start(ctx context.Context) {
	s.startOnce.Do(func() { go s.run(ctx) })
}

// Ready returns a channel closed once the writer is running and its flush
// timer is armed. Waiting on it before advancing an injected clock removes the
// only startup race the sink has.
func (s *EventSink) Ready() <-chan struct{} { return s.ready }

// Publish queues an event for durable storage.
//
// It never blocks and, apart from a cancelled context or a closed sink, never
// fails: a full queue drops the event and increments [EventSinkStats.Dropped].
// Returning an error on drop was considered and rejected — the handler logs
// every publish error, so a fleet-wide overload would produce one log line per
// dropped event and take the log pipeline down with the database.
//
// Publish implements handler.EventSink.
func (s *EventSink) Publish(ctx context.Context, ev canonical.Event) error {
	if s.closed.Load() {
		return fmt.Errorf("%w: event sink", ErrClosed)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("store: publish: %w", err)
	}
	select {
	case s.queue <- ev:
		s.accepted.Add(1)
		return nil
	default:
		s.dropped.Add(1)
		return nil
	}
}

// Close stops the writer and flushes whatever is pending.
//
// It is idempotent and safe to call without Start. The final flush uses a
// context detached from ctx's cancellation but bounded by ShutdownFlush, so a
// shutdown triggered by SIGTERM still gets its last batch to disk instead of
// writing into an already-cancelled context.
func (s *EventSink) Close(ctx context.Context) error {
	s.closed.Store(true)
	neverStarted := false
	// Claiming startOnce here is what makes Close safe without Start: it
	// guarantees no writer goroutine can be launched afterwards, so the
	// inline drain below owns the queue uncontended.
	s.startOnce.Do(func() { neverStarted = true })
	s.stopOnce.Do(func() { close(s.stop) })

	if neverStarted {
		return s.drainInline(ctx)
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("store: event sink shutdown: %w", ctx.Err())
	}
}

// drainInline flushes a sink that was never started.
func (s *EventSink) drainInline(ctx context.Context) error {
	defer close(s.done)
	s.reportDrops(ctx)
	buf := s.drain(nil)
	if len(buf) == 0 {
		return nil
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.shutdown)
	defer cancel()
	return s.flush(fctx, buf)
}

// run is the single writer goroutine.
func (s *EventSink) run(ctx context.Context) {
	defer close(s.done)

	ticker := s.clk.NewTicker(s.interval)
	defer ticker.Stop()
	close(s.ready)

	buf := make([]canonical.Event, 0, s.batch)
	for {
		select {
		// Both exit paths drain the queue before the final flush. Flushing
		// only buf would silently discard everything a producer had already
		// handed over but that had not yet been moved out of the queue, and
		// Close would still report success — the shutdown would look clean
		// while losing exactly the events it was meant to save.
		case <-ctx.Done():
			s.finalFlush(ctx, s.drain(buf))
			return
		case <-s.stop:
			s.finalFlush(ctx, s.drain(buf))
			return
		case ev := <-s.queue:
			buf = append(buf, ev)
			if len(buf) >= s.batch {
				s.flushLogged(ctx, buf)
				buf = buf[:0]
			}
		case <-ticker.C():
			// Drain before flushing. An event that is sitting in the queue
			// when the timer fires has already waited a full interval, and
			// flushing only what happened to be in buf would leave it there
			// for another one — or forever, on a fleet that then goes quiet.
			buf = s.drain(buf)
			if len(buf) > 0 {
				s.flushChunks(ctx, buf)
				buf = buf[:0]
			}
			s.reportDrops(ctx)
		}
	}
}

// drain empties the queue into buf without blocking.
func (s *EventSink) drain(buf []canonical.Event) []canonical.Event {
	for {
		select {
		case ev := <-s.queue:
			buf = append(buf, ev)
		default:
			return buf
		}
	}
}

// finalFlush writes the last batch under a detached, bounded context.
func (s *EventSink) finalFlush(ctx context.Context, buf []canonical.Event) {
	s.reportDrops(ctx)
	if len(buf) == 0 {
		return
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.shutdown)
	defer cancel()
	s.flushChunks(fctx, buf)
}

// flushChunks writes buf in batch-sized pieces.
//
// A timer that fires when the queue is backed up can hand this far more than
// one batch, and a single pipeline of sixteen thousand statements is a
// different failure mode from the one the batch size was chosen for.
func (s *EventSink) flushChunks(ctx context.Context, buf []canonical.Event) {
	for len(buf) > 0 {
		n := min(len(buf), s.batch)
		s.flushLogged(ctx, buf[:n])
		buf = buf[n:]
	}
}

// flushLogged flushes and records the outcome; the caller has nowhere to
// return an error to.
func (s *EventSink) flushLogged(ctx context.Context, buf []canonical.Event) {
	if err := s.flush(ctx, buf); err != nil {
		s.flushErrors.Add(1)
		s.log.ErrorContext(ctx, "event flush failed",
			slog.Int("events", len(buf)),
			slog.String("error", err.Error()))
	}
}

// reportDrops emits one line per flush cycle for a burst of drops.
func (s *EventSink) reportDrops(ctx context.Context) {
	total := s.dropped.Load()
	if total == s.reportedDrops {
		return
	}
	s.log.WarnContext(ctx, "events dropped, queue full",
		slog.Int64("dropped_since_last", total-s.reportedDrops),
		slog.Int64("dropped_total", total))
	s.reportedDrops = total
}

// DeviceSeen is the per-device summary a flush folds its events into, so that
// a batch touches each device once instead of once per event.
type DeviceSeen struct {
	// LastSeen is the newest activity timestamp observed in the batch.
	LastSeen time.Time
	// State is the device state implied by a lifecycle transition, or empty
	// when the batch carried none and the stored state must be left alone.
	State string
	// ProfileID is the profile the batch's events were decoded under, or empty
	// when none of them named one.
	//
	// This is what lets a returning device be rebound. Registration — the only
	// message carrying what a profile is matched on — happens once in a
	// device's life, so this column is the platform's only memory of the
	// answer, and it is preserved rather than overwritten when a batch has none.
	ProfileID string
}

// flush converts a batch of events into rows and writes them.
func (s *EventSink) flush(ctx context.Context, buf []canonical.Event) error {
	locations := make([]LocationRow, 0, len(buf))
	alarms := make([]AlarmRow, 0, len(buf))
	seen := make(map[canonical.DeviceID]DeviceSeen, len(buf))

	for i := range buf {
		ev := &buf[i]
		s.fold(ev, seen)

		switch ev.Kind {
		case canonical.EventKindPosition:
			locations = append(locations, LocationFromEvent(s.store.tenant, *ev))
			alarms = append(alarms, AlarmsFromEvent(s.store.tenant, *ev)...)
		case canonical.EventKindAlarm, canonical.EventKindTamper:
			alarms = append(alarms, AlarmsFromEvent(s.store.tenant, *ev)...)
		case canonical.EventKindLifecycle:
			// Handled by fold: a lifecycle transition updates the device's
			// state. Session rows are written by the connection goroutine,
			// because canonical.Event carries no session identifier.
		case canonical.EventKindStatus, canonical.EventKindHealth, canonical.EventKindMedia:
			// Recorded as device liveness only. Status, health and media have
			// their own tables in the media plane's schema, which this
			// package deliberately does not reach into.
		case canonical.EventKindUnspecified:
			s.invalid.Add(1)
		}
	}

	var firstErr error
	if n, err := s.store.InsertLocations(ctx, locations); err != nil {
		firstErr = err
	} else {
		s.locations.Add(int64(n))
	}
	if n, err := s.store.InsertAlarms(ctx, alarms); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else {
		s.alarms.Add(int64(n))
	}
	if err := s.store.TouchDevices(ctx, seen); err != nil && firstErr == nil {
		firstErr = err
	}

	if firstErr != nil {
		return firstErr
	}
	s.flushes.Add(1)
	return nil
}

// fold accumulates per-device liveness from one event.
func (s *EventSink) fold(ev *canonical.Event, seen map[canonical.DeviceID]DeviceSeen) {
	if !ev.DeviceID.Valid() {
		return
	}
	cur := seen[ev.DeviceID]
	at := ev.ReceivedAt
	if at.IsZero() {
		at = ev.OccurredAt
	}
	if at.After(cur.LastSeen) {
		cur.LastSeen = at
	}
	if ev.Kind == canonical.EventKindLifecycle && ev.Lifecycle != nil {
		if st := lifecycleState(ev.Lifecycle.Transition); st != "" {
			cur.State = st
		}
	}
	// Remember which profile decoded this device. It is the only durable record
	// of an answer the device gives exactly once — registration carries the
	// manufacturer and model a profile is matched on, and a device never
	// registers twice — so without it every device falls back to the bootstrap
	// profile after a restart and decodes its vendor TLVs as unknown forever.
	if ev.ProfileID != "" {
		cur.ProfileID = ev.ProfileID
	}
	seen[ev.DeviceID] = cur
}

// lifecycleState maps a session transition to a device state label, or "" when
// the transition says nothing durable about the device.
func lifecycleState(t canonical.LifecycleTransition) string {
	switch t {
	case canonical.LifecycleConnected:
		return StateConnected
	case canonical.LifecycleRegistered:
		return StateRegistered
	case canonical.LifecycleAuthenticated:
		return StateAuthenticated
	case canonical.LifecycleAuthRejected:
		return StateAuthRejected
	case canonical.LifecycleDisconnected:
		return StateOffline
	case canonical.LifecycleLoggedOut:
		return StateLoggedOut
	case canonical.LifecycleUnspecified:
		return ""
	default:
		return ""
	}
}

// Stats returns cumulative counters.
func (s *EventSink) Stats() EventSinkStats {
	return EventSinkStats{
		Accepted:    s.accepted.Load(),
		Dropped:     s.dropped.Load(),
		Flushes:     s.flushes.Load(),
		FlushErrors: s.flushErrors.Load(),
		Locations:   s.locations.Load(),
		Alarms:      s.alarms.Load(),
		Invalid:     s.invalid.Load(),
	}
}

// LocationFromEvent converts a canonical position event into a row.
//
// It is exported because the conversion is the interesting part of this
// package to test and to reuse: the mapping from a protocol-agnostic event to
// the storage schema is where units, sign conventions and the fixed/unfixed
// distinction are decided.
func LocationFromEvent(tenant canonical.TenantID, ev canonical.Event) LocationRow {
	r := LocationRow{
		EventID:     DeriveEventID(tenant, ev.DeviceID, ev.Kind, ev.OccurredAt, ev.Sequence),
		IMEI:        ev.DeviceID,
		TS:          ev.OccurredAt.UTC(),
		ReceivedAt:  ev.ReceivedAt.UTC(),
		ClockSkewMS: ev.ClockSkew.Milliseconds(),
		ProfileID:   ev.ProfileID,
	}
	if p := ev.Position; p != nil {
		// 0,0 is a valid coordinate and also what a device with no fix ever
		// reports, so it is stored as NULL geometry rather than as a point in
		// the Gulf of Guinea.
		r.HasFix = p.Latitude != 0 || p.Longitude != 0
		r.Latitude = p.Latitude
		r.Longitude = p.Longitude
		r.SpeedKPH = p.SpeedKPH
		r.Heading = int16(p.HeadingDeg % 360)
		r.AltitudeM = p.AltitudeM
		r.Fixed = p.Fixed
		r.Extras = p.Extras
	}
	if st := ev.Status; st != nil {
		r.StatusBits = statusBits(st)
	}
	for i := range ev.Alarms {
		// Every alarm on one report shares the same raw word; taking the
		// largest is the same as taking any non-zero one.
		if w := int64(ev.Alarms[i].Raw.Word); w > r.AlarmBits {
			r.AlarmBits = w
		}
	}
	return r
}

// Status bit positions in the location row's status_bits column.
//
// JT/T 808 has a status word of its own, but the canonical model deliberately
// does not carry it — the decoder has already turned it into booleans, and
// re-deriving a vendor bitfield here would put protocol knowledge back into
// storage. These are platform-defined positions, documented so a query can
// rely on them.
const (
	statusBitIgnition = 1 << iota
	statusBitRecording
	statusBitPrivacy
)

func statusBits(st *canonical.Status) int64 {
	var bits int64
	if st.IgnitionOn {
		bits |= statusBitIgnition
	}
	if st.Recording {
		bits |= statusBitRecording
	}
	if st.PrivacyEnabled {
		bits |= statusBitPrivacy
	}
	return bits
}

// AlarmsFromEvent converts an event's alarms into rows.
//
// The event id is shared with the location row the alarms arrived on, which is
// what lets the console jump from an alarm straight to the position that
// produced it.
func AlarmsFromEvent(tenant canonical.TenantID, ev canonical.Event) []AlarmRow {
	if len(ev.Alarms) == 0 {
		return nil
	}
	eventID := DeriveEventID(tenant, ev.DeviceID, ev.Kind, ev.OccurredAt, ev.Sequence)
	out := make([]AlarmRow, 0, len(ev.Alarms))
	for i := range ev.Alarms {
		a := ev.Alarms[i]
		out = append(out, AlarmRow{
			EventID:  eventID,
			IMEI:     ev.DeviceID,
			TS:       ev.OccurredAt.UTC(),
			Kind:     a.Kind.String(),
			Severity: a.Severity.String(),
			Source:   a.Source.String(),
			RawWord:  int64(a.Raw.Word),
			RawBit:   rawBitFor(a.Raw.Bit),
			Active:   a.Active,
		})
	}
	return out
}

// rawBitNone is the stored bit position of an alarm that did not come from a
// bit at all — a TLV-carried condition, or one the platform derived.
const rawBitNone int16 = -1

// rawBitFor narrows a decoded bit position to the smallint the alarm table
// stores.
//
// Bit positions come out of profile YAML, which makes them input rather than
// constants: a mistyped profile can assert bit 70000, and an unchecked int16
// conversion would wrap that to a plausible-looking positive position which
// then becomes part of the alarm primary key and silently collides with a real
// alarm. A bigint status word has 64 positions; anything outside them is
// stored as rawBitNone, which loses a nonsense position rather than inventing
// a credible one.
func rawBitFor(bit int) int16 {
	if bit < 0 || bit > 63 {
		return rawBitNone
	}
	return int16(bit)
}

// Stored alarm-origin labels that appear in more than one place.
const (
	// alarmSourceStatusWord is the overwhelmingly common origin: the fixed
	// bitfield of a location report.
	alarmSourceStatusWord = "status_word"
	// alarmSourceDerived marks an alarm the platform asserted rather than the
	// device, such as a session-loss-implied disconnect.
	alarmSourceDerived = "derived"
)
