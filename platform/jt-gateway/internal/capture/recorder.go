package capture

import (
	"cmp"
	"context"
	"hash/maphash"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [Config].
const (
	// DefaultFramesPerDevice is how many frames one device retains. A packet
	// inspector is used to answer "what did this device just do", so a couple of
	// minutes of traffic at a typical reporting interval is the useful window;
	// anything older belongs in an archive, not in gateway memory.
	DefaultFramesPerDevice = 200

	// DefaultMaxDevices bounds how many devices are tracked at once, with the
	// least recently active evicted first.
	//
	// This is the number that makes a hundred-thousand-device fleet safe. It is
	// small because capture is a deliberate act on a handful of devices at a
	// time; a bring-up rig that switches capture on globally has a few devices
	// on it, not a fleet.
	DefaultMaxDevices = 64

	// DefaultMaxFrameBytes caps one frame's stored bytes. It matches the
	// transport's maximum frame length, so in practice nothing is ever
	// truncated: the transport refuses anything longer before the handler sees
	// it. It exists so that this package's memory bound does not depend on the
	// transport's configuration staying sane.
	DefaultMaxFrameBytes = 4096

	// DefaultSubscriberQueue bounds how far one live stream may fall behind.
	// Small on purpose, for the same reason the event feed's queue is: a browser
	// that cannot keep up with a device's frame rate will not catch up, and
	// buffering more only delays discovering that while holding memory.
	DefaultSubscriberQueue = 256
)

// shardCount is the number of independently locked device tables.
//
// Sharding is what keeps requirement two honest: recording a frame for one
// device must not wait behind another device's frame. Eight is ample — capture
// tracks at most [Config.MaxDevices] devices, and the lock is held for a slice
// write and a few pointer updates.
const shardCount = 8

// maxEvictScan bounds the search for an evictable device. See [shard.insert].
const maxEvictScan = 16

// Config configures a [Recorder]. Every zero field takes its default.
type Config struct {
	// FramesPerDevice is the per-device ring size.
	FramesPerDevice int
	// MaxDevices bounds how many devices are tracked before LRU eviction.
	MaxDevices int
	// MaxFrameBytes caps the stored bytes of one frame.
	MaxFrameBytes int
	// SubscriberQueue bounds one live subscriber's backlog.
	SubscriberQueue int
	// Clock supplies capture timestamps. Tests inject a fake so that a frame's
	// recorded time is asserted exactly rather than approximately.
	Clock clock.Clock
}

func (c Config) withDefaults() Config {
	if c.FramesPerDevice <= 0 {
		c.FramesPerDevice = DefaultFramesPerDevice
	}
	if c.MaxDevices <= 0 {
		c.MaxDevices = DefaultMaxDevices
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if c.SubscriberQueue <= 0 {
		c.SubscriberQueue = DefaultSubscriberQueue
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	return c
}

// Counters are one device's cumulative capture totals.
type Counters struct {
	// Captured is how many frames have been recorded for the device.
	Captured int64 `json:"captured"`
	// Dropped is how many captured frames the ring has since overwritten. It is
	// the honest answer to "is the inspector showing me everything": a non-zero
	// value means older frames existed and are gone.
	Dropped int64 `json:"dropped"`
}

// deviceRing is one device's fixed-size ring plus its place in the shard's LRU
// list.
type deviceRing struct {
	key string
	// explicit records that an operator turned capture on for this device, as
	// opposed to the device merely being caught by global capture. Eviction
	// prefers non-explicit rings so that switching capture on for a device and
	// then waiting for it to speak is not defeated by unrelated traffic.
	explicit bool

	frames   []Frame
	start    int
	captured int64
	dropped  int64

	prev, next *deviceRing
}

// append adds f, overwriting the oldest frame once the ring is full.
func (d *deviceRing) append(f Frame, size int) {
	d.captured++
	if len(d.frames) < size {
		d.frames = append(d.frames, f)
		return
	}
	d.frames[d.start] = f
	d.start = (d.start + 1) % size
	d.dropped++
}

// snapshot returns the most recent limit frames, in observation order.
func (d *deviceRing) snapshot(limit int) []Frame {
	n := len(d.frames)
	if limit < n {
		n = limit
	}
	out := make([]Frame, 0, n)
	// The ring is walked from the oldest retained frame; skipping the first
	// len-n entries is what makes limit mean "the most recent n".
	for i := len(d.frames) - n; i < len(d.frames); i++ {
		out = append(out, d.frames[(d.start+i)%len(d.frames)])
	}
	// The ring holds frames in the order they were committed, which is not the
	// order they happened: a reply commits before the request it answers,
	// because the request's capture stays open until its decode is complete.
	// Sorting by sequence puts the conversation back in the order an operator
	// reads it. It costs a sort of at most one ring on an HTTP goroutine, and
	// never anything on the read loop.
	slices.SortFunc(out, func(a, b Frame) int { return cmp.Compare(a.Seq, b.Seq) })
	return out
}

type shard struct {
	mu   sync.RWMutex
	m    map[string]*deviceRing
	head *deviceRing // most recently used
	tail *deviceRing // least recently used
}

// Recorder retains recent frames per device.
//
// The zero value is not usable; call [NewRecorder]. Every method is safe on a
// nil receiver, so a gateway wired without capture passes nil and every call
// site stays free of nil checks.
type Recorder struct {
	cfg    Config
	shards [shardCount]shard
	seed   maphash.Seed

	// global switches capture on for every device. Read on every frame, so it is
	// atomic rather than mutex-guarded.
	global atomic.Bool

	seq atomic.Int64

	subMu   sync.RWMutex
	subs    map[int64]chan Frame
	nextSub atomic.Int64
	// dropped counts frames a live subscriber could not keep up with.
	dropped atomic.Int64
}

// NewRecorder returns a recorder with capture switched off.
//
// Off is the only safe default. Retaining raw frames costs memory the operator
// did not ask for and retains credentials and positions that the gateway
// otherwise only handles in flight, so it takes an explicit call — see
// [Recorder.SetDeviceEnabled] and [Recorder.SetGlobalEnabled].
func NewRecorder(cfg Config) *Recorder {
	r := &Recorder{cfg: cfg.withDefaults(), seed: maphash.MakeSeed(), subs: make(map[int64]chan Frame)}
	for i := range r.shards {
		r.shards[i].m = make(map[string]*deviceRing)
	}
	return r
}

func (r *Recorder) shardFor(key string) *shard {
	h := maphash.String(r.seed, key)
	return &r.shards[h%shardCount]
}

// SetGlobalEnabled switches capture on or off for every device.
//
// It is for bring-up rigs and for chasing a problem whose device is not yet
// known. On a fleet it is expensive in exactly the way the package documentation
// describes, which is why the HTTP surface exposes only the per-device control
// and this one is reachable from Go alone.
func (r *Recorder) SetGlobalEnabled(on bool) {
	if r == nil {
		return
	}
	r.global.Store(on)
}

// GlobalEnabled reports whether global capture is on.
func (r *Recorder) GlobalEnabled() bool { return r != nil && r.global.Load() }

// SetDeviceEnabled switches capture on or off for one device.
//
// Enabling creates the device's ring immediately, so that a device which is
// silent when capture is switched on still has somewhere to put its first frame
// and is not evicted before it speaks.
func (r *Recorder) SetDeviceEnabled(key string, on bool) {
	if r == nil || key == "" {
		return
	}
	sh := r.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	d, ok := sh.m[key]
	if !ok {
		if !on {
			return
		}
		// explicit is set before the insert, not after, so that the eviction
		// this insert may trigger already knows the ring is one an operator
		// asked for.
		d = &deviceRing{key: key, explicit: true, frames: make([]Frame, 0, r.cfg.FramesPerDevice)}
		sh.insert(d, r.cfg.MaxDevices/shardCount)
	}
	d.explicit = on
	sh.touch(d)
}

// DeviceEnabled reports whether capture is on for one device specifically,
// ignoring the global switch.
func (r *Recorder) DeviceEnabled(key string) bool {
	if r == nil || key == "" {
		return false
	}
	sh := r.shardFor(key)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	d, ok := sh.m[key]
	return ok && d.explicit
}

// Enabled reports whether a frame for key would be captured.
//
// This is on the read loop's path for every frame of every device, so the
// common answer — capture is off everywhere — costs one atomic load and nothing
// else.
func (r *Recorder) Enabled(key string) bool {
	if r == nil {
		return false
	}
	if r.global.Load() {
		return true
	}
	return r.DeviceEnabled(key)
}

// Frames returns the most recent frames for a device, oldest first, along with
// its counters.
//
// Oldest first because that is the order an inspector reads a conversation in,
// and limit selects the most recent frames rather than the first ones: the
// interesting traffic is always what just happened.
func (r *Recorder) Frames(key string, limit int) ([]Frame, Counters) {
	if r == nil || key == "" || limit <= 0 {
		return nil, Counters{}
	}
	sh := r.shardFor(key)
	sh.mu.RLock()
	defer sh.mu.RUnlock()

	d, ok := sh.m[key]
	if !ok {
		return nil, Counters{}
	}
	return d.snapshot(limit), Counters{Captured: d.captured, Dropped: d.dropped}
}

// TrackedDevices returns how many devices currently hold a ring. It exists so
// that the memory bound this package promises can be asserted rather than
// believed.
func (r *Recorder) TrackedDevices() int {
	if r == nil {
		return 0
	}
	var n int
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.RLock()
		n += len(sh.m)
		sh.mu.RUnlock()
	}
	return n
}

// SubscriberDrops returns how many frames were dropped because a live
// subscriber was not keeping up.
func (r *Recorder) SubscriberDrops() int64 {
	if r == nil {
		return 0
	}
	return r.dropped.Load()
}

// Subscribe returns a channel of every captured frame, and the identifier used
// to release it.
//
// The channel is never closed by the recorder: the subscriber decides when it is
// done and calls [Recorder.Unsubscribe], which is what stops a goroutine leaking
// per abandoned console tab.
func (r *Recorder) Subscribe() (id int64, frames <-chan Frame) {
	if r == nil {
		return 0, nil
	}
	id = r.nextSub.Add(1)
	ch := make(chan Frame, r.cfg.SubscriberQueue)

	r.subMu.Lock()
	r.subs[id] = ch
	r.subMu.Unlock()
	return id, ch
}

// Unsubscribe releases a subscription. It is idempotent.
func (r *Recorder) Unsubscribe(id int64) {
	if r == nil {
		return
	}
	r.subMu.Lock()
	delete(r.subs, id)
	r.subMu.Unlock()
}

// publish fans a committed frame out to live subscribers.
//
// It never blocks the caller, who is a device connection goroutine: a saturated
// subscriber loses frames and the loss is counted. Stalling a device because a
// console tab is slow would let one browser throttle a fleet.
func (r *Recorder) publish(f Frame) {
	r.subMu.RLock()
	defer r.subMu.RUnlock()
	for _, ch := range r.subs {
		select {
		case ch <- f:
		default:
			r.dropped.Add(1)
		}
	}
}

// store puts a committed frame in its device's ring.
func (r *Recorder) store(f Frame) {
	sh := r.shardFor(f.DeviceKey)
	sh.mu.Lock()
	d, ok := sh.m[f.DeviceKey]
	if !ok {
		d = &deviceRing{key: f.DeviceKey, frames: make([]Frame, 0, r.cfg.FramesPerDevice)}
		sh.insert(d, r.cfg.MaxDevices/shardCount)
	}
	d.append(f, r.cfg.FramesPerDevice)
	sh.touch(d)
	sh.mu.Unlock()
}

// insert adds d as the most recently used ring, evicting to stay within the
// per-shard capacity. The caller holds the write lock.
//
// The capacity is per shard rather than global because a global count would
// need a lock every device contends on, which is the one thing this package may
// not do. The consequence is that an unlucky hash distribution can evict a
// device before [Config.MaxDevices] rings exist in total; the guarantee that
// matters — never more than MaxDevices — holds either way.
func (s *shard) insert(d *deviceRing, capacity int) {
	if capacity < 1 {
		capacity = 1
	}
	s.m[d.key] = d
	s.pushFront(d)
	for len(s.m) > capacity {
		victim := s.evictable(d)
		if victim == nil {
			return // nothing but the new ring itself is evictable
		}
		s.unlink(victim)
		delete(s.m, victim.key)
	}
}

// evictable picks the least recently used ring other than keep, preferring one
// that no operator asked for.
//
// The scan is bounded so that a shard full of explicitly enabled devices cannot
// make eviction O(n): past the limit the least recently used ring loses,
// explicit or not, because the memory bound is not negotiable.
func (s *shard) evictable(keep *deviceRing) *deviceRing {
	var (
		scanned  int
		fallback *deviceRing
	)
	for d := s.tail; d != nil; d = d.prev {
		if d == keep {
			continue
		}
		if fallback == nil {
			fallback = d
		}
		if !d.explicit {
			return d
		}
		scanned++
		if scanned >= maxEvictScan {
			break
		}
	}
	return fallback
}

func (s *shard) pushFront(d *deviceRing) {
	d.prev, d.next = nil, s.head
	if s.head != nil {
		s.head.prev = d
	}
	s.head = d
	if s.tail == nil {
		s.tail = d
	}
}

func (s *shard) unlink(d *deviceRing) {
	if d.prev != nil {
		d.prev.next = d.next
	} else {
		s.head = d.next
	}
	if d.next != nil {
		d.next.prev = d.prev
	} else {
		s.tail = d.prev
	}
	d.prev, d.next = nil, nil
}

// touch moves d to the front of the LRU list. The caller holds the write lock.
func (s *shard) touch(d *deviceRing) {
	if s.head == d {
		return
	}
	s.unlink(d)
	s.pushFront(d)
}

// Builder accumulates one frame's capture.
//
// Every method is safe on a nil receiver, and [Recorder.Begin] returns nil when
// capture is off. That is what lets the handler call these unconditionally: the
// disabled path is a nil check, not a branch at every call site, and there is no
// way to forget one.
//
// A Builder belongs to the connection goroutine that created it and is not safe
// for concurrent use — like the codec Reader whose trace it collects.
type Builder struct {
	rec *Recorder
	f   Frame

	trace     []codec.TraceField
	headerLen int
	committed bool
}

// Begin starts capturing one frame, or returns nil when capture is off for this
// device.
func (r *Recorder) Begin(deviceKey, sessionID string, dir Direction) *Builder {
	if r == nil || deviceKey == "" || !r.Enabled(deviceKey) {
		return nil
	}
	return &Builder{
		rec: r,
		f: Frame{
			// The sequence number is taken here rather than at Commit, and it is
			// what orders the inspector. A frame is committed only once its
			// decode has finished, so an inbound frame commits after the reply it
			// provoked; ordering by commit would show every response above the
			// request that caused it.
			Seq:       r.seq.Add(1),
			DeviceKey: deviceKey,
			SessionID: sessionID,
			Direction: dir,
			At:        r.cfg.Clock.Now().UTC(),
		},
	}
}

// Trace returns the destination to hand to codec.Reader.Trace.
//
// It is safe on a nil Builder: the codec treats a nil destination as tracing
// disabled, so the caller writes r.Trace(b.Trace()) without a condition.
func (b *Builder) Trace() *[]codec.TraceField {
	if b == nil {
		return nil
	}
	return &b.trace
}

// SetWire copies the frame's escaped bytes, delimiters excluded.
//
// This is the one copy a capture makes. The slice the transport hands the
// handler aliases the connection's read buffer and is reused on the next read,
// so retaining it without copying would produce an inspector showing whatever
// arrived afterwards.
func (b *Builder) SetWire(raw []byte) {
	if b == nil {
		return
	}
	n := len(raw)
	if n > b.rec.cfg.MaxFrameBytes {
		n = b.rec.cfg.MaxFrameBytes
		b.f.Truncated = true
	}
	b.f.Wire = make([]byte, n)
	copy(b.f.Wire, raw[:n])
}

// SetHeader records what the frame header said. headerLen is the header's width
// in the unescaped payload, which is what locates a body field within the frame.
func (b *Builder) SetHeader(msgID, serial uint16, terminalID string, version, headerLen int) {
	if b == nil {
		return
	}
	b.f.MsgID = msgID
	b.f.Serial = serial
	b.f.TerminalID = terminalID
	b.f.Version = version
	b.headerLen = headerLen
}

// SetDecodeError records why the frame did not decode. A nil error clears
// nothing and is ignored, so the first failure is the one that survives.
func (b *Builder) SetDecodeError(err error) {
	if b == nil || err == nil || b.f.DecodeError != "" {
		return
	}
	b.f.DecodeError = err.Error()
}

// AddFinding attaches a protocol finding to the frame that produced it.
//
// offset must already be in the payload coordinate space that [Field.Offset]
// uses, or negative when the finding cannot be located to a byte. The
// normalisation is the caller's because only the caller knows which space the
// number arrived in: the link layer counts in escaped wire bytes, the codec
// counts within the body, and the header parser counts from the payload.
func (b *Builder) AddFinding(key, detail string, offset int) {
	if b == nil {
		return
	}
	b.f.Findings = append(b.f.Findings, Finding{Key: key, Detail: detail, Offset: offset})
}

// Commit stores the frame and publishes it to live subscribers. It is
// idempotent, so a deferred Commit is safe alongside an early explicit one.
func (b *Builder) Commit() {
	if b == nil || b.committed {
		return
	}
	b.committed = true

	b.f.Fields = make([]Field, 0, len(b.trace))
	for _, t := range b.trace {
		// The codec traces a body in body coordinates; everything this package
		// publishes is in payload coordinates, where zero is the message-id high
		// byte. Shifting here means exactly one place converts, and the field
		// list, the finding list and the hex dump all agree about byte zero.
		offset := b.headerLen + t.Offset
		sensitive := sensitiveFieldNames[t.Name]
		b.f.Fields = append(b.f.Fields, Field{
			Name:      t.Name,
			Offset:    offset,
			Length:    t.Length,
			Type:      inferType(t),
			Value:     t.Value,
			Raw:       t.Raw,
			Sensitive: sensitive,
		})
		if !sensitive {
			continue
		}
		// Locate the credential in the wire bytes so the hex dump can mask it
		// without moving anything. The offset is payload-relative and the wire
		// form is escaped, so the byte stuffing still has to be walked.
		if s, ok := escapedSpan(b.f.Wire, offset, t.Length); ok {
			b.f.Sensitive = append(b.f.Sensitive, s)
		}
	}

	b.rec.store(b.f)
	b.rec.publish(b.f)
}

// escapedSpan maps a span of the unescaped payload onto the escaped wire bytes.
//
// Byte stuffing means the two coordinate systems drift apart by one byte for
// every 0x7D or 0x7E in the payload, so the mapping is a walk rather than
// arithmetic. It runs once per sensitive field — in practice once per session,
// on the authentication exchange — and never on ordinary traffic.
func escapedSpan(wire []byte, off, n int) (Span, bool) {
	if off < 0 || n <= 0 {
		return Span{}, false
	}
	var (
		payload int
		span    Span
		started bool
	)
	for i := 0; i < len(wire); i++ {
		if payload == off && !started {
			span.Start, started = i, true
		}
		if payload == off+n {
			span.End = i
			return span, true
		}
		if wire[i] == escapeByte {
			i++ // the escape and its successor stand for one payload byte
		}
		payload++
	}
	if !started {
		return Span{}, false
	}
	// The span runs to the end of what was stored, which is what a truncated
	// capture should mask: better to hide a byte too many than one too few.
	span.End = len(wire)
	return span, true
}

// escapeByte introduces a two-byte stuffing sequence on the wire. It is
// duplicated from the frame package rather than imported because importing a
// constant is not worth a dependency from the capture layer onto the link layer.
const escapeByte byte = 0x7D

// builderKey types the context value holding an in-flight capture.
type builderKey struct{}

// NewContext returns a context carrying an in-flight capture.
//
// The frame being captured is request-scoped state in the most literal sense —
// it lives for exactly one call to the handler's OnFrame — and the alternative
// is threading a builder through every decode helper, including the ones that
// record findings from three calls down. That would put a capture parameter in
// signatures that have nothing to do with capture, for a feature that is off by
// default.
func NewContext(ctx context.Context, b *Builder) context.Context {
	return context.WithValue(ctx, builderKey{}, b)
}

// FromContext returns the in-flight capture, or nil when there is none. The nil
// is usable: every [Builder] method tolerates it.
func FromContext(ctx context.Context) *Builder {
	b, ok := ctx.Value(builderKey{}).(*Builder)
	if !ok {
		return nil
	}
	return b
}
