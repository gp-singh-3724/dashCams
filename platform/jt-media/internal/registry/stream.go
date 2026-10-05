package registry

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// Opening describes a stream an inbound connection is about to start.
type Opening struct {
	// TerminalID is the identifier exactly as the media header carried it,
	// before any normalisation. It is kept verbatim because the difference
	// between it and [Request.DeviceID] is the evidence that a vendor pads or
	// truncates.
	TerminalID string
	// Channel is the logical channel from the first media packet.
	Channel uint8
	// RemoteAddr is the address the device dialled from, which is a carrier
	// NAT address and therefore useful only for correlating with carrier logs.
	RemoteAddr string
	// Role is the camera the channel maps to under the device profile, used
	// when no request supplies one — an orphan still has a knowable role if
	// the profile describes its channel.
	Role canonical.ChannelRole
	// StartedAt is when the connection was accepted.
	StartedAt time.Time
	// Pending is the request this connection claimed, or nil for an orphan.
	Pending *Pending
	// Layout is the resolved terminal identifier width, and Confidence is how
	// it was resolved. Both are carried into the stream listing so an operator
	// can see which devices needed probing and promote a measured width into
	// the device profile.
	Layout     string
	Confidence string
}

// StreamHandle is the live, mutable record of one media stream.
//
// The ingest connection that owns it reports progress through the Note
// methods; everything else reads immutable snapshots through
// [Registry.Streams]. Counters are atomic so the hot path never contends with
// an operator refreshing a dashboard.
type StreamHandle struct {
	reg       *Registry
	id        string
	startedAt time.Time

	mu     sync.Mutex
	info   streamInfo
	closed bool

	packets   atomic.Uint64
	units     atomic.Uint64
	bytes     atomic.Uint64
	unitBytes atomic.Uint64
	drops     atomic.Uint64
	lost      atomic.Uint64
	updated   atomic.Int64 // Unix nanoseconds of the last observation
}

// streamInfo is the identity half of a stream, which changes only when an
// orphan is adopted.
type streamInfo struct {
	terminalID string
	deviceID   string
	channel    uint8
	role       canonical.ChannelRole
	stream     canonical.StreamKind
	media      canonical.MediaSelection
	requester  string
	requestID  string
	remote     string
	orphan     bool
	codec      string
	layout     string
	confidence string
}

// Stream is an immutable snapshot of a live stream.
type Stream struct {
	// ID is the stream identifier, unique within this process run. It is what
	// the hub and the HTTP layer address a stream by.
	ID string
	// DeviceID is the identifier from the matched request, or the raw terminal
	// identifier when the stream is an orphan.
	DeviceID string
	// TerminalID is the identifier exactly as the media header carried it.
	TerminalID string
	// Channel is the logical channel number.
	Channel uint8
	// Role is the camera the channel maps to, unspecified for an orphan whose
	// profile is unknown.
	Role canonical.ChannelRole
	// Stream and Media are what the 0x9101 asked for, unspecified for orphans.
	Stream canonical.StreamKind
	Media  canonical.MediaSelection
	// Requester and RequestID attribute the stream to the operator action that
	// caused it. Both are empty for an orphan.
	Requester string
	RequestID string
	// RemoteAddr is the carrier NAT address the device dialled from.
	RemoteAddr string
	// Orphan reports that no 0x9101 request matched this connection.
	Orphan bool
	// Codec is the payload type seen on the wire, which is the ground truth
	// about what the device is actually sending.
	Codec string
	// Layout and Confidence record how the terminal identifier width was
	// resolved for this connection.
	Layout     string
	Confidence string
	// StartedAt is when the connection was accepted; UpdatedAt is the last
	// observation.
	StartedAt time.Time
	UpdatedAt time.Time
	// Packets, Units, Bytes and UnitBytes are what has flowed. Bytes counts
	// media packet bodies as they arrived; UnitBytes counts the reassembled
	// access units handed downstream, so the difference is what reassembly
	// discarded.
	Packets   uint64
	Units     uint64
	Bytes     uint64
	UnitBytes uint64
	// Drops counts reassembly units abandoned, and Lost estimates packets
	// missing from the sequence. Both are the honest measure of link quality:
	// "video is choppy" is unactionable, "8% sequence loss on channel 2" is.
	Drops uint64
	Lost  uint64
}

// PacketLoss returns the fraction of packets estimated missing, in the range
// zero to one. It is zero when nothing has arrived yet.
func (s Stream) PacketLoss() float64 {
	total := s.Packets + s.Lost
	if total == 0 {
		return 0
	}
	return float64(s.Lost) / float64(total)
}

// Open starts tracking a live stream and returns its handle.
//
// A stream is opened whether or not it claimed a request: an orphan is a
// first-class stream with Orphan set, because a connection nobody asked for is
// exactly the thing an operator needs to see.
func (r *Registry) Open(o Opening) (*StreamHandle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.streams) >= r.cfg.MaxStreams {
		r.stats.Rejected++
		return nil, ErrTooManyStreams
	}

	started := o.StartedAt
	if started.IsZero() {
		started = r.cfg.Clock.Now()
	}

	h := &StreamHandle{
		reg:       r,
		id:        "st" + strconv.FormatUint(r.nextID.Add(1), 10),
		startedAt: started,
		info: streamInfo{
			terminalID: o.TerminalID,
			deviceID:   o.TerminalID,
			channel:    o.Channel,
			role:       o.Role,
			remote:     o.RemoteAddr,
			orphan:     o.Pending == nil,
			layout:     o.Layout,
			confidence: o.Confidence,
		},
	}
	h.updated.Store(started.UnixNano())
	h.applyPending(o.Pending)

	r.streams[h.id] = h
	r.stats.Opened++
	return h, nil
}

// applyPending copies request attribution onto the stream. The caller holds
// whichever lock is appropriate; the handle is not yet shared at Open time and
// holds its own lock at Adopt time.
func (h *StreamHandle) applyPending(p *Pending) {
	if p == nil {
		return
	}
	req := p.Request()
	h.info.deviceID = req.DeviceID
	h.info.role = req.Role
	h.info.stream = req.Stream
	h.info.media = req.Media
	h.info.requester = req.Requester
	h.info.requestID = p.ID()
	h.info.orphan = false
	p.Attach(h.id)
}

// ID returns the stream identifier.
func (h *StreamHandle) ID() string { return h.id }

// StartedAt returns when the stream was opened.
func (h *StreamHandle) StartedAt() time.Time { return h.startedAt }

// Orphan reports whether the stream is still unattributed.
func (h *StreamHandle) Orphan() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.info.orphan
}

// Adopt attributes an orphan stream to a request that arrived late.
//
// This is a real race rather than a defensive nicety: a device on a fast link
// can complete its dial-out before the gateway's Expect call has returned, so
// the connection genuinely arrives first. Adopting is what stops that timing
// accident from being reported as a rogue device.
func (h *StreamHandle) Adopt(p *Pending) {
	if p == nil {
		return
	}
	h.mu.Lock()
	if !h.info.orphan {
		h.mu.Unlock()
		return
	}
	h.applyPending(p)
	h.mu.Unlock()

	h.reg.mu.Lock()
	h.reg.stats.Adopted++
	h.reg.mu.Unlock()
}

// NotePacket records one parsed media packet of n body bytes.
func (h *StreamHandle) NotePacket(n int, now time.Time) {
	h.packets.Add(1)
	if n > 0 {
		h.bytes.Add(uint64(n))
	}
	h.updated.Store(now.UnixNano())
}

// NoteUnit records one completed access unit of n bytes.
func (h *StreamHandle) NoteUnit(n int, now time.Time) {
	h.units.Add(1)
	if n > 0 {
		h.unitBytes.Add(uint64(n))
	}
	h.updated.Store(now.UnixNano())
}

// NoteDrops records n abandoned reassembly units.
func (h *StreamHandle) NoteDrops(n int) {
	if n > 0 {
		h.drops.Add(uint64(n))
	}
}

// NoteLost records n packets estimated missing from the sequence.
func (h *StreamHandle) NoteLost(n uint64) {
	if n > 0 {
		h.lost.Add(n)
	}
}

// NoteCodec records the codec observed on the wire. The first observation
// wins, so a stream is not relabelled by a stray packet.
func (h *StreamHandle) NoteCodec(codec string) {
	if codec == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.info.codec == "" {
		h.info.codec = codec
	}
}

// Snapshot returns an immutable view of the stream.
func (h *StreamHandle) Snapshot() Stream {
	h.mu.Lock()
	info := h.info
	h.mu.Unlock()

	return Stream{
		ID:         h.id,
		DeviceID:   info.deviceID,
		TerminalID: info.terminalID,
		Channel:    info.channel,
		Role:       info.role,
		Stream:     info.stream,
		Media:      info.media,
		Requester:  info.requester,
		RequestID:  info.requestID,
		RemoteAddr: info.remote,
		Orphan:     info.orphan,
		Codec:      info.codec,
		Layout:     info.layout,
		Confidence: info.confidence,
		StartedAt:  h.startedAt,
		UpdatedAt:  time.Unix(0, h.updated.Load()),
		Packets:    h.packets.Load(),
		Units:      h.units.Load(),
		Bytes:      h.bytes.Load(),
		UnitBytes:  h.unitBytes.Load(),
		Drops:      h.drops.Load(),
		Lost:       h.lost.Load(),
	}
}

// Close stops tracking the stream. It is idempotent, because a connection can
// end through several paths at once — a read error, a shutdown, and the
// context being cancelled — and each of them closes.
func (h *StreamHandle) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	h.mu.Unlock()

	h.reg.mu.Lock()
	defer h.reg.mu.Unlock()
	delete(h.reg.streams, h.id)
	h.reg.stats.Closed++
}

// Streams returns a snapshot of every live stream, oldest first.
func (r *Registry) Streams() []Stream {
	r.mu.Lock()
	handles := make([]*StreamHandle, 0, len(r.streams))
	for _, h := range r.streams {
		handles = append(handles, h)
	}
	r.mu.Unlock()

	out := make([]Stream, 0, len(handles))
	for _, h := range handles {
		out = append(out, h.Snapshot())
	}
	sortStreams(out)
	return out
}

// Stream returns the snapshot of one live stream.
func (r *Registry) Stream(id string) (Stream, error) {
	r.mu.Lock()
	h, ok := r.streams[id]
	r.mu.Unlock()
	if !ok {
		return Stream{}, ErrUnknownStream
	}
	return h.Snapshot(), nil
}
