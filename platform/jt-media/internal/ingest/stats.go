package ingest

import (
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
)

// dropReasonCount is the number of reassembly drop reasons, used to size the
// per-reason counter array. It tracks [reasm.DropOutOfOrder] so that a new
// reason added upstream widens the array rather than being silently dropped on
// the floor.
const dropReasonCount = int(reasm.DropOutOfOrder) + 1

// counters is the live counter set, shared in shape between one connection and
// the whole server so that a connection can increment both with one call.
type counters struct {
	accepted    atomic.Uint64
	rejected    atomic.Uint64
	active      atomic.Int64
	closed      atomic.Uint64
	bytesIn     atomic.Uint64
	packets     atomic.Uint64
	units       atomic.Uint64
	unitBytes   atomic.Uint64
	parseErrors atomic.Uint64
	reasmErrors atomic.Uint64
	resyncs     atomic.Uint64
	discarded   atomic.Uint64
	lost        atomic.Uint64
	drops       atomic.Uint64
	channelSkew atomic.Uint64
	orphans     atomic.Uint64
	adopted     atomic.Uint64
	panics      atomic.Uint64

	layoutPinned     atomic.Uint64
	layoutHigh       atomic.Uint64
	layoutLow        atomic.Uint64
	layoutUnresolved atomic.Uint64

	dropsByReason [dropReasonCount]atomic.Uint64
}

// addBoth increments a connection counter and its server-wide twin together,
// so that per-stream and node-wide numbers can never drift apart.
func addBoth(conn, srv *atomic.Uint64, n uint64) {
	conn.Add(n)
	srv.Add(n)
}

// Stats is a snapshot of server-wide activity.
type Stats struct {
	// Accepted, Rejected, Active and Closed count connections. Rejected means
	// the connection limit was reached, which is the only reason this server
	// ever refuses a socket.
	Accepted uint64
	Rejected uint64
	Active   int64
	Closed   uint64

	// BytesIn counts every byte read from a device socket, including bytes
	// later discarded during resynchronisation.
	BytesIn uint64
	// Packets counts media packets parsed, Units counts access units
	// reassembled, and UnitBytes counts the bytes those units carried.
	Packets   uint64
	Units     uint64
	UnitBytes uint64

	// ParseErrors counts packets that failed to parse under the latched
	// layout, and Resyncs counts the magic hunts they triggered. Discarded is
	// how many bytes those hunts threw away. A stream with a steady resync
	// rate is either lossy or latched to the wrong terminal identifier width.
	ParseErrors uint64
	Resyncs     uint64
	Discarded   uint64

	// ReasmErrors counts packets the reassembler refused on its bounds, which
	// is a device exceeding a limit rather than a platform fault.
	ReasmErrors uint64

	// Lost estimates packets missing from the sequence, and Drops counts
	// abandoned reassembly units. DropsByReason attributes those drops.
	Lost          uint64
	Drops         uint64
	DropsByReason map[string]uint64

	// ChannelSkew counts packets whose logical channel differed from the one
	// the connection identified itself with. JT/T 1078 gives each channel its
	// own connection, so a non-zero value is a vendor multiplexing several
	// channels down one socket.
	ChannelSkew uint64

	// Orphans counts connections that matched no 0x9101 request, and Adopted
	// counts those a late request subsequently claimed.
	Orphans uint64
	Adopted uint64

	// Panics counts connection handlers that panicked and were contained. It
	// must be zero; a non-zero value is a bug in this package, not in a
	// device.
	Panics uint64

	// LayoutPinned, LayoutHigh and LayoutLow count how connections resolved
	// their terminal identifier width, and LayoutUnresolved counts those
	// closed because the evidence never separated the two candidates.
	//
	// These four numbers are the promotion signal: a model that always
	// resolves high should have its width written into the device profile,
	// and any LayoutLow or LayoutUnresolved at all means a capture from that
	// model is worth taking.
	LayoutPinned     uint64
	LayoutHigh       uint64
	LayoutLow        uint64
	LayoutUnresolved uint64
}

// snapshot renders the live counters.
func (c *counters) snapshot() Stats {
	s := Stats{
		Accepted:         c.accepted.Load(),
		Rejected:         c.rejected.Load(),
		Active:           c.active.Load(),
		Closed:           c.closed.Load(),
		BytesIn:          c.bytesIn.Load(),
		Packets:          c.packets.Load(),
		Units:            c.units.Load(),
		UnitBytes:        c.unitBytes.Load(),
		ParseErrors:      c.parseErrors.Load(),
		Resyncs:          c.resyncs.Load(),
		Discarded:        c.discarded.Load(),
		ReasmErrors:      c.reasmErrors.Load(),
		Lost:             c.lost.Load(),
		Drops:            c.drops.Load(),
		ChannelSkew:      c.channelSkew.Load(),
		Orphans:          c.orphans.Load(),
		Adopted:          c.adopted.Load(),
		Panics:           c.panics.Load(),
		LayoutPinned:     c.layoutPinned.Load(),
		LayoutHigh:       c.layoutHigh.Load(),
		LayoutLow:        c.layoutLow.Load(),
		LayoutUnresolved: c.layoutUnresolved.Load(),
		DropsByReason:    make(map[string]uint64, dropReasonCount),
	}
	for i := range c.dropsByReason {
		if n := c.dropsByReason[i].Load(); n > 0 {
			s.DropsByReason[reasm.DropReason(i).String()] = n
		}
	}
	return s
}

// ConnStats is a snapshot of one live connection.
type ConnStats struct {
	// ID is the connection identifier, unique within this process run.
	ID string
	// RemoteAddr is the carrier NAT address the device dialled from.
	RemoteAddr string
	// StreamID is the registry stream this connection opened, empty until its
	// first packet has been parsed.
	StreamID string
	// TerminalID and Channel are how the connection identified itself.
	TerminalID string
	Channel    uint8
	// Orphan reports that no 0x9101 request matched.
	Orphan bool
	// Layout, Confidence and Pinned record how the terminal identifier width
	// was decided for this connection.
	Layout     string
	Confidence string
	Pinned     bool
	// SampleBytes is how much of the connection the probe had to see.
	SampleBytes int
	// StartedAt is when the connection was accepted.
	StartedAt time.Time
	// Buffered is how many bytes are held awaiting a complete packet.
	Buffered int

	// The remaining fields mirror [Stats] for this connection alone.
	BytesIn     uint64
	Packets     uint64
	Units       uint64
	UnitBytes   uint64
	ParseErrors uint64
	ReasmErrors uint64
	Resyncs     uint64
	Discarded   uint64
	Lost        uint64
	Drops       uint64
	ChannelSkew uint64
}
