package packet

import (
	"bytes"
	"math"
	"strconv"
	"time"
)

// Confidence qualifies the layout [Probe] returns. It exists so that a caller
// is forced to notice the difference between "resolved" and "guessed": the
// failure this package prevents is a parser that silently picks a terminal
// identifier width and desynchronises.
type Confidence uint8

// Confidence levels, ordered from weakest to strongest.
const (
	// ConfidenceAmbiguous means the evidence does not separate the two
	// candidate widths, or there was no usable evidence at all. The returned
	// layout is the zero [Layout], which [Parse] rejects, so a caller that
	// ignores the confidence fails loudly instead of quietly mis-parsing.
	ConfidenceAmbiguous Confidence = iota
	// ConfidenceLow means one width scored better but the sample was too short,
	// or the margin too small, to be sure. Suitable for a provisional guess
	// that is re-probed once more of the connection has been seen; not
	// suitable for committing a device profile.
	ConfidenceLow
	// ConfidenceHigh means one width re-synchronised on the magic at two or
	// more packet boundaries and scored at least twice the other. In practice
	// only the true layout does this.
	ConfidenceHigh
)

// String implements fmt.Stringer.
func (c Confidence) String() string {
	switch c {
	case ConfidenceAmbiguous:
		return "ambiguous"
	case ConfidenceLow:
		return "low"
	case ConfidenceHigh:
		return "high"
	default:
		return "confidence " + strconv.Itoa(int(c))
	}
}

// Probe scoring weights. The chain weight dominates every other signal on
// purpose: plausible field values are common by accident, whereas landing
// exactly on the next magic, packet after packet, essentially is not.
const (
	// weightMagic is awarded for the magic at the start of a candidate packet.
	weightMagic = 2
	// weightChannel is awarded for a logical channel in 0-64.
	weightChannel = 1
	// weightDataType is awarded for a data type nibble in 0-4.
	weightDataType = 2
	// weightFragment is awarded for a fragment nibble in 0-3. A nibble outside
	// that range ends the walk rather than costing a point; see scoreLayout.
	weightFragment = 1
	// weightBodyLen is awarded for a body length not above MaxBodyLen.
	weightBodyLen = 2
	// weightTerminalID is awarded for a terminal identifier of valid BCD.
	weightTerminalID = 2
	// weightTimestamp is awarded for a timestamp within probeWindow of ref.
	weightTimestamp = 2
	// weightChain is awarded when the computed packet end lands exactly on the
	// next magic, or exactly on the end of the sample.
	weightChain = 10
)

// probeWindowMS is how far a plausible timestamp may sit from the reference
// time, in milliseconds: ten years either side, which admits a device with a
// badly wrong clock while still rejecting the arbitrary values a wrong header
// width produces.
//
// Milliseconds, not a [time.Duration], because the timestamp being scored is an
// arbitrary eight-byte read that routinely exceeds anything a Duration can
// hold. See [plausibleTime].
const probeWindowMS = 10 * 365.25 * 24 * 60 * 60 * 1000

// maxProbePackets bounds the chain walk, so probing a large sample stays cheap
// and a hostile stream cannot turn Probe into a denial of service.
const maxProbePackets = 64

// maxLogicalChannel is the highest channel number treated as plausible. JT/T
// 1078 numbers channels from 1 and no realistic device exposes more than a few;
// 64 is generous headroom that still rejects the arbitrary bytes a wrong width
// lands on.
const maxLogicalChannel = 64

// Probe resolves the terminal identifier width empirically from a sample of a
// media connection, which must begin at a packet boundary.
//
// Both candidate widths are scored across the sample and compared. The signals
// are the ones that a wrong width destroys: the magic, a plausible logical
// channel, data type and fragment nibbles in range, a body length within the
// specification's cap, a terminal identifier that decodes as BCD, a timestamp
// near ref, and — weighted far above the rest — whether the computed end of
// each packet lands exactly on the next magic. That last signal chains: a
// correct width re-synchronises at every packet boundary, a wrong one desyncs
// at the first, so a handful of packets separates the two decisively.
//
// ref is the reference time for the timestamp window, passed in rather than
// read from the clock so that probing is a pure function and its tests are
// deterministic. A zero ref disables the timestamp signal.
//
// When the two widths score equally, or neither scores at all, Probe returns
// the zero [Layout] with [ConfidenceAmbiguous]. It never guesses: a wrong guess
// desynchronises the stream from the first packet, and an operator resolving
// one device profile by hand is cheaper than a silently corrupted recording.
func Probe(sample []byte, ref time.Time) (Layout, Confidence) {
	first := scoreLayout(sample, CandidateLayouts[0], ref)
	second := scoreLayout(sample, CandidateLayouts[1], ref)

	best, other := first, second
	layout := CandidateLayouts[0]
	if second.total > first.total {
		best, other = second, first
		layout = CandidateLayouts[1]
	}

	switch {
	case best.total == 0, best.total == other.total:
		return Layout{}, ConfidenceAmbiguous
	case best.chains >= 2 && best.total >= 2*other.total:
		return layout, ConfidenceHigh
	default:
		return layout, ConfidenceLow
	}
}

// ResolveLayout is [Probe] for callers that want an error rather than a
// confidence value: it returns the layout only when the evidence is decisive,
// and otherwise an error wrapping [ErrAmbiguousLayout] naming the confidence
// reached. Use it where a device profile is about to be committed.
func ResolveLayout(sample []byte, ref time.Time) (Layout, error) {
	l, c := Probe(sample, ref)
	if c == ConfidenceHigh {
		return l, nil
	}
	detail := "confidence " + c.String() + " over " + strconv.Itoa(len(sample)) + " sample bytes"
	if c == ConfidenceLow {
		detail = "best guess " + l.String() + ", " + detail
	}
	return Layout{}, &PacketError{Offset: 0, Detail: detail, Reason: ErrAmbiguousLayout}
}

// probeScore is what one candidate layout earned over the sample.
type probeScore struct {
	// total is the weighted sum of every signal over every packet examined.
	total int
	// packets is the number of complete packets the walk consumed.
	packets int
	// chains is the number of times a packet ended exactly on the next magic
	// or exactly on the end of the sample.
	chains int
}

// scoreLayout walks the sample as a chain of packets under l, accumulating
// partial credit and stopping at the first thing that cannot be a packet.
//
// It deliberately does not reuse [Parse]: Parse stops at the first violation,
// whereas scoring needs the partial credit a nearly-plausible header earns.
func scoreLayout(sample []byte, l Layout, ref time.Time) probeScore {
	var s probeScore
	off := 0
	for s.packets < maxProbePackets {
		if len(sample)-off < MagicLen || !bytes.Equal(sample[off:off+MagicLen], Magic[:]) {
			return s
		}
		s.total += weightMagic

		// Everything through the dataType/fragment byte is fixed width.
		fixed := MagicLen + 4 + l.TerminalIDWidth + 2
		if len(sample)-off < fixed {
			return s
		}
		idAt := off + MagicLen + 4
		if !isBCD(sample[idAt : idAt+l.TerminalIDWidth]) {
			// Disqualifying, not merely unrewarded. Parse treats a non-BCD
			// identifier as fatal, so scoring it as a lost signal would let a
			// layout reach high confidence and then fail on its very first
			// packet — telling an operator the width is resolved while the
			// sample that resolved it does not parse.
			return s
		}
		s.total += weightTerminalID
		if sample[off+fixed-2] <= maxLogicalChannel {
			s.total += weightChannel
		}
		df := sample[off+fixed-1]
		dt, frag := DataType(df>>4), Fragment(df&0x0F)
		if !frag.Valid() {
			// Disqualifying, not merely unrewarded, for the same reason the
			// terminal identifier above is. [Parse] rejects an undefined
			// fragment position, so scoring it as a lost signal would let a
			// layout reach high confidence and then fail on the very first
			// packet of the sample that resolved it — telling an operator the
			// width is settled while the evidence for it does not parse.
			return s
		}
		s.total += weightFragment
		if !dt.Valid() {
			// Without the data type the header width is unknown, so the chain
			// cannot be followed any further.
			return s
		}
		s.total += weightDataType

		header := l.HeaderLen(dt)
		if len(sample)-off < header {
			return s
		}
		if dt.HasTimestamp() && plausibleTime(be64(sample[off+fixed:]), ref) {
			s.total += weightTimestamp
		}
		bodyLen := int(be16(sample[off+header-2:]))
		if bodyLen > MaxBodyLen {
			return s
		}
		s.total += weightBodyLen

		end := off + header + bodyLen
		if end > len(sample) {
			// Truncated tail: plausible, but it proves nothing about the width.
			return s
		}
		s.packets++
		switch {
		case end == len(sample):
			// The sample ends exactly on a packet boundary, which is the same
			// evidence a re-sync gives.
			s.total += weightChain
			s.chains++
			return s
		case len(sample)-end >= MagicLen && bytes.Equal(sample[end:end+MagicLen], Magic[:]):
			s.total += weightChain
			s.chains++
			off = end
		default:
			return s
		}
	}
	return s
}

// plausibleTime reports whether a millisecond epoch timestamp sits within
// probeWindowMS of ref. A zero ref disables the signal.
//
// The arithmetic is in float64 milliseconds rather than in [time.Duration],
// because ms is not a timestamp — it is eight arbitrary bytes read at a
// candidate offset, and this function's entire job is to say so. Half of all
// arbitrary reads have the high bit set, and the Duration form inverted its own
// answer over exactly that half: time.Time.Sub saturates at minDuration for a
// wildly out-of-range instant, negating minDuration overflows straight back to
// itself, and the window test then passed trivially. The signal that exists to
// reject a wrong terminal-identifier width was awarded to the wrong width half
// the time, which is the failure this whole package is built to prevent.
//
// float64 loses precision above 2^53 ms, roughly two thousand milliseconds of
// error at the top of the uint64 range. That is irrelevant against a ten-year
// window and it cannot change a verdict.
func plausibleTime(ms uint64, ref time.Time) bool {
	if ref.IsZero() {
		return false
	}
	return math.Abs(float64(ms)-float64(ref.UnixMilli())) <= probeWindowMS
}

// isBCD reports whether every nibble of b is a decimal digit.
func isBCD(b []byte) bool {
	for _, c := range b {
		if c>>4 > 9 || c&0x0F > 9 {
			return false
		}
	}
	return true
}

// be16 reads a big-endian uint16 from the front of b, which must hold two
// bytes.
func be16(b []byte) uint16 {
	return uint16(b[0])<<8 | uint16(b[1])
}

// be64 reads a big-endian uint64 from the front of b, which must hold eight
// bytes.
func be64(b []byte) uint64 {
	var v uint64
	for _, c := range b[:8] {
		v = v<<8 | uint64(c)
	}
	return v
}
