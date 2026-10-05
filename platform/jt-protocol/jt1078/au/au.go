// Package au frames reassembled JT/T 1078 payloads into H.264 and H.265
// access units.
//
// A reassembled unit is a byte-stream (Annex-B) run of NAL units: start code,
// payload, start code, payload. Muxers do not want that. FLV and fMP4 both want
// length-prefixed NAL units plus the parameter sets carried out of band in the
// container header, so this package splits, classifies, and converts.
//
// Three things here are easy to get wrong and are handled explicitly:
//
//   - Start codes come in three-byte and four-byte forms, and a NAL may be
//     followed by trailing zero bytes that belong to neither. Splitting must
//     tolerate both without absorbing padding into the payload.
//   - Emulation-prevention bytes mean a payload can contain 00 00 03. That is
//     deliberately NOT unescaped here: muxers want the escaped form, and
//     unescaping would corrupt it. Only a parser reading syntax elements needs
//     the raw byte sequence.
//   - Parameter sets change mid-stream, on a resolution or bitrate command.
//     They are reported when they change, because a container written with
//     stale ones decodes to garbage from that point on.
//
// This package is pure: it performs no I/O and reads no clock.
package au

import (
	"bytes"
	"fmt"
	"math"
	"time"
)

// Codec is a video compression format.
type Codec uint8

// Supported codecs. Both are mandatory device capabilities in all three
// requirement documents, and vendors commonly default to H.265 because it
// roughly halves 4G bandwidth — which is precisely why an FLV-only delivery
// path is not sufficient on its own.
const (
	CodecUnknown Codec = iota
	CodecH264
	CodecH265
)

// String implements [fmt.Stringer].
func (c Codec) String() string {
	switch c {
	case CodecH264:
		return "h264"
	case CodecH265:
		return "h265"
	case CodecUnknown:
		return "unknown"
	default:
		return fmt.Sprintf("Codec(%d)", uint8(c))
	}
}

// H.264 NAL unit types, from the payload byte's low five bits.
const (
	h264NALSlice  = 1
	h264NALIDR    = 5
	h264NALSEI    = 6
	h264NALSPS    = 7
	h264NALPPS    = 8
	h264NALAUD    = 9
	h264NALFiller = 12
)

// H.265 NAL unit types, from bits 1 to 6 of the payload's first byte.
const (
	h265NALIRAPLow  = 16
	h265NALIRAPHigh = 23
	h265NALVPS      = 32
	h265NALSPS      = 33
	h265NALPPS      = 34
	h265NALAUD      = 35
	h265NALFiller   = 38
)

// ParamSets are the out-of-band decoder configuration a container header needs.
type ParamSets struct {
	// VPS is H.265 only.
	VPS []byte
	SPS []byte
	PPS []byte
}

// Complete reports whether the sets suffice to initialise a decoder for codec.
func (p *ParamSets) Complete(codec Codec) bool {
	if p == nil {
		return false
	}
	switch codec {
	case CodecH264:
		return len(p.SPS) > 0 && len(p.PPS) > 0
	case CodecH265:
		return len(p.VPS) > 0 && len(p.SPS) > 0 && len(p.PPS) > 0
	case CodecUnknown:
		return false
	default:
		return false
	}
}

// Equal reports whether two sets carry identical bytes.
func (p *ParamSets) Equal(o *ParamSets) bool {
	if p == nil || o == nil {
		return p == o
	}
	return bytes.Equal(p.VPS, o.VPS) && bytes.Equal(p.SPS, o.SPS) && bytes.Equal(p.PPS, o.PPS)
}

// Clone returns a deep copy.
func (p *ParamSets) Clone() *ParamSets {
	if p == nil {
		return nil
	}
	cp := &ParamSets{}
	if len(p.VPS) > 0 {
		cp.VPS = append([]byte(nil), p.VPS...)
	}
	if len(p.SPS) > 0 {
		cp.SPS = append([]byte(nil), p.SPS...)
	}
	if len(p.PPS) > 0 {
		cp.PPS = append([]byte(nil), p.PPS...)
	}
	return cp
}

// AccessUnit is one frame, ready for a muxer.
type AccessUnit struct {
	Codec Codec
	// PTS is the presentation time, derived from the device's millisecond
	// timestamp.
	PTS time.Duration
	// DTS is the decode time. JT/T 1078 supplies no DTS, so it equals PTS for
	// streams without B-frames — the expected case, since both requirement
	// documents imply simple streaming profiles. See [Framer.SawBFrame] for
	// how the assumption is checked rather than trusted.
	DTS time.Duration
	// Key reports an IDR (H.264) or IRAP (H.265) frame, the only point a
	// viewer can join the stream at.
	Key bool
	// NALUs are the payloads with start codes stripped, in stream order.
	// Emulation-prevention bytes are left in place.
	NALUs [][]byte
	// Params is non-nil only when the parameter sets changed at or since the
	// previous unit, which is what tells a muxer to rewrite its header.
	//
	// "or since" is load-bearing. Devices routinely send SPS/PPS standalone,
	// ahead of the IDR they describe, and that payload carries no picture to
	// report on; the change is held and reported on the next unit that exists.
	Params *ParamSets
}

// SplitAnnexB splits a byte-stream buffer into NAL unit payloads.
//
// Both three-byte and four-byte start codes are recognised, and trailing zero
// bytes before the next start code are stripped: they are padding, not payload,
// and leaving them in changes the NAL's length for no reason. Data before the
// first start code is discarded, which is what a mid-frame reconnect produces.
func SplitAnnexB(b []byte) [][]byte {
	starts := make([]int, 0, 8)
	lens := make([]int, 0, 8)

	for i := 0; i+2 < len(b); {
		if b[i] != 0x00 || b[i+1] != 0x00 {
			i++
			continue
		}
		switch {
		case b[i+2] == 0x01:
			starts = append(starts, i+3)
			lens = append(lens, 3)
			i += 3
		case b[i+2] == 0x00 && i+3 < len(b) && b[i+3] == 0x01:
			starts = append(starts, i+4)
			lens = append(lens, 4)
			i += 4
		default:
			i++
		}
	}
	if len(starts) == 0 {
		return nil
	}

	out := make([][]byte, 0, len(starts))
	for i, s := range starts {
		end := len(b)
		if i+1 < len(starts) {
			end = starts[i+1] - lens[i+1]
		}
		nal := trimTrailingZeros(b[s:end])
		if len(nal) > 0 {
			out = append(out, nal)
		}
	}
	return out
}

// trimTrailingZeros removes trailing_zero_8bits padding.
func trimTrailingZeros(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0x00 {
		b = b[:len(b)-1]
	}
	return b
}

// NALType returns the NAL unit type of a payload under codec.
func NALType(codec Codec, nal []byte) uint8 {
	if len(nal) == 0 {
		return 0
	}
	switch codec {
	case CodecH264:
		return nal[0] & 0x1F
	case CodecH265:
		return (nal[0] >> 1) & 0x3F
	case CodecUnknown:
		return 0
	default:
		return 0
	}
}

// AppendLengthPrefixed converts NAL units to the four-byte length-prefixed form
// (AVCC for H.264, HVCC for H.265) that FLV and fMP4 carry.
func AppendLengthPrefixed(dst []byte, nalus [][]byte) []byte {
	for _, n := range nalus {
		l := len(n)
		dst = append(dst, byte(l>>24), byte(l>>16), byte(l>>8), byte(l))
		dst = append(dst, n...)
	}
	return dst
}

// Framer turns reassembled payloads into access units for one stream.
//
// It is stateful: it remembers the parameter sets it has seen so that a change
// can be reported, and it records whether B-frames have appeared. Construct one
// per stream; it is not safe for concurrent use.
type Framer struct {
	codec  Codec
	params ParamSets
	// paramsPending records that the parameter sets changed but no access unit
	// has carried the news yet.
	//
	// It exists because devices routinely send SPS/PPS standalone, ahead of the
	// IDR they describe. That payload produces no coded picture, so there is no
	// unit to attach the change to — and reporting the change only on the unit
	// it happened to arrive with meant a mid-stream resolution change was never
	// reported at all. The muxer then keeps writing its old decoder
	// configuration and every frame after the change decodes to garbage.
	paramsPending bool
	// sawBFrame records whether the stream violated the no-B-frame assumption
	// that lets DTS equal PTS.
	sawBFrame bool
}

// NewFramer returns a Framer for codec.
func NewFramer(codec Codec) *Framer { return &Framer{codec: codec} }

// Codec returns the codec this framer was built for.
func (f *Framer) Codec() Codec { return f.codec }

// SawBFrame reports whether a B-frame has been observed.
//
// This exists to be measured rather than assumed. JT/T 1078 carries a
// wall-clock timestamp and no DTS, so a stream containing B-frames cannot have
// its decode order recovered from the protocol alone; DTS = PTS is correct only
// while this stays false. Both requirement documents imply simple streaming
// profiles, but "implied by a requirements document" is not evidence, so the
// framer reports what the devices actually send.
func (f *Framer) SawBFrame() bool { return f.sawBFrame }

// Params returns a copy of the parameter sets seen so far.
func (f *Framer) Params() *ParamSets { return f.params.Clone() }

// Frame converts one reassembled payload into an access unit.
//
// It returns nil when the payload contained no coded picture — a parameter-set
// update between frames, or a unit consisting only of access-unit delimiters
// and filler. That is not an error, and the parameter sets are still absorbed.
func (f *Framer) Frame(payload []byte, timestampMS uint64) *AccessUnit {
	nalus := SplitAnnexB(payload)
	if len(nalus) == 0 {
		return nil
	}

	before := f.params
	kept := make([][]byte, 0, len(nalus))
	var key, coded bool

	for _, n := range nalus {
		t := NALType(f.codec, n)

		switch {
		case f.isParamSet(t):
			f.storeParamSet(t, n)
			continue
		case f.isDiscardable(t):
			// Access-unit delimiters and filler carry no information a muxer
			// needs and only inflate the frame.
			continue
		}

		if f.isKeyFrame(t) {
			key = true
		}
		if f.isCoded(t) {
			coded = true
			if f.isBSlice(n) {
				f.sawBFrame = true
			}
		}
		kept = append(kept, n)
	}

	// The change is latched BEFORE the no-picture return, not reported at it.
	// A parameter-set-only payload has no unit to report on, so the news has to
	// survive until the next unit exists to carry it.
	if !f.params.Equal(&before) {
		f.paramsPending = true
	}

	if !coded || len(kept) == 0 {
		return nil
	}

	pts := ptsFromMillis(timestampMS)
	u := &AccessUnit{
		Codec: f.codec,
		PTS:   pts,
		DTS:   pts,
		Key:   key,
		NALUs: kept,
	}
	if f.paramsPending {
		u.Params = f.params.Clone()
		f.paramsPending = false
	}
	return u
}

// maxPTSMillis is the largest millisecond timestamp that converts to a
// [time.Duration] without wrapping. A Duration counts nanoseconds in an int64,
// so anything past this multiplies into a NEGATIVE value.
const maxPTSMillis = uint64(math.MaxInt64) / uint64(time.Millisecond)

// ptsFromMillis converts a device millisecond timestamp to a presentation
// time, saturating rather than wrapping.
//
// The timestamp comes straight off the wire from a device whose clock this
// module already assumes may be badly wrong — [Framer] deliberately reads no
// clock of its own — and 9223372036855 ms is enough to overflow the
// multiplication into a time before the epoch. A negative PTS is the worst
// possible outcome: muxers accept it, write it into the container, and the
// player either refuses the file or seeks to a nonsensical position. Saturating
// keeps the timeline monotonic and forward, so a broken clock shows up as an
// absurd duration that an operator can see rather than as a corrupt recording.
func ptsFromMillis(ms uint64) time.Duration {
	if ms > maxPTSMillis {
		return time.Duration(maxPTSMillis) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

func (f *Framer) isParamSet(t uint8) bool {
	switch f.codec {
	case CodecH264:
		return t == h264NALSPS || t == h264NALPPS
	case CodecH265:
		return t == h265NALVPS || t == h265NALSPS || t == h265NALPPS
	case CodecUnknown:
		return false
	default:
		return false
	}
}

func (f *Framer) storeParamSet(t uint8, n []byte) {
	cp := append([]byte(nil), n...)
	switch f.codec {
	case CodecH264:
		switch t {
		case h264NALSPS:
			f.params.SPS = cp
		case h264NALPPS:
			f.params.PPS = cp
		}
	case CodecH265:
		switch t {
		case h265NALVPS:
			f.params.VPS = cp
		case h265NALSPS:
			f.params.SPS = cp
		case h265NALPPS:
			f.params.PPS = cp
		}
	case CodecUnknown:
	}
}

func (f *Framer) isDiscardable(t uint8) bool {
	switch f.codec {
	case CodecH264:
		return t == h264NALAUD || t == h264NALFiller
	case CodecH265:
		return t == h265NALAUD || t == h265NALFiller
	case CodecUnknown:
		return false
	default:
		return false
	}
}

func (f *Framer) isKeyFrame(t uint8) bool {
	switch f.codec {
	case CodecH264:
		return t == h264NALIDR
	case CodecH265:
		return t >= h265NALIRAPLow && t <= h265NALIRAPHigh
	case CodecUnknown:
		return false
	default:
		return false
	}
}

func (f *Framer) isCoded(t uint8) bool {
	switch f.codec {
	case CodecH264:
		return t == h264NALSlice || t == h264NALIDR
	case CodecH265:
		return t <= h265NALIRAPHigh
	case CodecUnknown:
		return false
	default:
		return false
	}
}

// isBSlice reports whether an H.264 slice is a B-slice.
//
// It reads only far enough to classify the slice type, which needs two
// Exp-Golomb values from the slice header. H.265 slice types are not decoded
// here: the equivalent read requires slice-segment header parsing that depends
// on the active parameter sets, and the payoff — knowing the assumption is
// violated — is already achieved for H.264-era firmware.
func (f *Framer) isBSlice(n []byte) bool {
	if f.codec != CodecH264 || len(n) < 2 {
		return false
	}
	if t := NALType(f.codec, n); t != h264NALSlice {
		return false
	}
	br := bitReader{b: n[1:]}
	if _, ok := br.ue(); !ok { // first_mb_in_slice
		return false
	}
	st, ok := br.ue() // slice_type
	if !ok {
		return false
	}
	// Slice types 1 and 6 are B-slices; the values above 4 are the "all slices
	// in the picture have this type" forms.
	return st == 1 || st == 6
}

// bitReader reads Exp-Golomb coded values from a NAL payload.
type bitReader struct {
	b   []byte
	pos int // bit position
}

func (r *bitReader) bit() (uint32, bool) {
	if r.pos >= len(r.b)*8 {
		return 0, false
	}
	v := (r.b[r.pos/8] >> (7 - r.pos%8)) & 1
	r.pos++
	return uint32(v), true
}

// ue reads an unsigned Exp-Golomb value.
func (r *bitReader) ue() (uint32, bool) {
	zeros := 0
	for {
		b, ok := r.bit()
		if !ok {
			return 0, false
		}
		if b == 1 {
			break
		}
		zeros++
		if zeros > 31 {
			return 0, false
		}
	}
	var v uint32
	for range zeros {
		b, ok := r.bit()
		if !ok {
			return 0, false
		}
		v = v<<1 | b
	}
	return v + (1 << zeros) - 1, true
}
