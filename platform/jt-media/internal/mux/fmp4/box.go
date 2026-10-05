package fmp4

import (
	"encoding/binary"
	"math"
	"time"
)

// box assembles an ISO base media file format box: a big-endian size, a
// four-character type, then the payload.
func box(typ string, parts ...[]byte) []byte {
	n := 8
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n)
	b = binary.BigEndian.AppendUint32(b, uint32(n))
	b = append(b, typ...)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// fullBox assembles a FullBox: a box whose payload begins with a one-byte
// version and three-byte flags field.
func fullBox(typ string, version byte, flags uint32, parts ...[]byte) []byte {
	head := []byte{version, byte(flags >> 16 & 0xFF), byte(flags >> 8 & 0xFF), byte(flags & 0xFF)}
	all := make([][]byte, 0, len(parts)+1)
	all = append(all, head)
	all = append(all, parts...)
	return box(typ, all...)
}

func u16(v uint16) []byte {
	// The masks are what the encoding is: a big-endian field is the value's
	// bytes, and the truncation is deliberate rather than an overflow. Writing
	// them explicitly says so to a reader and to the overflow checker alike.
	return []byte{byte(v >> 8 & 0xFF), byte(v & 0xFF)}
}

func u32(v uint32) []byte {
	return []byte{byte(v >> 24 & 0xFF), byte(v >> 16 & 0xFF), byte(v >> 8 & 0xFF), byte(v & 0xFF)}
}

func u64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func zeros(n int) []byte { return make([]byte, n) }

func cat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// unityMatrix is the identity transformation every non-rotated track carries,
// in 16.16 fixed point except the last row which is 2.30.
func unityMatrix() []byte {
	return cat(
		u32(0x00010000), u32(0), u32(0),
		u32(0), u32(0x00010000), u32(0),
		u32(0), u32(0), u32(0x40000000),
	)
}

// scaleDuration converts a wall-clock duration into timescale units. It
// rounds toward zero, which keeps accumulated segment durations from drifting
// ahead of the media they describe.
func scaleDuration(d time.Duration, timescale uint32) uint64 {
	if d <= 0 {
		return 0
	}
	return uint64(d) * uint64(timescale) / uint64(time.Second)
}

// Conversion helpers for fields whose wire width is narrower than the Go type
// that produced the value.
//
// Every one of these is a place where a device-supplied number reaches a
// fixed-width box field. Truncating silently is how a 70 000-byte parameter set
// becomes a 4 464-byte length prefix and the whole init segment stops parsing,
// so each conversion is bounded here rather than assumed sound at the call
// site. The values that legitimately truncate — a big-endian byte of a wider
// field — mask explicitly instead, which says "this is the encoding" both to a
// reader and to the overflow checker.

// u16Clamp narrows to the widest value a sixteen-bit field can hold.
func u16Clamp(v int) uint16 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

// u32Clamp narrows to the widest value a thirty-two-bit field can hold.
func u32Clamp(v int) uint32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

// u32ClampU64 narrows a scaled media time to a thirty-two-bit field.
func u32ClampU64(v uint64) uint32 {
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

// i32ClampU64 narrows a scaled media time to a signed thirty-two-bit field.
func i32ClampU64(v uint64) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

// i32Clamp narrows an offset to a signed thirty-two-bit field.
func i32Clamp(v int) int32 {
	if v < math.MinInt32 {
		return math.MinInt32
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

// u32FromI32 reinterprets a signed value as the unsigned field the box syntax
// declares. trun's composition offset and data offset are signed but written
// through an unsigned accessor, so this is a bit pattern, not a range change.
func u32FromI32(v int32) uint32 {
	return uint32(v) //nolint:gosec // two's-complement reinterpretation: the box field is signed and written unsigned
}
