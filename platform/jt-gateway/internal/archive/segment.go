package archive

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"strings"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"

	"github.com/dashcams/platform/jt-runtime/objstore"
)

// Errors this package returns. They are sentinels because the reader is used
// by tooling — a segment that fails to parse must be distinguishable from a
// segment that is simply absent, so that a missing object is not reported as
// corruption.
var (
	// ErrInvalidArgument is a misconfiguration, detected at construction.
	ErrInvalidArgument = errors.New("archive: invalid argument")
	// ErrClosed is use of an archiver after Close.
	ErrClosed = errors.New("archive: closed")
	// ErrNotFound is a segment the sink does not hold.
	ErrNotFound = errors.New("archive: segment not found")
	// ErrBadSegment is a segment whose framing does not parse.
	ErrBadSegment = errors.New("archive: malformed segment")
	// ErrBadRecord is a record whose framing does not parse.
	ErrBadRecord = errors.New("archive: malformed record")
	// ErrBadRef is a [canonical.RawRef] that cannot address anything.
	ErrBadRef = errors.New("archive: invalid raw reference")
	// ErrCorrupt is a checksum mismatch: the bytes are there but wrong.
	ErrCorrupt = errors.New("archive: checksum mismatch")
	// ErrBadKey is an object key that escapes the sink's namespace.
	ErrBadKey = errors.New("archive: invalid segment key")
)

// Segment format.
//
// A segment is a 32-byte header followed by records, each a fixed 48-byte
// header followed by the frame bytes verbatim. Everything is big-endian, which
// is what JT/T 808 itself uses, so a person reading a hex dump of a segment and
// a hex dump of a frame is not switching byte orders halfway down the screen.
//
// Segment header:
//
//	 0..8   magic "JTARCH1\x00"
//	 8..10  format version
//	10..12  flags, reserved, zero
//	12..20  creation time, Unix nanoseconds
//	20..24  record count, written when the segment is sealed
//	24..28  reserved, zero
//	28..32  CRC-32C of bytes 0..28
//
// Record header:
//
//	 0..4   magic "JTRC"
//	 4..5   direction: 0 device to platform, 1 platform to device
//	 5..6   record format version
//	 6..8   reserved, zero
//	 8..16  capture time, Unix nanoseconds
//	16..20  payload length
//	20..24  CRC-32C of the payload
//	24..40  device identifier, ASCII, NUL padded
//	40..42  protocol message serial number
//	42..44  reserved, zero
//	44..48  CRC-32C of bytes 0..44
//
// The record count is in the header rather than only implied by the byte
// length so that a truncated segment — the shape a crashed writer leaves — is
// detected rather than silently read as a shorter capture. The two CRCs are
// separate so that [ReadFrame] can validate a single record from one ranged
// read without fetching the whole object.
const (
	segmentMagic         = "JTARCH1\x00"
	segmentHeaderLen     = 32
	segmentFormatVersion = 1

	recordMagic         = "JTRC"
	recordHeaderLen     = 48
	recordFormatVersion = 1

	// deviceIDLen is the fixed width of the device identifier field. The
	// platform's device id is the 15-digit IMEI; 16 bytes holds it with a NUL
	// terminator and keeps the record header a round size.
	deviceIDLen = 16
)

// SegmentExt is the filename extension a segment key ends with. It is exported
// because an operator sweeping an archive directory needs to know what to look
// for.
const SegmentExt = ".jtseg"

// crcTable is Castagnoli rather than IEEE: it is the polynomial S3 checksums
// with, so the sink can hand the same value to the object store instead of
// computing a second one.
var crcTable = crc32.MakeTable(crc32.Castagnoli)

// Direction reports which way an archived frame travelled.
type Direction uint8

// Frame directions.
const (
	// DirectionIn is device to platform. It is the zero value because inbound
	// is overwhelmingly the common case and the one the archive exists for.
	DirectionIn Direction = iota
	// DirectionOut is platform to device.
	DirectionOut
)

// String implements [fmt.Stringer].
func (d Direction) String() string {
	switch d {
	case DirectionIn:
		return "in"
	case DirectionOut:
		return "out"
	default:
		return fmt.Sprintf("Direction(%d)", uint8(d))
	}
}

// Frame is one raw frame offered to the archive.
//
// Bytes are the frame exactly as it crossed the socket, still escaped and
// still carrying its checksum. Storing the wire form rather than the decoded
// payload is the whole point: a decoder bug that mangles the payload is
// invisible if the archive only holds what that decoder produced.
type Frame struct {
	// DeviceID is the authenticated IMEI, or empty before authentication.
	DeviceID canonical.DeviceID
	// Bytes is the frame as it crossed the socket.
	Bytes []byte
	// At is when the frame was read. Zero means the archiver's clock.
	At time.Time
	// Sequence is the protocol message serial number.
	Sequence uint16
	// Direction is which way the frame travelled.
	Direction Direction
}

// Record is one frame read back out of a segment.
type Record struct {
	// DeviceID is the identifier recorded with the frame.
	DeviceID canonical.DeviceID
	// At is the capture time, in UTC.
	At time.Time
	// Payload is the frame bytes.
	Payload []byte
	// Offset is where Payload begins in the segment, so that a Record can be
	// turned back into a [canonical.RawRef].
	Offset int64
	// Sequence is the protocol message serial number.
	Sequence uint16
	// Direction is which way the frame travelled.
	Direction Direction
}

// Ref returns the reference locating this record's frame in key.
func (r Record) Ref(key string) canonical.RawRef {
	//nolint:gosec // payload length is bounded by the record header parsed above
	return canonical.RawRef{CaptureID: key, Offset: r.Offset, Length: int32(len(r.Payload))}
}

// Segment is a parsed archive segment.
type Segment struct {
	// CreatedAt is when the writer opened the segment, in UTC.
	CreatedAt time.Time
	// Records are the frames it holds, in capture order.
	Records []Record
	// Version is the segment format version.
	Version uint16
}

// appendSegmentHeader starts a segment. The record count is patched in by
// [sealSegment], because it is not known until the segment stops growing.
func appendSegmentHeader(dst []byte, createdAt time.Time) []byte {
	var h [segmentHeaderLen]byte
	copy(h[0:8], segmentMagic)
	binary.BigEndian.PutUint16(h[8:10], segmentFormatVersion)
	binary.BigEndian.PutUint64(h[12:20], uint64(createdAt.UnixNano()))
	binary.BigEndian.PutUint32(h[28:32], crc32.Checksum(h[0:28], crcTable))
	return append(dst, h[:]...)
}

// sealSegment writes the final record count into an assembled segment.
//
// The count is covered by the header CRC, so both fields are rewritten
// together; writing one without the other would produce a segment that fails
// its own integrity check.
func sealSegment(seg []byte, records int) {
	//nolint:gosec // records is bounded by the segment size divided by the record header width
	binary.BigEndian.PutUint32(seg[20:24], uint32(records))
	binary.BigEndian.PutUint32(seg[28:32], crc32.Checksum(seg[0:28], crcTable))
}

// appendRecord appends one frame's record to a segment under construction.
func appendRecord(dst []byte, f Frame, at time.Time) []byte {
	var h [recordHeaderLen]byte
	copy(h[0:4], recordMagic)
	h[4] = byte(f.Direction)
	h[5] = recordFormatVersion
	binary.BigEndian.PutUint64(h[8:16], uint64(at.UnixNano()))
	//nolint:gosec // the archiver refuses a frame over maxFrame before it reaches here
	binary.BigEndian.PutUint32(h[16:20], uint32(len(f.Bytes)))
	binary.BigEndian.PutUint32(h[20:24], crc32.Checksum(f.Bytes, crcTable))
	// A device identifier longer than the field is truncated rather than
	// rejected. The identifier is a claim from a device header until
	// authentication, so an over-long one is a vendor deviation, and losing a
	// frame over it would discard exactly the evidence that explains it.
	copy(h[24:24+deviceIDLen], f.DeviceID)
	binary.BigEndian.PutUint16(h[40:42], f.Sequence)
	binary.BigEndian.PutUint32(h[44:48], crc32.Checksum(h[0:44], crcTable))

	dst = append(dst, h[:]...)
	return append(dst, f.Bytes...)
}

// ParseSegment reads a whole segment.
//
// It is the answer to "can this archive be read back without the platform that
// wrote it": given the bytes and nothing else, it returns every frame with the
// device, direction, serial number and time it was captured.
func ParseSegment(data []byte) (Segment, error) {
	if len(data) < segmentHeaderLen {
		return Segment{}, fmt.Errorf("%w: %d bytes, shorter than the %d-byte header",
			ErrBadSegment, len(data), segmentHeaderLen)
	}
	if string(data[0:8]) != segmentMagic {
		return Segment{}, fmt.Errorf("%w: bad magic %q", ErrBadSegment, data[0:8])
	}
	if got, want := crc32.Checksum(data[0:28], crcTable), binary.BigEndian.Uint32(data[28:32]); got != want {
		return Segment{}, fmt.Errorf("%w: segment header crc %08x, want %08x", ErrCorrupt, got, want)
	}
	version := binary.BigEndian.Uint16(data[8:10])
	if version != segmentFormatVersion {
		return Segment{}, fmt.Errorf("%w: format version %d, want %d",
			ErrBadSegment, version, segmentFormatVersion)
	}

	count := int(binary.BigEndian.Uint32(data[20:24]))
	// The count comes from the segment being parsed, so it sizes the slice
	// only up to what the remaining bytes could possibly hold. Trusting it
	// outright would let a corrupt four-byte field ask for a gigabyte.
	seg := Segment{
		Version:   version,
		CreatedAt: nanosFromWire(binary.BigEndian.Uint64(data[12:20])),
		Records:   make([]Record, 0, min(count, (len(data)-segmentHeaderLen)/recordHeaderLen+1)),
	}

	for off := segmentHeaderLen; off < len(data); {
		rec, n, err := decodeRecordAt(data, off, 0)
		if err != nil {
			return Segment{}, err
		}
		seg.Records = append(seg.Records, rec)
		off += n
	}
	if len(seg.Records) != count {
		// This is the truncated-segment case, and it is worth failing on: a
		// short read that parsed cleanly would otherwise be indistinguishable
		// from a device that simply stopped talking.
		return Segment{}, fmt.Errorf("%w: %d records, header claims %d",
			ErrBadSegment, len(seg.Records), count)
	}
	return seg, nil
}

// decodeRecordAt parses the record beginning at data[off], returning it and
// the number of bytes it occupied.
//
// base is the segment offset that data[0] corresponds to, so that a record
// parsed out of a ranged read still reports its true offset within the
// segment. [ParseSegment] passes zero; [ReadFrame] passes the start of the
// range it fetched.
func decodeRecordAt(data []byte, off int, base int64) (Record, int, error) {
	if len(data)-off < recordHeaderLen {
		return Record{}, 0, fmt.Errorf("%w: %d bytes left at offset %d, need %d",
			ErrBadRecord, len(data)-off, base+int64(off), recordHeaderLen)
	}
	h := data[off : off+recordHeaderLen]
	if string(h[0:4]) != recordMagic {
		return Record{}, 0, fmt.Errorf("%w: bad magic %q at offset %d",
			ErrBadRecord, h[0:4], base+int64(off))
	}
	if got, want := crc32.Checksum(h[0:44], crcTable), binary.BigEndian.Uint32(h[44:48]); got != want {
		return Record{}, 0, fmt.Errorf("%w: record header crc %08x at offset %d, want %08x",
			ErrCorrupt, got, base+int64(off), want)
	}
	if v := h[5]; v != recordFormatVersion {
		return Record{}, 0, fmt.Errorf("%w: record version %d at offset %d, want %d",
			ErrBadRecord, v, base+int64(off), recordFormatVersion)
	}

	payloadLen := int(binary.BigEndian.Uint32(h[16:20]))
	start := off + recordHeaderLen
	if payloadLen < 0 || len(data)-start < payloadLen {
		return Record{}, 0, fmt.Errorf("%w: payload of %d bytes at offset %d, only %d available",
			ErrBadRecord, payloadLen, base+int64(start), len(data)-start)
	}
	payload := data[start : start+payloadLen]
	if got, want := crc32.Checksum(payload, crcTable), binary.BigEndian.Uint32(h[20:24]); got != want {
		return Record{}, 0, fmt.Errorf("%w: payload crc %08x at offset %d, want %08x",
			ErrCorrupt, got, base+int64(start), want)
	}

	return Record{
		DeviceID:  canonical.DeviceID(strings.TrimRight(string(h[24:24+deviceIDLen]), "\x00")),
		At:        nanosFromWire(binary.BigEndian.Uint64(h[8:16])),
		Payload:   payload,
		Offset:    base + int64(start),
		Sequence:  binary.BigEndian.Uint16(h[40:42]),
		Direction: Direction(h[4]),
	}, recordHeaderLen + payloadLen, nil
}

// ReadFrame returns the frame bytes ref locates.
//
// It is one ranged read of the record header plus the payload, not a fetch of
// the whole segment: a segment is megabytes and a frame is a few hundred
// bytes, and the console asks for one frame at a time. The record header is
// included in the range so the result can be validated — the header's own
// length field must agree with ref.Length, which is what catches a reference
// that has drifted onto the wrong record.
func ReadFrame(ctx context.Context, src objstore.Reader, ref canonical.RawRef) ([]byte, error) {
	if ref.Zero() {
		return nil, fmt.Errorf("%w: no capture id", ErrBadRef)
	}
	if ref.Length <= 0 {
		return nil, fmt.Errorf("%w: length %d", ErrBadRef, ref.Length)
	}
	if ref.Offset < segmentHeaderLen+recordHeaderLen {
		return nil, fmt.Errorf("%w: offset %d is inside the segment header", ErrBadRef, ref.Offset)
	}

	start := ref.Offset - recordHeaderLen
	buf, err := src.GetRange(ctx, ref.CaptureID, start, recordHeaderLen+int64(ref.Length))
	if err != nil {
		return nil, fmt.Errorf("archive: read frame at %d in %q: %w", ref.Offset, ref.CaptureID, err)
	}

	rec, _, err := decodeRecordAt(buf, 0, start)
	if err != nil {
		return nil, err
	}
	//nolint:gosec // payload length is bounded by the record header parsed above
	if int32(len(rec.Payload)) != ref.Length {
		return nil, fmt.Errorf("%w: record at offset %d is %d bytes, reference says %d",
			ErrBadRef, ref.Offset, len(rec.Payload), ref.Length)
	}
	return rec.Payload, nil
}

// ReadSegment fetches and parses a whole segment.
//
// This is the bulk path — replaying a capture through a decoder, or auditing
// what a device sent during an incident — as distinct from [ReadFrame], which
// answers "show me the bytes behind this one event".
func ReadSegment(ctx context.Context, src objstore.Reader, key string) (Segment, error) {
	data, err := src.GetRange(ctx, key, 0, 0)
	if err != nil {
		return Segment{}, fmt.Errorf("archive: read segment %q: %w", key, err)
	}
	return ParseSegment(data)
}

// nanosFromWire converts a stored nanosecond timestamp to a time.
//
// The value is read from a segment, and a segment is a file: it can be
// truncated, corrupted, or written by a build that is not this one. An
// unchecked conversion turns any value above the signed range into a time
// before 1970, which then sorts first, formats plausibly, and quietly
// misplaces an archived frame in whatever an operator is reading. A value that
// cannot be a real timestamp becomes the zero time, which reads as absent
// rather than as a date in the wrong century.
func nanosFromWire(ns uint64) time.Time {
	if ns > math.MaxInt64 {
		return time.Time{}
	}
	return time.Unix(0, int64(ns)).UTC()
}
