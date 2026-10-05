// Package flv muxes hub frames into an HTTP-FLV byte stream.
//
// FLV is here for one reason: it is the lowest-friction way to get live video
// into a browser. flv.js plays it over a plain chunked HTTP response with no
// segmenting, no manifest and about a second of latency, and every operator
// already knows how to debug an HTTP request. Nothing else in the delivery
// stack is that cheap.
//
// # FLV cannot carry H.265, and that matters more than it sounds
//
// The FLV specification defines video codec IDs for Sorenson, VP6, and AVC.
// There is no standard codec ID for HEVC. Some Chinese CDN vendors ship an
// unofficial extension using codec ID 12, but it is not the format, no
// standard player implements it, and writing it produces a file that claims
// to be FLV and is not.
//
// This is not a theoretical gap. All three device requirement documents make
// H.265 a mandatory terminal capability, and vendors commonly ship it as the
// factory default because it roughly halves 4G bandwidth — which is the single
// largest recurring cost in a dashcam fleet. So on a real deployment a large
// share of channels, quite possibly the majority, arrive as H.265. An
// FLV-only delivery path shows those channels as a black player with no error,
// which is the worst possible failure mode: it looks like the video pipeline
// is broken rather than like the container was the wrong choice.
//
// Therefore this package refuses H.265 with [ErrCodecUnsupported] instead of
// emitting something a player will silently fail on. Callers must fall back to
// the fMP4 path in internal/mux/fmp4, which carries both codecs; the HTTP
// layer surfaces this as a redirect-worthy error rather than an empty stream.
//
// # Audio
//
// JT/T 1078 devices send G.711. FLV can carry it (sound formats 7 and 8), and
// this package will, but it is off by default: flv.js cannot decode G.711, so
// including it yields tags every browser client discards. Enable it only for a
// consumer that has been verified to handle it.
package flv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mux/codec"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// Errors reported by the muxer.
var (
	// ErrCodecUnsupported indicates a codec FLV cannot represent. In practice
	// this is H.265, which is a mandatory device capability and a common
	// factory default; the caller must use internal/mux/fmp4 instead. It is
	// returned rather than silently dropping frames so that the failure is a
	// diagnosable error and not a black player.
	ErrCodecUnsupported = errors.New("flv: codec not representable in FLV")
	// ErrClosed indicates the writer has been closed.
	ErrClosed = errors.New("flv: writer closed")
	// ErrTooLarge indicates a value that does not fit the fixed-width field
	// FLV declares for it — a tag body past the format's 24-bit DataSize, or a
	// parameter set past the 16-bit length an AVCDecoderConfigurationRecord
	// carries. Truncating either produces a stream whose declared lengths run
	// into the middle of the next field, so every player rejects it and the
	// failure looks like a broken pipeline rather than a malformed input.
	ErrTooLarge = errors.New("flv: value does not fit its FLV field")
)

// maxTagBody is the largest tag body FLV can declare: DataSize is 24 bits.
const maxTagBody = 1<<24 - 1

// maxNALRecordLen is the largest parameter set an AVCDecoderConfigurationRecord
// can carry: each is prefixed with a 16-bit length.
const maxNALRecordLen = 1<<16 - 1

// u16Len returns the sixteen-bit length prefix for b, refusing what will not
// fit rather than truncating it into a corrupt record.
func u16Len(name string, b []byte) (uint16, error) {
	n := len(b)
	if n < 0 || n > maxNALRecordLen {
		return 0, fmt.Errorf("flv: %s is %d bytes, too long for a 16-bit length: %w", name, n, ErrTooLarge)
	}
	return uint16(n), nil
}

// u16LenString is u16Len for an AMF string. The names written here are
// compile-time constants, so this can only fire on a future caller.
func u16LenString(s string) uint16 {
	n := len(s)
	if n < 0 || n > maxNALRecordLen {
		n = maxNALRecordLen
	}
	return uint16(n)
}

// FLV tag types.
const (
	tagAudio  byte = 8
	tagVideo  byte = 9
	tagScript byte = 18
)

// FLV video codec ID 7 is AVC (H.264). There is deliberately no HEVC entry:
// see the package documentation.
const codecIDAVC byte = 7

// AVC packet types inside a video tag.
const (
	avcSequenceHeader byte = 0
	avcNALU           byte = 1
)

// Frame types in the first byte of a video tag.
const (
	frameTypeKey   byte = 1
	frameTypeInter byte = 2
)

// soundFormatG711A and soundFormatG711U are FLV sound format IDs.
const (
	soundFormatG711A byte = 7
	soundFormatG711U byte = 8
)

// Config tunes the muxer. The zero value is the browser-compatible default:
// video only, H.264 only.
type Config struct {
	// IncludeAudio emits G.711 audio tags. Off by default because no browser
	// FLV player can decode G.711; see the package documentation.
	IncludeAudio bool
	// AudioULaw selects mu-law (sound format 8) instead of A-law (7). JT/T
	// 1078 payload type 6 is A-law, which is the default.
	AudioULaw bool
}

// Stats reports what the muxer did, so a stuck viewer can be diagnosed without
// a packet capture.
type Stats struct {
	// VideoTags and AudioTags count tags written.
	VideoTags uint64
	AudioTags uint64
	// SequenceHeaders counts decoder configuration records written; more than
	// one means the device changed resolution or bitrate mid-stream.
	SequenceHeaders uint64
	// Skipped counts frames dropped because no decoder configuration had
	// arrived yet, which is what a viewer joining before the first key frame
	// sees.
	Skipped uint64
	// Bytes is the total written to the underlying writer.
	Bytes uint64
}

// Writer muxes frames into FLV. It implements [hub.Sink].
//
// A writer is driven by exactly one goroutine, as [hub.Sink] guarantees, so it
// holds no locks. The FLV header, the onMetaData tag and the AVC sequence
// header are emitted together on the first video frame that has complete
// parameter sets, because the metadata needs the coded picture size and that
// only exists once the SPS has arrived.
type Writer struct {
	w   io.Writer
	cfg Config

	closed  bool
	started bool

	haveBase bool
	baseDTS  time.Duration

	params *au.ParamSets
	sps    codec.H264SPS

	buf   []byte
	stats Stats
}

var _ hub.Sink = (*Writer)(nil)

// New returns a Writer emitting FLV to w.
func New(w io.Writer, cfg Config) *Writer {
	return &Writer{w: w, cfg: cfg, buf: make([]byte, 0, 64<<10)}
}

// Stats returns a snapshot of the muxer's counters.
func (x *Writer) Stats() Stats { return x.stats }

// WriteFrame implements [hub.Sink].
//
// H.265 video returns [ErrCodecUnsupported]; the caller must switch to fMP4.
func (x *Writer) WriteFrame(ctx context.Context, f *hub.Frame) error {
	if x.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("flv: write frame: %w", err)
	}
	if f == nil {
		return nil
	}

	switch f.Kind {
	case hub.KindVideo:
		return x.writeVideo(f)
	case hub.KindAudio:
		return x.writeAudio(f)
	case hub.KindUnknown:
		// A frame with no media kind carries nothing a container can encode.
		x.stats.Skipped++
		return nil
	default:
		x.stats.Skipped++
		return nil
	}
}

// Close implements [hub.Sink]. The underlying writer is not closed: it is
// owned by the caller, and for HTTP delivery it is the response writer.
func (x *Writer) Close() error {
	x.closed = true
	return nil
}

func (x *Writer) writeVideo(f *hub.Frame) error {
	switch f.Codec {
	case au.CodecH264:
	case au.CodecH265:
		return fmt.Errorf("flv: %s: %w (use fMP4)", f.Codec, ErrCodecUnsupported)
	case au.CodecUnknown:
		return fmt.Errorf("flv: %s: %w", f.Codec, ErrCodecUnsupported)
	default:
		return fmt.Errorf("flv: %s: %w", f.Codec, ErrCodecUnsupported)
	}

	if f.Params != nil && f.Params.Complete(au.CodecH264) && !f.Params.Equal(x.params) {
		sps, err := codec.ParseH264SPS(f.Params.SPS)
		if err != nil {
			return fmt.Errorf("flv: decoder configuration: %w", err)
		}
		x.params = f.Params.Clone()
		x.sps = sps
		if err := x.start(); err != nil {
			return err
		}
		if err := x.writeSequenceHeader(f); err != nil {
			return err
		}
	}
	if x.params == nil {
		// No decoder configuration yet: anything written now is undecodable.
		x.stats.Skipped++
		return nil
	}
	if len(f.Data) == 0 {
		return nil
	}

	body := make([]byte, 0, 5+len(f.Data))
	frameType := frameTypeInter
	if f.Key {
		frameType = frameTypeKey
	}
	// The composition offset is a signed 24-bit field. A device timestamp pair
	// that does not fit it is corruption, and clamping keeps the tag parseable
	// rather than writing a length that desynchronises the whole stream.
	cts := clampCTS(f.PTS - f.DTS)
	body = append(body, frameType<<4|codecIDAVC, avcNALU,
		byte(cts>>16&0xFF), byte(cts>>8&0xFF), byte(cts&0xFF))
	body = append(body, f.Data...)

	if err := x.writeTag(tagVideo, x.timestamp(f.DTS), body); err != nil {
		return err
	}
	x.stats.VideoTags++
	return nil
}

func (x *Writer) writeAudio(f *hub.Frame) error {
	if !x.cfg.IncludeAudio || !x.started || len(f.Data) == 0 {
		x.stats.Skipped++
		return nil
	}
	format := soundFormatG711A
	if x.cfg.AudioULaw {
		format = soundFormatG711U
	}
	// Sound rate bits cannot express 8 kHz; the FLV specification's own
	// guidance for G.711 is to signal rate 0 and carry the real rate in the
	// metadata, which is what onMetaData does above.
	const soundSize16Bit, soundTypeMono = 1, 0
	body := make([]byte, 0, 1+len(f.Data))
	body = append(body, format<<4|0<<2|soundSize16Bit<<1|soundTypeMono)
	body = append(body, f.Data...)

	if err := x.writeTag(tagAudio, x.timestamp(f.DTS), body); err != nil {
		return err
	}
	x.stats.AudioTags++
	return nil
}

// start emits the FLV header and the onMetaData tag, once.
func (x *Writer) start() error {
	if x.started {
		return nil
	}
	// Signature "FLV", version 1, type flags, then the data offset, which is
	// always 9 for version 1, followed by PreviousTagSize0 = 0.
	var flags byte = 0x01 // video present
	if x.cfg.IncludeAudio {
		flags |= 0x04 // audio present
	}
	header := []byte{'F', 'L', 'V', 0x01, flags, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00}
	if err := x.emit(header); err != nil {
		return err
	}
	x.started = true
	return x.writeMetadata()
}

func (x *Writer) writeMetadata() error {
	props := []amfProp{
		{name: "duration", number: 0},
		{name: "width", number: float64(x.sps.Width)},
		{name: "height", number: float64(x.sps.Height)},
		{name: "videocodecid", number: float64(codecIDAVC)},
	}
	if x.cfg.IncludeAudio {
		format := soundFormatG711A
		if x.cfg.AudioULaw {
			format = soundFormatG711U
		}
		props = append(props,
			amfProp{name: "audiocodecid", number: float64(format)},
			amfProp{name: "audiosamplerate", number: 8000},
			amfProp{name: "audiosamplesize", number: 16},
			amfProp{name: "stereo", isBool: true, boolean: false},
		)
	}

	body := make([]byte, 0, 128)
	body = appendAMFString(body, "onMetaData")
	body = append(body, 0x08) // ECMA array
	body = binary.BigEndian.AppendUint32(body, u32Len(len(props)))
	for _, p := range props {
		body = appendAMFName(body, p.name)
		if p.isBool {
			body = append(body, 0x01)
			if p.boolean {
				body = append(body, 0x01)
			} else {
				body = append(body, 0x00)
			}
			continue
		}
		body = append(body, 0x00)
		body = binary.BigEndian.AppendUint64(body, math.Float64bits(p.number))
	}
	// Object end marker: an empty name followed by the end-of-object type.
	body = append(body, 0x00, 0x00, 0x09)

	return x.writeTag(tagScript, 0, body)
}

func (x *Writer) writeSequenceHeader(f *hub.Frame) error {
	rec, err := avcDecoderConfigRecord(x.sps, x.params.SPS, x.params.PPS)
	if err != nil {
		return err
	}
	body := make([]byte, 0, 5+len(rec))
	body = append(body, frameTypeKey<<4|codecIDAVC, avcSequenceHeader, 0x00, 0x00, 0x00)
	body = append(body, rec...)
	if err := x.writeTag(tagVideo, x.timestamp(f.DTS), body); err != nil {
		return err
	}
	x.stats.SequenceHeaders++
	return nil
}

// avcDecoderConfigRecord builds an AVCDecoderConfigurationRecord (ISO/IEC
// 14496-15 5.2.4.1) carrying exactly one SPS and one PPS, which is what a
// JT/T 1078 encoder emits.
func avcDecoderConfigRecord(sps codec.H264SPS, spsNAL, ppsNAL []byte) ([]byte, error) {
	spsLen, err := u16Len("sps", spsNAL)
	if err != nil {
		return nil, err
	}
	ppsLen, err := u16Len("pps", ppsNAL)
	if err != nil {
		return nil, err
	}

	b := make([]byte, 0, 11+len(spsNAL)+len(ppsNAL))
	b = append(b,
		0x01,                // configurationVersion
		sps.ProfileIDC,      // AVCProfileIndication
		sps.ConstraintFlags, // profile_compatibility
		sps.LevelIDC,        // AVCLevelIndication
		0xFF,                // reserved (6 bits) + lengthSizeMinusOne = 3
		0xE1,                // reserved (3 bits) + numOfSequenceParameterSets = 1
	)
	b = binary.BigEndian.AppendUint16(b, spsLen)
	b = append(b, spsNAL...)
	b = append(b, 0x01) // numOfPictureParameterSets
	b = binary.BigEndian.AppendUint16(b, ppsLen)
	b = append(b, ppsNAL...)
	return b, nil
}

// writeTag emits one FLV tag plus its trailing PreviousTagSize, in a single
// Write so that an HTTP flusher never emits a partial tag.
func (x *Writer) writeTag(typ byte, timestampMS uint32, body []byte) error {
	size := len(body)
	if size < 0 || size > maxTagBody {
		return fmt.Errorf("flv: tag body is %d bytes, past the 24-bit DataSize field: %w", size, ErrTooLarge)
	}
	x.buf = x.buf[:0]
	x.buf = append(x.buf,
		typ,
		byte(size>>16&0xFF), byte(size>>8&0xFF), byte(size&0xFF),
		byte(timestampMS>>16&0xFF), byte(timestampMS>>8&0xFF), byte(timestampMS&0xFF),
		byte(timestampMS>>24&0xFF), // TimestampExtended is the high byte
		0x00, 0x00, 0x00,           // StreamID is always zero
	)
	x.buf = append(x.buf, body...)
	x.buf = binary.BigEndian.AppendUint32(x.buf, uint32(11+size))
	return x.emit(x.buf)
}

func (x *Writer) emit(b []byte) error {
	n, err := x.w.Write(b)
	if n > 0 {
		x.stats.Bytes += uint64(n)
	}
	if err != nil {
		return fmt.Errorf("flv: write: %w", err)
	}
	return nil
}

// timestamp converts a stream timestamp into FLV's milliseconds-from-zero,
// anchored on the first frame so a viewer joining an hour-old stream does not
// receive an hour-long seek bar.
func (x *Writer) timestamp(dts time.Duration) uint32 {
	if !x.haveBase {
		x.baseDTS = dts
		x.haveBase = true
	}
	rel := dts - x.baseDTS
	if rel < 0 {
		rel = 0
	}
	return uint32(rel / time.Millisecond)
}

type amfProp struct {
	name    string
	number  float64
	boolean bool
	isBool  bool
}

// appendAMFString appends an AMF0 string value (marker + length + bytes).
func appendAMFString(b []byte, s string) []byte {
	b = append(b, 0x02)
	b = binary.BigEndian.AppendUint16(b, u16LenString(s))
	return append(b, s...)
}

// appendAMFName appends a property name, which carries no type marker.
func appendAMFName(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, u16LenString(s))
	return append(b, s...)
}

// clampCTS narrows a composition offset to the signed 24-bit field FLV
// declares for it.
func clampCTS(d time.Duration) int32 {
	ms := d / time.Millisecond
	const lo, hi = -(1 << 23), 1<<23 - 1
	if ms < lo {
		return lo
	}
	if ms > hi {
		return hi
	}
	return int32(ms)
}

// u32Len narrows a count to the thirty-two-bit field an AMF ECMA array
// declares. The arrays written here hold a handful of properties.
func u32Len(n int) uint32 {
	if n < 0 {
		return 0
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}
