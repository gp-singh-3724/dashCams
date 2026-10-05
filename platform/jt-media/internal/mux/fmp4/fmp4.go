// Package fmp4 muxes hub frames into fragmented MP4 (CMAF) segments.
//
// This is the delivery path that actually works on a real fleet. FLV is
// cheaper to serve and easier to debug, but it cannot represent H.265 — see
// internal/mux/flv — and H.265 is a mandatory device capability that vendors
// commonly enable by default because it halves 4G bandwidth. fMP4 carries
// both codecs, plays in every modern browser through Media Source Extensions,
// and is the only path on which an H.265 channel is viewable at all.
//
// # One format for live and for recording
//
// Segment production is deliberately separated from segment delivery.
// [InitSegment] and [MediaSegment] are pure functions over bytes, and
// [Segmenter] holds only the buffering policy, so the same code produces the
// segments a browser consumes over chunked HTTP and the segments the recorder
// writes to object storage. A stored recording is exactly its init segment
// followed by its media segments concatenated, which means an archived clip
// plays in the same player as the live stream with no transcoding, no
// remuxing, and no second implementation to keep correct.
//
// # Segmenting policy
//
// Every segment starts on a key frame, because a segment that starts mid-GOP
// is not independently decodable and is therefore useless both to a joining
// viewer and to a recording that may be cut at segment boundaries. Segment
// length is bounded above by duration, sample count and byte count, so a
// device that stops emitting key frames cannot make a segment grow without
// limit.
//
// # Audio
//
// Audio frames are counted and dropped. JT/T 1078 devices send G.711, and no
// browser can decode G.711 from an MP4 track: emitting one would produce a
// media element that fails to initialise, taking the video down with it.
// Silently declining the audio keeps video playing; the counter makes the
// decision visible rather than mysterious.
package fmp4

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// Errors reported by the muxer.
var (
	// ErrCodecUnsupported indicates a codec with no MP4 sample entry here.
	ErrCodecUnsupported = errors.New("fmp4: unsupported codec")
	// ErrIncompleteParams indicates the parameter sets cannot initialise a
	// decoder, so no init segment can be written.
	ErrIncompleteParams = errors.New("fmp4: incomplete parameter sets")
	// ErrNoSamples indicates a media segment was requested with no samples.
	ErrNoSamples = errors.New("fmp4: segment has no samples")
	// ErrClosed indicates the writer has been closed.
	ErrClosed = errors.New("fmp4: writer closed")
)

// Defaults for [SegmentConfig].
const (
	// DefaultMaxSegmentDuration bounds a segment. Latency for a viewer is
	// roughly one segment, so this is the knob that trades responsiveness
	// against request overhead.
	DefaultMaxSegmentDuration = 2 * time.Second
	// DefaultMinSegmentDuration stops a device with a very short key-frame
	// interval from producing a segment per frame.
	DefaultMinSegmentDuration = 500 * time.Millisecond
	// DefaultMaxSegmentSamples bounds a segment when key frames stop arriving.
	DefaultMaxSegmentSamples = 600
	// DefaultMaxSegmentBytes bounds a segment's memory.
	DefaultMaxSegmentBytes = 8 << 20
	// DefaultFrameDuration is assumed for the final sample of a segment,
	// whose successor has not arrived yet. It corresponds to 25 fps.
	DefaultFrameDuration = 40 * time.Millisecond
)

// SegmentConfig tunes [Segmenter]. A zero value means all defaults.
type SegmentConfig struct {
	// Timescale is media ticks per second.
	Timescale uint32
	// MinSegmentDuration is the shortest span after which a key frame may
	// start a new segment.
	MinSegmentDuration time.Duration
	// MaxSegmentDuration forces a cut even without a key frame.
	MaxSegmentDuration time.Duration
	// MaxSegmentSamples forces a cut.
	MaxSegmentSamples int
	// MaxSegmentBytes forces a cut.
	MaxSegmentBytes int
	// FrameDuration is assumed for a segment's final sample.
	FrameDuration time.Duration
}

func (c SegmentConfig) withDefaults() SegmentConfig {
	if c.Timescale == 0 {
		c.Timescale = DefaultTimescale
	}
	if c.MinSegmentDuration <= 0 {
		c.MinSegmentDuration = DefaultMinSegmentDuration
	}
	if c.MaxSegmentDuration <= 0 {
		c.MaxSegmentDuration = DefaultMaxSegmentDuration
	}
	if c.MaxSegmentSamples <= 0 {
		c.MaxSegmentSamples = DefaultMaxSegmentSamples
	}
	if c.MaxSegmentBytes <= 0 {
		c.MaxSegmentBytes = DefaultMaxSegmentBytes
	}
	if c.FrameDuration <= 0 {
		c.FrameDuration = DefaultFrameDuration
	}
	return c
}

// Segment is one complete media segment.
type Segment struct {
	// Sequence is the segment number, starting at one.
	Sequence uint32
	// Data is the moof+mdat pair.
	Data []byte
	// StartTime is the segment's decode time relative to the first frame.
	StartTime time.Duration
	// Duration is the sum of its samples' durations.
	Duration time.Duration
	// Samples is the sample count.
	Samples int
	// Key reports whether the segment starts on a key frame, which is what
	// makes it independently decodable.
	Key bool
}

// pending is a buffered frame awaiting the successor that fixes its duration.
type pending struct {
	data []byte
	dts  time.Duration
	cts  time.Duration
	key  bool
}

// Segmenter accumulates frames and emits segments.
//
// It performs no I/O and reads no clock: segment boundaries follow media
// timestamps, so replaying a capture produces byte-identical segments. It is
// not safe for concurrent use; drive it from one goroutine, which is what
// [hub.Sink] guarantees.
type Segmenter struct {
	cfg   SegmentConfig
	codec au.Codec

	params *au.ParamSets

	buf   []pending
	bytes int

	haveBase bool
	baseDTS  time.Duration

	sequence uint32
}

// NewSegmenter returns a Segmenter for codec.
func NewSegmenter(c au.Codec, cfg SegmentConfig) *Segmenter {
	return &Segmenter{cfg: cfg.withDefaults(), codec: c}
}

// Codec returns the codec the segmenter was built for.
func (s *Segmenter) Codec() au.Codec { return s.codec }

// Params returns the parameter sets currently in effect, or nil.
func (s *Segmenter) Params() *au.ParamSets { return s.params }

// SetParams installs decoder configuration and returns the init segment it
// implies. It returns nil, nil when the sets are unchanged.
func (s *Segmenter) SetParams(p *au.ParamSets) ([]byte, error) {
	if p == nil || p.Equal(s.params) {
		return nil, nil
	}
	init, err := InitSegment(s.codec, p, s.cfg.Timescale)
	if err != nil {
		return nil, err
	}
	s.params = p.Clone()
	return init, nil
}

// Push adds one video frame, returning a segment when one completed.
//
// Frames before the first key frame are discarded: a segment must start on a
// key frame to be independently decodable.
func (s *Segmenter) Push(data []byte, dts, pts time.Duration, key bool) (*Segment, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if !s.haveBase {
		if !key {
			return nil, nil
		}
		s.haveBase = true
		s.baseDTS = dts
	}
	if len(s.buf) == 0 && !key {
		return nil, nil
	}

	var out *Segment
	if s.shouldCut(dts, key, len(data)) {
		seg, err := s.cut()
		if err != nil {
			return nil, err
		}
		out = seg
	}

	rel := dts - s.baseDTS
	if rel < 0 {
		rel = 0
	}
	s.buf = append(s.buf, pending{data: data, dts: rel, cts: pts - dts, key: key})
	s.bytes += len(data)
	return out, nil
}

func (s *Segmenter) shouldCut(dts time.Duration, key bool, size int) bool {
	if len(s.buf) == 0 {
		return false
	}
	span := (dts - s.baseDTS) - s.buf[0].dts
	switch {
	case key && span >= s.cfg.MinSegmentDuration:
		return true
	case span >= s.cfg.MaxSegmentDuration:
		return true
	case len(s.buf) >= s.cfg.MaxSegmentSamples:
		return true
	case s.bytes+size > s.cfg.MaxSegmentBytes:
		return true
	default:
		return false
	}
}

// Flush emits whatever is buffered, for stream shutdown or recording close.
func (s *Segmenter) Flush() (*Segment, error) {
	if len(s.buf) == 0 {
		return nil, nil
	}
	return s.cut()
}

// Pending reports how many frames are buffered awaiting a segment boundary.
func (s *Segmenter) Pending() int { return len(s.buf) }

func (s *Segmenter) cut() (*Segment, error) {
	samples := make([]Sample, len(s.buf))
	var total time.Duration
	for i, p := range s.buf {
		d := s.cfg.FrameDuration
		if i+1 < len(s.buf) {
			d = s.buf[i+1].dts - p.dts
			if d <= 0 {
				d = s.cfg.FrameDuration
			}
		}
		samples[i] = Sample{Data: p.data, Duration: d, CTSOffset: p.cts, Key: p.key}
		total += d
	}

	s.sequence++
	start := s.buf[0].dts
	data, err := MediaSegment(s.sequence, s.cfg.Timescale, start, samples)
	if err != nil {
		return nil, err
	}
	seg := &Segment{
		Sequence:  s.sequence,
		Data:      data,
		StartTime: start,
		Duration:  total,
		Samples:   len(samples),
		Key:       s.buf[0].key,
	}
	s.buf = s.buf[:0]
	s.bytes = 0
	return seg, nil
}

// Stats reports what the muxer did.
type Stats struct {
	// Segments and Bytes count what reached the writer.
	Segments uint64
	Bytes    uint64
	// InitSegments counts decoder configurations written; more than one means
	// the device changed resolution mid-stream.
	InitSegments uint64
	// AudioDropped counts audio frames declined; see the package
	// documentation.
	AudioDropped uint64
	// Skipped counts video frames discarded before the first key frame or
	// before parameter sets arrived.
	Skipped uint64
}

// Writer muxes frames into fMP4 segments on an [io.Writer]. It implements
// [hub.Sink].
type Writer struct {
	w   io.Writer
	seg *Segmenter

	closed bool
	stats  Stats
}

var _ hub.Sink = (*Writer)(nil)

// New returns a Writer emitting segments to w. The codec must be known in
// advance because it selects the sample entry; take it from
// [hub.StreamInfo.Codec].
func New(w io.Writer, c au.Codec, cfg SegmentConfig) *Writer {
	return &Writer{w: w, seg: NewSegmenter(c, cfg)}
}

// Stats returns a snapshot of the muxer's counters.
func (x *Writer) Stats() Stats { return x.stats }

// WriteFrame implements [hub.Sink].
func (x *Writer) WriteFrame(ctx context.Context, f *hub.Frame) error {
	if x.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("fmp4: write frame: %w", err)
	}
	if f == nil {
		return nil
	}

	switch f.Kind {
	case hub.KindAudio:
		x.stats.AudioDropped++
		return nil
	case hub.KindUnknown:
		x.stats.Skipped++
		return nil
	case hub.KindVideo:
	default:
		x.stats.Skipped++
		return nil
	}

	if f.Params != nil {
		init, err := x.seg.SetParams(f.Params)
		if err != nil {
			return err
		}
		if init != nil {
			if err := x.emit(init); err != nil {
				return err
			}
			x.stats.InitSegments++
		}
	}
	if x.seg.Params() == nil {
		x.stats.Skipped++
		return nil
	}

	seg, err := x.seg.Push(f.Data, f.DTS, f.PTS, f.Key)
	if err != nil {
		return err
	}
	if seg == nil {
		if x.seg.Pending() == 0 {
			x.stats.Skipped++
		}
		return nil
	}
	return x.write(seg)
}

// Close implements [hub.Sink], flushing the trailing partial segment so a
// viewer that disconnects mid-segment still received whole frames. The
// underlying writer is owned by the caller and is not closed.
func (x *Writer) Close() error {
	if x.closed {
		return nil
	}
	x.closed = true
	seg, err := x.seg.Flush()
	if err != nil || seg == nil {
		return err
	}
	return x.write(seg)
}

func (x *Writer) write(seg *Segment) error {
	if err := x.emit(seg.Data); err != nil {
		return err
	}
	x.stats.Segments++
	return nil
}

func (x *Writer) emit(b []byte) error {
	n, err := x.w.Write(b)
	if n > 0 {
		x.stats.Bytes += uint64(n)
	}
	if err != nil {
		return fmt.Errorf("fmp4: write: %w", err)
	}
	return nil
}
