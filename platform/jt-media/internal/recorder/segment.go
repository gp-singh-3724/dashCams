package recorder

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// segmentSink records one stream. It implements [hub.Sink].
//
// The hub drives it from exactly one goroutine per subscription, so the muxing
// state needs no locking of its own. mu exists only so that [Recorder.Recordings]
// can take a consistent snapshot while frames are arriving; it is held for
// arithmetic and a memory copy, never across the object store.
type segmentSink struct {
	rec *Recorder
	key hub.StreamKey

	mu     sync.Mutex
	closed bool

	seg *fmp4.Segmenter
	// init is the current initialisation segment: ftyp + moov. Every stored
	// segment begins with a copy of it, which is what makes each one a file
	// that plays on its own rather than a fragment that needs a companion.
	init []byte

	// The open segment.
	open       bool
	buf        []byte
	objectKey  string
	openedAt   time.Time
	fragments  int
	mediaStart time.Duration
	mediaEnd   time.Duration
	seq        uint64

	// Reported state.
	startedAt   time.Time
	lastFrameAt time.Time
	frames      uint64
	segments    uint64
	bytes       uint64
}

var _ hub.Sink = (*segmentSink)(nil)

// newSegmentSink returns a sink recording key as codec c.
func newSegmentSink(r *Recorder, key hub.StreamKey, c au.Codec) *segmentSink {
	return &segmentSink{
		rec:       r,
		key:       key,
		seg:       fmp4.NewSegmenter(c, r.frag),
		startedAt: r.clk.Now(),
	}
}

// Info returns a snapshot of the recording.
func (s *segmentSink) Info() RecordingInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return RecordingInfo{
		Stream:      s.key,
		StartedAt:   s.startedAt,
		LastFrameAt: s.lastFrameAt,
		Frames:      s.frames,
		Segments:    s.segments,
		Bytes:       s.bytes,
		OpenSegment: s.objectKey,
		OpenBytes:   len(s.buf),
	}
}

// WriteFrame implements [hub.Sink].
//
// It returns an error only when the stream cannot be recorded at all — an
// unsupported codec, or parameter sets that cannot initialise a decoder — because
// a non-nil error ends the subscription. Anything recoverable is counted
// instead, so a single odd frame never takes a recording down.
func (s *segmentSink) WriteFrame(ctx context.Context, f *hub.Frame) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("recorder: %s: %w", s.key, err)
	}
	if f == nil {
		return nil
	}

	switch f.Kind {
	case hub.KindAudio:
		// G.711 in an MP4 track is a file no browser will open; see the fmp4
		// package. Declining it keeps the video playable.
		s.rec.stat.audioDropped.Add(1)
		return nil
	case hub.KindVideo:
	case hub.KindUnknown:
		s.rec.stat.skipped.Add(1)
		return nil
	default:
		s.rec.stat.skipped.Add(1)
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("recorder: %s: %w", s.key, ErrClosed)
	}

	if f.Params != nil {
		if err := s.applyParams(f.Params); err != nil {
			return err
		}
	}
	if s.init == nil {
		// No decoder configuration yet: a sample stored now could never be
		// described by a moov.
		s.rec.stat.skipped.Add(1)
		return nil
	}

	frag, err := s.seg.Push(f.Data, f.DTS, f.PTS, f.Key)
	if err != nil {
		return fmt.Errorf("recorder: %s: mux frame: %w", s.key, err)
	}
	if frag == nil && s.seg.Pending() == 0 {
		// The muxer took nothing: this is video from before the first key
		// frame, which no decoder could start from.
		s.rec.stat.skipped.Add(1)
		return nil
	}
	s.lastFrameAt = s.rec.clk.Now()
	// Frames are counted where they land in a segment, not here. A frame the
	// muxer accepted is still only buffered: the fragment it ends up in may be
	// thrown away for not starting on a random-access point, and counting it
	// now made "frames" mean "frames offered". A run that hit the hard cap
	// reported 323 frames with 6 fragments discarded when about 270 of those
	// frames had never reached storage, which is exactly the number an operator
	// must be able to trust after an incident.
	if frag == nil {
		return nil
	}
	s.offerFragment(frag)
	return nil
}

// applyParams installs decoder configuration, cutting a segment where the
// stream is discontinuous. The caller holds mu.
func (s *segmentSink) applyParams(p *au.ParamSets) error {
	init, err := s.seg.SetParams(p)
	if err != nil {
		return fmt.Errorf("recorder: %s: decoder configuration: %w", s.key, err)
	}

	if init == nil {
		// The same parameter sets again. The hub re-sends them to a subscriber
		// only after it has dropped that subscriber's queue, so this is the
		// signal — the only one available from inside a sink — that frames are
		// missing. Sealing here puts the gap on a file boundary instead of in
		// the middle of a file, where a player stalls on it.
		if s.init != nil {
			s.rec.stat.resyncs.Add(1)
			s.flushFragment()
			s.sealSegment()
		}
		return nil
	}

	// A genuine change: the device switched resolution or profile. The open
	// segment's moov no longer describes what follows, so it ends here.
	s.flushFragment()
	s.sealSegment()
	s.init = init
	return nil
}

// offerFragment adds one moof/mdat pair to the open segment, rolling first if
// the segment is due and the fragment may legally start a new one. The caller
// holds mu.
func (s *segmentSink) offerFragment(frag *fmp4.Segment) {
	switch {
	case !s.open:
		if !frag.Key {
			// A stored segment whose first fragment is not a random-access
			// point decodes to garbage. Waiting for a key frame is the only
			// honest option.
			s.discard(frag)
			return
		}
		s.startSegment(frag)

	case !s.shouldRoll(len(frag.Data)):
		s.addFragment(frag)

	case frag.Key:
		s.sealSegment()
		s.startSegment(frag)

	case len(s.buf)+len(frag.Data) > s.rec.hardCap:
		// Key frames have stopped arriving and the segment cannot be allowed
		// to grow forever. Seal what is decodable and resynchronise at the
		// next random-access point, exactly as the hub does for a viewer.
		s.sealSegment()
		s.discard(frag)

	default:
		// Due to roll but nothing to roll onto yet. The segment runs long,
		// which costs nothing but memory bounded by the hard cap above.
		s.rec.stat.deferred.Add(1)
		s.addFragment(frag)
	}
}

// shouldRoll reports whether the open segment is due, given the next fragment's
// size. The caller holds mu.
func (s *segmentSink) shouldRoll(next int) bool {
	return s.rec.clk.Since(s.openedAt) >= s.rec.maxAge || len(s.buf)+next >= s.rec.maxBytes
}

// startSegment opens a segment beginning with frag. The caller holds mu.
func (s *segmentSink) startSegment(frag *fmp4.Segment) {
	now := s.rec.clk.Now()
	s.seq++
	s.objectKey = s.rec.segmentKey(s.key, now, s.seq)
	s.openedAt = now
	s.open = true
	s.fragments = 0
	s.mediaStart = frag.StartTime

	// ftyp+moov first so the object is a standalone file, then a styp so the
	// media that follows identifies itself as a segment. The buffer is sized
	// for the whole segment up front, because appending megabytes one fragment
	// at a time reallocates and copies repeatedly on the subscriber goroutine —
	// but never beyond the default segment size, so that an operator who sets a
	// very large size trigger gets a large segment rather than a large
	// speculative allocation per recording.
	s.buf = make([]byte, 0, min(s.rec.maxBytes, DefaultSegmentBytes))
	s.buf = append(s.buf, s.init...)
	s.buf = append(s.buf, fmp4.StypBox()...)
	s.addFragment(frag)
}

// addFragment appends a fragment to the open segment. The caller holds mu.
//
// This is the one place a frame becomes stored footage, so it is the only place
// frames are counted.
func (s *segmentSink) addFragment(frag *fmp4.Segment) {
	s.buf = append(s.buf, frag.Data...)
	s.fragments++
	s.mediaEnd = frag.StartTime + frag.Duration
	s.rec.stat.fragments.Add(1)

	if frag.Samples > 0 {
		s.frames += uint64(frag.Samples)
		s.rec.stat.frames.Add(uint64(frag.Samples))
	}
}

// discard drops a fragment that no segment could legally start with. The caller
// holds mu.
//
// Its frames are counted as skipped rather than as frames: they were muxed and
// then thrown away, which is the same outcome as video that arrived before the
// first key frame and should read the same way in the statistics.
func (s *segmentSink) discard(frag *fmp4.Segment) {
	s.rec.stat.discarded.Add(1)
	if frag.Samples > 0 {
		s.rec.stat.skipped.Add(uint64(frag.Samples))
	}
	s.rec.log.Debug("recording fragment discarded, no random-access point",
		slog.String("stream", s.key.String()),
		slog.Int("fragment_bytes", len(frag.Data)),
		slog.Int("fragment_frames", frag.Samples),
	)
}

// flushFragment emits whatever the muxer still holds, so that frames already
// accepted are not lost at a segment boundary. The caller holds mu.
func (s *segmentSink) flushFragment() {
	frag, err := s.seg.Flush()
	if err != nil {
		s.rec.log.Error("recording flush failed",
			slog.String("stream", s.key.String()),
			slog.String("error", err.Error()),
		)
		return
	}
	if frag != nil {
		s.offerFragment(frag)
	}
}

// sealSegment closes the open segment and queues it for upload. The caller
// holds mu.
func (s *segmentSink) sealSegment() {
	if !s.open {
		return
	}
	s.open = false

	obj := storedObject{
		info: SegmentInfo{
			Key:           s.objectKey,
			Stream:        s.key,
			StartedAt:     s.openedAt,
			EndedAt:       s.rec.clk.Now(),
			MediaDuration: s.mediaEnd - s.mediaStart,
			Bytes:         len(s.buf),
			Fragments:     s.fragments,
		},
		data: s.buf,
	}
	s.segments++
	s.bytes += uint64(len(s.buf))
	// Ownership of buf passes to the writer, so the next segment allocates
	// afresh. Reusing it would corrupt a segment already queued for upload.
	s.buf, s.objectKey, s.fragments = nil, "", 0

	s.rec.enqueue(obj)
}

// Close implements [hub.Sink]. The hub calls it exactly once, after the last
// frame, whether the recording was stopped, the device disconnected or the node
// is shutting down.
//
// Flushing here is the whole reason it exists: an unflushed final segment is
// footage that was captured, muxed and then thrown away.
func (s *segmentSink) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.flushFragment()
		s.sealSegment()
	}
	s.mu.Unlock()

	// Outside mu: finish takes the recorder's lock, and the rule is that the
	// two are never held at once.
	s.rec.finish(s.key, s)
	return nil
}
