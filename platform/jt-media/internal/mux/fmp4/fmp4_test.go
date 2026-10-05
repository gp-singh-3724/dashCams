package fmp4_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// boxNode is a parsed ISO base media file format box.
type boxNode struct {
	typ      string
	payload  []byte
	children []boxNode
}

// containers are the boxes whose payload is entirely made of other boxes.
var containers = map[string]bool{
	"moov": true, "trak": true, "mdia": true, "minf": true, "dinf": true,
	"stbl": true, "mvex": true, "moof": true, "traf": true,
}

// parseBoxes walks a byte run, asserting that declared sizes are consistent —
// the invariant a demuxer relies on and the one a hand-written muxer breaks.
func parseBoxes(t *testing.T, b []byte) []boxNode {
	t.Helper()
	var out []boxNode
	for len(b) > 0 {
		if len(b) < 8 {
			t.Fatalf("truncated box header: % x", b)
		}
		size := int(binary.BigEndian.Uint32(b))
		typ := string(b[4:8])
		if size < 8 || size > len(b) {
			t.Fatalf("box %q declares size %d, have %d bytes", typ, size, len(b))
		}
		n := boxNode{typ: typ, payload: b[8:size]}
		if containers[typ] {
			n.children = parseBoxes(t, n.payload)
		}
		out = append(out, n)
		b = b[size:]
	}
	return out
}

func find(t *testing.T, nodes []boxNode, path ...string) boxNode {
	t.Helper()
	cur := nodes
	var found boxNode
	for i, want := range path {
		ok := false
		for _, n := range cur {
			if n.typ == want {
				found, cur, ok = n, n.children, true
				break
			}
		}
		if !ok {
			t.Fatalf("box %v not found (missing %q)", path[:i+1], want)
		}
	}
	return found
}

func TestInitSegmentH264(t *testing.T) {
	t.Parallel()
	params := mediatest.H264Params(1280, 720)
	init, err := fmp4.InitSegment(au.CodecH264, params, fmp4.DefaultTimescale)
	if err != nil {
		t.Fatalf("InitSegment() error = %v", err)
	}

	boxes := parseBoxes(t, init)
	if len(boxes) != 2 || boxes[0].typ != "ftyp" || boxes[1].typ != "moov" {
		t.Fatalf("top-level boxes = %v, want ftyp then moov", boxTypes(boxes))
	}
	if !bytes.HasPrefix(boxes[0].payload, []byte("iso5")) {
		t.Errorf("ftyp major brand = %q, want iso5", boxes[0].payload[:4])
	}

	// The sample entry must be avc1 with an avcC configuration record.
	stsd := find(t, boxes, "moov", "trak", "mdia", "minf", "stbl", "stsd")
	entries := parseBoxes(t, stsd.payload[8:]) // version+flags, then entry_count
	if len(entries) != 1 || entries[0].typ != "avc1" {
		t.Fatalf("sample entry = %v, want avc1", boxTypes(entries))
	}
	width := binary.BigEndian.Uint16(entries[0].payload[24:26])
	height := binary.BigEndian.Uint16(entries[0].payload[26:28])
	if width != 1280 || height != 720 {
		t.Errorf("sample entry dimensions = %dx%d, want 1280x720", width, height)
	}
	avcC := parseBoxes(t, entries[0].payload[78:])
	if len(avcC) != 1 || avcC[0].typ != "avcC" {
		t.Fatalf("configuration box = %v, want avcC", boxTypes(avcC))
	}
	if avcC[0].payload[0] != 0x01 {
		t.Errorf("configurationVersion = %d, want 1", avcC[0].payload[0])
	}
	if !bytes.Contains(avcC[0].payload, params.SPS) || !bytes.Contains(avcC[0].payload, params.PPS) {
		t.Error("avcC does not carry the SPS and PPS")
	}

	// mvex/trex is what declares the movie fragmented; without it a player
	// treats an empty stbl as an empty movie.
	find(t, boxes, "moov", "mvex", "trex")

	tkhd := find(t, boxes, "moov", "trak", "tkhd")
	// tkhd v0 payload: version+flags(4) creation(4) modification(4) trackID(4)
	// reserved(4) duration(4) reserved(8) layer+altgroup(4) volume+res(4)
	// matrix(36), then width and height as 16.16 fixed point.
	w := binary.BigEndian.Uint32(tkhd.payload[len(tkhd.payload)-8:]) >> 16
	h := binary.BigEndian.Uint32(tkhd.payload[len(tkhd.payload)-4:]) >> 16
	if w != 1280 || h != 720 {
		t.Errorf("tkhd dimensions = %dx%d, want 1280x720", w, h)
	}
}

func TestInitSegmentH265(t *testing.T) {
	t.Parallel()
	params := mediatest.H265Params(1920, 1080)
	init, err := fmp4.InitSegment(au.CodecH265, params, fmp4.DefaultTimescale)
	if err != nil {
		t.Fatalf("InitSegment() error = %v", err)
	}

	boxes := parseBoxes(t, init)
	stsd := find(t, boxes, "moov", "trak", "mdia", "minf", "stbl", "stsd")
	entries := parseBoxes(t, stsd.payload[8:])
	if len(entries) != 1 || entries[0].typ != "hvc1" {
		t.Fatalf("sample entry = %v, want hvc1", boxTypes(entries))
	}
	width := binary.BigEndian.Uint16(entries[0].payload[24:26])
	height := binary.BigEndian.Uint16(entries[0].payload[26:28])
	if width != 1920 || height != 1080 {
		t.Errorf("sample entry dimensions = %dx%d, want 1920x1080", width, height)
	}

	hvcC := parseBoxes(t, entries[0].payload[78:])
	if len(hvcC) != 1 || hvcC[0].typ != "hvcC" {
		t.Fatalf("configuration box = %v, want hvcC", boxTypes(hvcC))
	}
	rec := hvcC[0].payload
	if rec[0] != 0x01 {
		t.Errorf("configurationVersion = %d, want 1", rec[0])
	}
	if rec[1] != 0x01 {
		t.Errorf("general profile byte = %#x, want 0x01 (main tier, Main profile)", rec[1])
	}
	if rec[12] != 120 {
		t.Errorf("general_level_idc = %d, want 120", rec[12])
	}
	if rec[22] != 0x03 {
		t.Errorf("numOfArrays = %d, want 3 (VPS, SPS, PPS)", rec[22])
	}
	if rec[21]&0x03 != 0x03 {
		t.Errorf("lengthSizeMinusOne = %d, want 3", rec[21]&0x03)
	}
	for name, nal := range map[string][]byte{"VPS": params.VPS, "SPS": params.SPS, "PPS": params.PPS} {
		if !bytes.Contains(rec, nal) {
			t.Errorf("hvcC does not carry the %s", name)
		}
	}
}

func TestInitSegmentRejects(t *testing.T) {
	t.Parallel()
	// H.265 parameter sets are incomplete without the VPS.
	partial := mediatest.H265Params(640, 480)
	partial.VPS = nil
	if _, err := fmp4.InitSegment(au.CodecH265, partial, 0); !errors.Is(err, fmp4.ErrIncompleteParams) {
		t.Errorf("InitSegment(no VPS) error = %v, want ErrIncompleteParams", err)
	}
	if _, err := fmp4.InitSegment(au.CodecUnknown, mediatest.H264Params(640, 480), 0); !errors.Is(err, fmp4.ErrCodecUnsupported) {
		t.Errorf("InitSegment(unknown codec) error = %v, want ErrCodecUnsupported", err)
	}
}

func TestMediaSegmentStructure(t *testing.T) {
	t.Parallel()
	samples := []fmp4.Sample{
		{Data: bytes.Repeat([]byte{0xA1}, 40), Duration: 40 * time.Millisecond, Key: true},
		{Data: bytes.Repeat([]byte{0xB2}, 30), Duration: 40 * time.Millisecond},
		{Data: bytes.Repeat([]byte{0xC3}, 20), Duration: 40 * time.Millisecond},
	}
	seg, err := fmp4.MediaSegment(7, fmp4.DefaultTimescale, 2*time.Second, samples)
	if err != nil {
		t.Fatalf("MediaSegment() error = %v", err)
	}

	boxes := parseBoxes(t, seg)
	if len(boxes) != 2 || boxes[0].typ != "moof" || boxes[1].typ != "mdat" {
		t.Fatalf("top-level boxes = %v, want moof then mdat", boxTypes(boxes))
	}

	mfhd := find(t, boxes, "moof", "mfhd")
	if got := binary.BigEndian.Uint32(mfhd.payload[4:8]); got != 7 {
		t.Errorf("sequence_number = %d, want 7", got)
	}

	// tfdt version 1 carries a 64-bit baseMediaDecodeTime, in timescale units.
	tfdt := find(t, boxes, "moof", "traf", "tfdt")
	if got := binary.BigEndian.Uint64(tfdt.payload[4:12]); got != 2000 {
		t.Errorf("baseMediaDecodeTime = %d, want 2000 ms", got)
	}

	// tfhd must set default-base-is-moof so the segment is self-locating.
	tfhd := find(t, boxes, "moof", "traf", "tfhd")
	flags := uint32(tfhd.payload[1])<<16 | uint32(tfhd.payload[2])<<8 | uint32(tfhd.payload[3])
	if flags&0x020000 == 0 {
		t.Errorf("tfhd flags = %#x, want default-base-is-moof set", flags)
	}

	trun := find(t, boxes, "moof", "traf", "trun")
	count := binary.BigEndian.Uint32(trun.payload[4:8])
	if count != 3 {
		t.Fatalf("sample_count = %d, want 3", count)
	}
	dataOffset := int32(binary.BigEndian.Uint32(trun.payload[8:12]))
	moofLen := int(binary.BigEndian.Uint32(seg[0:4]))
	if int(dataOffset) != moofLen+8 {
		t.Errorf("trun data_offset = %d, want %d (moof size plus the mdat header)", dataOffset, moofLen+8)
	}

	// Per-sample duration, size, flags and composition offset, in that order.
	for i, s := range samples {
		base := 12 + i*16
		dur := binary.BigEndian.Uint32(trun.payload[base : base+4])
		size := binary.BigEndian.Uint32(trun.payload[base+4 : base+8])
		sflags := binary.BigEndian.Uint32(trun.payload[base+8 : base+12])
		if dur != 40 {
			t.Errorf("sample %d duration = %d, want 40", i, dur)
		}
		if int(size) != len(s.Data) {
			t.Errorf("sample %d size = %d, want %d", i, size, len(s.Data))
		}
		wantFlags := uint32(0x01010000)
		if s.Key {
			wantFlags = 0x02000000
		}
		if sflags != wantFlags {
			t.Errorf("sample %d flags = %#x, want %#x", i, sflags, wantFlags)
		}
	}

	// The mdat payload is the samples concatenated, in order.
	want := bytes.Join([][]byte{samples[0].Data, samples[1].Data, samples[2].Data}, nil)
	if !bytes.Equal(boxes[1].payload, want) {
		t.Errorf("mdat length = %d, want %d", len(boxes[1].payload), len(want))
	}
	if int(dataOffset) != len(seg)-len(boxes[1].payload) {
		t.Errorf("data_offset %d does not point at the first sample (offset %d)",
			dataOffset, len(seg)-len(boxes[1].payload))
	}
}

func TestMediaSegmentNoSamples(t *testing.T) {
	t.Parallel()
	if _, err := fmp4.MediaSegment(1, 0, 0, nil); !errors.Is(err, fmp4.ErrNoSamples) {
		t.Fatalf("MediaSegment(nil) error = %v, want ErrNoSamples", err)
	}
}

func TestStypBox(t *testing.T) {
	t.Parallel()
	boxes := parseBoxes(t, fmp4.StypBox())
	if len(boxes) != 1 || boxes[0].typ != "styp" {
		t.Fatalf("boxes = %v, want a single styp", boxTypes(boxes))
	}
}

func TestSegmenterCutsOnKeyFrames(t *testing.T) {
	t.Parallel()
	s := fmp4.NewSegmenter(au.CodecH264, fmp4.SegmentConfig{
		MinSegmentDuration: 400 * time.Millisecond,
		MaxSegmentDuration: 2 * time.Second,
	})
	if _, err := s.SetParams(mediatest.H264Params(640, 480)); err != nil {
		t.Fatalf("SetParams() error = %v", err)
	}

	var segs []*fmp4.Segment
	const step = 40 * time.Millisecond
	for i := range 40 {
		pts := time.Duration(i) * step
		seg, err := s.Push([]byte{byte(i), 0x01, 0x02}, pts, pts, i%20 == 0)
		if err != nil {
			t.Fatalf("Push() error = %v", err)
		}
		if seg != nil {
			segs = append(segs, seg)
		}
	}
	if len(segs) != 1 {
		t.Fatalf("segments = %d, want 1 (a key frame every 20 frames, 800 ms apart)", len(segs))
	}
	if !segs[0].Key {
		t.Error("segment does not start on a key frame")
	}
	if segs[0].Samples != 20 {
		t.Errorf("segment samples = %d, want 20", segs[0].Samples)
	}
	if segs[0].Sequence != 1 {
		t.Errorf("segment sequence = %d, want 1", segs[0].Sequence)
	}

	last, err := s.Flush()
	if err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if last == nil || last.Samples != 20 {
		t.Fatalf("flushed segment = %+v, want 20 samples", last)
	}
	if again, err := s.Flush(); err != nil || again != nil {
		t.Errorf("second Flush() = %v, %v, want nil, nil", again, err)
	}
}

func TestSegmenterDiscardsUntilFirstKeyFrame(t *testing.T) {
	t.Parallel()
	s := fmp4.NewSegmenter(au.CodecH264, fmp4.SegmentConfig{})
	for i := range 5 {
		seg, err := s.Push([]byte{0x01}, time.Duration(i)*time.Millisecond, time.Duration(i)*time.Millisecond, false)
		if err != nil {
			t.Fatalf("Push() error = %v", err)
		}
		if seg != nil {
			t.Fatal("emitted a segment that does not start on a key frame")
		}
	}
	if s.Pending() != 0 {
		t.Errorf("Pending() = %d, want 0 before the first key frame", s.Pending())
	}
}

func TestWriterEmitsInitThenSegments(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var buf bytes.Buffer
	w := fmp4.New(&buf, au.CodecH265, fmp4.SegmentConfig{MinSegmentDuration: 100 * time.Millisecond})

	params := mediatest.H265Params(1280, 720)
	const step = 40 * time.Millisecond
	for i := range 20 {
		f := mediatest.VideoFrame(au.CodecH265, time.Duration(i)*step, i%10 == 0, 24)
		if i == 0 {
			f.Params = params
		}
		if err := w.WriteFrame(ctx, f); err != nil {
			t.Fatalf("WriteFrame(%d) error = %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	boxes := parseBoxes(t, buf.Bytes())
	if len(boxes) < 4 {
		t.Fatalf("boxes = %v, want ftyp, moov, then moof/mdat pairs", boxTypes(boxes))
	}
	if boxes[0].typ != "ftyp" || boxes[1].typ != "moov" {
		t.Fatalf("first boxes = %v, want ftyp then moov", boxTypes(boxes[:2]))
	}
	for i := 2; i < len(boxes); i += 2 {
		if boxes[i].typ != "moof" || boxes[i+1].typ != "mdat" {
			t.Fatalf("box %d = %q/%q, want moof/mdat", i, boxes[i].typ, boxes[i+1].typ)
		}
	}
	st := w.Stats()
	if st.InitSegments != 1 {
		t.Errorf("Stats().InitSegments = %d, want 1", st.InitSegments)
	}
	if st.Segments != 2 {
		t.Errorf("Stats().Segments = %d, want 2", st.Segments)
	}
}

func TestWriterDropsAudio(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := fmp4.New(io.Discard, au.CodecH264, fmp4.SegmentConfig{})
	if err := w.WriteFrame(ctx, mediatest.AudioFrame(0, 160)); err != nil {
		t.Fatalf("WriteFrame(audio) error = %v", err)
	}
	if got := w.Stats().AudioDropped; got != 1 {
		t.Errorf("Stats().AudioDropped = %d, want 1", got)
	}
	if err := w.WriteFrame(ctx, &hub.Frame{Kind: hub.KindUnknown}); err != nil {
		t.Fatalf("WriteFrame(unknown) error = %v", err)
	}
	if got := w.Stats().Skipped; got != 1 {
		t.Errorf("Stats().Skipped = %d, want 1", got)
	}
}

func TestWriterClosedAndContext(t *testing.T) {
	t.Parallel()
	w := fmp4.New(io.Discard, au.CodecH264, fmp4.SegmentConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w.WriteFrame(ctx, mediatest.VideoFrame(au.CodecH264, 0, true, 8)); !errors.Is(err, context.Canceled) {
		t.Fatalf("WriteFrame() error = %v, want context.Canceled", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if err := w.WriteFrame(context.Background(), mediatest.VideoFrame(au.CodecH264, 0, true, 8)); !errors.Is(err, fmp4.ErrClosed) {
		t.Fatalf("WriteFrame() after Close error = %v, want ErrClosed", err)
	}
}

func boxTypes(nodes []boxNode) []string {
	out := make([]string, len(nodes))
	for i, n := range nodes {
		out[i] = n.typ
	}
	return out
}
