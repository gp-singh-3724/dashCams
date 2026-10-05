package recorder

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
	"github.com/dashcams/platform/jt-runtime/objstore"
)

// testEpoch is an arbitrary fixed instant. Fixed rather than time.Now so that
// a key derived from it is a constant a test can assert on character by
// character.
var testEpoch = time.Date(2026, time.August, 19, 14, 25, 30, 0, time.UTC)

// Frame geometry shared by the tests.
//
// The muxer cuts a fragment at a key frame once the fragment has run for
// minFragment, so a key frame every gopFrames at frameStep makes every GOP
// exactly one fragment. That turns "a fragment was produced" into a counted
// event rather than an approximate one.
const (
	frameStep   = 40 * time.Millisecond // 25 fps
	gopFrames   = 5                     // a key frame every 200 ms
	minFragment = 100 * time.Millisecond
	maxFragment = 400 * time.Millisecond
	payloadLen  = 64
)

// testFragments is the muxer configuration every test uses.
func testFragments() fmp4.SegmentConfig {
	return fmp4.SegmentConfig{
		MinSegmentDuration: minFragment,
		MaxSegmentDuration: maxFragment,
	}
}

// discardLogger keeps the recorder's warnings out of the test output. The
// interesting assertions are on counters and on stored bytes, not on log lines.
func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// clone copies a byte slice, so a test that damages one stored segment cannot
// corrupt what another one reads.
func clone(b []byte) []byte { return append([]byte(nil), b...) }

// memSink is an in-memory [objstore.Sink].
//
// It records every Put on a channel so a test can wait for an upload rather
// than sleep until one has probably happened, which is what keeps these tests
// deterministic under -race.
type memSink struct {
	mu      sync.Mutex
	objects map[string][]byte
	order   []string
	err     error

	// puts reports stored segments and attempts reports every call, including
	// the failed ones. A test whose object store is broken still needs a
	// synchronisation point, and "an upload was tried" is the only one left.
	puts     chan string
	attempts chan string
}

func newMemSink() *memSink {
	// Generously buffered so a test that never drains either channel cannot
	// deadlock the writer goroutine.
	return &memSink{
		objects:  make(map[string][]byte),
		puts:     make(chan string, 256),
		attempts: make(chan string, 256),
	}
}

// failWith makes every subsequent Put fail, which is how the write-error path
// is exercised without an object store that can be broken on demand.
func (m *memSink) failWith(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func (m *memSink) Put(_ context.Context, key string, seg []byte) error {
	m.attempts <- key

	m.mu.Lock()
	if m.err != nil {
		err := m.err
		m.mu.Unlock()
		return err
	}
	if _, dup := m.objects[key]; !dup {
		m.order = append(m.order, key)
	}
	m.objects[key] = clone(seg)
	m.mu.Unlock()

	m.puts <- key
	return nil
}

func (m *memSink) GetRange(_ context.Context, key string, off, length int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, ok := m.objects[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", objstore.ErrNotFound, key)
	}
	if off > int64(len(data)) {
		return nil, fmt.Errorf("%w: offset %d past %d bytes", objstore.ErrBadRange, off, len(data))
	}
	if length <= 0 || off+length > int64(len(data)) {
		length = int64(len(data)) - off
	}
	return clone(data[off : off+length]), nil
}

// keys returns the stored keys in sorted order, which for this key scheme is
// also chronological order.
func (m *memSink) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]string, 0, len(m.objects))
	for k := range m.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// writeOrder returns the keys in the order they were stored.
func (m *memSink) writeOrder() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.order...)
}

func (m *memSink) object(key string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return clone(m.objects[key])
}

// gateSink blocks inside Put until the test releases it.
//
// This is how back-pressure is made deterministic: with the writer parked in an
// upload, the queue's depth is exactly known, so "the queue is full" is a state
// the test arranges rather than one it hopes for.
type gateSink struct {
	entered chan string
	release chan struct{}

	mu      sync.Mutex
	objects map[string][]byte
}

func newGateSink() *gateSink {
	return &gateSink{
		entered: make(chan string, 16),
		release: make(chan struct{}),
		objects: make(map[string][]byte),
	}
}

func (g *gateSink) Put(_ context.Context, key string, seg []byte) error {
	g.entered <- key
	<-g.release

	g.mu.Lock()
	defer g.mu.Unlock()
	g.objects[key] = clone(seg)
	return nil
}

func (g *gateSink) GetRange(_ context.Context, key string, off, length int64) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	data, ok := g.objects[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", objstore.ErrNotFound, key)
	}
	if length <= 0 || off+length > int64(len(data)) {
		length = int64(len(data)) - off
	}
	return clone(data[off : off+length]), nil
}

func (g *gateSink) keys() []string {
	g.mu.Lock()
	defer g.mu.Unlock()

	out := make([]string, 0, len(g.objects))
	for k := range g.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// mustRecorder builds a recorder with the test defaults filled in, failing the
// test rather than the caller.
func mustRecorder(t *testing.T, cfg Config) *Recorder {
	t.Helper()
	if cfg.Streams == nil {
		cfg.Streams = stubStreams{}
	}
	if cfg.Logger == nil {
		cfg.Logger = discardLogger()
	}
	if cfg.Fragments == (fmp4.SegmentConfig{}) {
		cfg.Fragments = testFragments()
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

// stubStreams publishes nothing, for the tests that never subscribe.
type stubStreams struct{}

func (stubStreams) Stream(hub.StreamKey) (hub.Stream, bool) { return nil, false }

// driver is a recorder plus one sink attached to it directly.
//
// Driving the sink by hand rather than through the hub is what makes the roll,
// resynchronisation and discard rules assertable frame by frame: WriteFrame
// returns before the next call is made, so every segment boundary in these
// tests is a consequence of a specific frame rather than of scheduling.
type driver struct {
	rec  *Recorder
	sink *segmentSink
	obj  *memSink
	clk  *clock.Fake
	pts  time.Duration
	n    int
}

func newDriver(t *testing.T, cfg Config) *driver {
	t.Helper()
	obj := newMemSink()
	clk := clock.NewFake(testEpoch)
	cfg.Sink = obj
	cfg.Clock = clk
	// Deep enough that nothing is dropped for want of a drain: these tests
	// assert on content, and the queue-full path has a test of its own.
	if cfg.QueueDepth == 0 {
		cfg.QueueDepth = 64
	}
	r := mustRecorder(t, cfg)
	return &driver{
		rec:  r,
		sink: newSegmentSink(r, hub.StreamKey{TerminalID: "013012345678", Channel: 1}, au.CodecH264),
		obj:  obj,
		clk:  clk,
	}
}

// push feeds n frames, marking every gopFrames-th one a key frame and putting
// the parameter sets on the first.
func (d *driver) push(t *testing.T, n int) {
	t.Helper()
	for range n {
		f := mediatest.VideoFrame(au.CodecH264, d.pts, d.n%gopFrames == 0, payloadLen)
		if d.n == 0 {
			f.Params = mediatest.H264Params(1280, 720)
		}
		d.write(t, f)
		d.n++
		d.pts += frameStep
	}
}

func (d *driver) write(t *testing.T, f *hub.Frame) {
	t.Helper()
	if err := d.sink.WriteFrame(t.Context(), f); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
}

// finish closes the sink and drains the queue inline, so that after it returns
// the object store holds everything the recording produced.
func (d *driver) finish(t *testing.T) {
	t.Helper()
	if err := d.sink.Close(); err != nil {
		t.Fatalf("sink Close: %v", err)
	}
	if err := d.rec.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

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

// parseBoxes walks a byte run, asserting that declared sizes are consistent.
// That is the invariant a demuxer relies on and the one a stored segment
// assembled from separately muxed pieces would break first.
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

func boxTypes(nodes []boxNode) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.typ)
	}
	return out
}

// sampleFlagsKey marks a sync sample in a trun entry, per ISO/IEC 14496-12.
const sampleFlagsKey uint32 = 0x02000000

// requirePlayable asserts that data is a standalone MP4 a player can open on
// its own: an initialisation segment, then fragments, the first of whose
// samples is a random-access point.
//
// This is the assertion the whole package exists to satisfy. A recorder that
// stores bare moof/mdat pairs writes files that are structurally fine and
// completely unplayable, and nothing short of parsing one catches it.
func requirePlayable(t *testing.T, data []byte, wantEntry string) {
	t.Helper()

	nodes := parseBoxes(t, data)
	types := boxTypes(nodes)
	if len(types) < 4 || types[0] != "ftyp" || types[1] != "moov" || types[2] != "styp" {
		t.Fatalf("segment starts with %v, want ftyp, moov, styp then fragments", types)
	}

	// The sample entry proves the moov describes the codec that was recorded,
	// not merely that some moov is present.
	stsd := find(t, nodes, "moov", "trak", "mdia", "minf", "stbl", "stsd")
	if entries := parseBoxes(t, stsd.payload[8:]); len(entries) == 0 || entries[0].typ != wantEntry {
		t.Fatalf("sample entry = %v, want %q", boxTypes(entries), wantEntry)
	}

	frags := 0
	for i := 3; i < len(nodes); i += 2 {
		if nodes[i].typ != "moof" {
			t.Fatalf("box %d is %q, want moof", i, nodes[i].typ)
		}
		if i+1 >= len(nodes) || nodes[i+1].typ != "mdat" {
			t.Fatalf("moof at box %d is not followed by an mdat: %v", i, types)
		}
		trun := find(t, nodes[i].children, "traf", "trun")
		// A trun payload is version and flags, the sample count, the data
		// offset, then sixteen bytes per sample: duration, size, flags, and
		// the composition offset.
		if len(trun.payload) < 28 {
			t.Fatalf("trun payload is %d bytes, too short for one sample", len(trun.payload))
		}
		// Only the first fragment must start on a key frame: that is what
		// makes the file decodable from its first byte.
		if frags == 0 {
			if got := binary.BigEndian.Uint32(trun.payload[20:24]); got != sampleFlagsKey {
				t.Errorf("first sample flags = %#08x, want %#08x (a sync sample)", got, sampleFlagsKey)
			}
		}
		frags++
	}
	if frags == 0 {
		t.Fatal("segment holds no fragments")
	}
}

// storedSamples sums the sample counts declared by every trun in a stored
// segment: the number of coded pictures a player would actually get out of the
// file, which is the only sound reference for what "frames stored" should mean.
func storedSamples(t *testing.T, data []byte) int {
	t.Helper()

	total := 0
	for _, n := range parseBoxes(t, data) {
		if n.typ != "moof" {
			continue
		}
		trun := find(t, n.children, "traf", "trun")
		// A trun payload is version and flags, then the sample count.
		if len(trun.payload) < 8 {
			t.Fatalf("trun payload is %d bytes, too short for a sample count", len(trun.payload))
		}
		total += int(binary.BigEndian.Uint32(trun.payload[4:8]))
	}
	return total
}
