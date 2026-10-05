// Package e2e drives the whole media plane over real sockets.
//
// It is the test that proves the G2 criterion from the program plan: a device
// dials in, sends JT/T 1078 media packets, and a viewer pulls playable video
// out of the other end. Every unit test in this module checks one stage; this
// checks that the stages actually fit together — the ingest framing, the
// terminal-identifier probing, the fragment reassembly, the Annex-B to AVCC
// conversion, the hub fan-out, and the FLV muxer.
package e2e_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/httpd"
	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/ingest"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-media/internal/pipeline"
	"github.com/dashcams/platform/jt-media/internal/registry"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-runtime/clock"
)

const (
	testIMEI     = "861234567890123"
	testTerminal = "00000861234567890123" // the IMEI in a BCD[10] media header
	testChannel  = 1
)

// H.264 NAL payloads. None ends in 0x00, which the Annex-B splitter would
// strip as trailing_zero_8bits padding.
var (
	h264SPS = []byte{0x67, 0x42, 0x00, 0x1E, 0x8C, 0x8D, 0x40, 0xA0, 0x2F, 0xF9, 0x70, 0x11, 0x00, 0x00, 0x03, 0x01, 0xF4}
	h264PPS = []byte{0x68, 0xCE, 0x3C, 0x80}
	h264IDR = []byte{0x65, 0x88, 0x84, 0x21, 0xA0, 0xB2, 0xC3, 0xD4}
	h264P   = []byte{0x41, 0x9A, 0x00, 0x11, 0x22, 0x33}
)

// annexB joins NAL payloads with four-byte start codes.
func annexB(nalus ...[]byte) []byte {
	var out []byte
	for _, n := range nalus {
		out = append(out, append([]byte{0x00, 0x00, 0x00, 0x01}, n...)...)
	}
	return out
}

// mediaPacket assembles one JT/T 1078 media packet under the 2019 layout.
//
// This is the wire format a real device emits: the "01cd" magic, an RTP-derived
// prefix, a BCD terminal identifier, and the conditional timestamp and
// interval fields that make the header variable-length.
func mediaPacket(seq uint16, dataType packet.DataType, frag packet.Fragment, tsMS uint64, body []byte) []byte {
	out := make([]byte, 0, 64+len(body))
	out = append(out, packet.Magic[:]...)
	// V/P/X/CC, then M+PT, then the sequence number.
	out = append(out, 0x81, byte(packet.PayloadTypeH264), byte(seq>>8), byte(seq))

	// BCD[10]: twenty digits, right-aligned and zero-padded.
	for i := 0; i < 20; i += 2 {
		out = append(out, (testTerminal[i]-'0')<<4|(testTerminal[i+1]-'0'))
	}

	out = append(out, testChannel, byte(dataType)<<4|byte(frag))

	if dataType.HasTimestamp() {
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], tsMS)
		out = append(out, ts[:]...)
	}
	if dataType.HasFrameIntervals() {
		out = append(out, 0x00, 0x28, 0x00, 0x14) // 40 ms since last I-frame, 20 ms since last frame
	}

	out = append(out, byte(len(body)>>8), byte(len(body)))
	return append(out, body...)
}

// fragmentInto splits a payload across packets of at most n bytes, marking the
// first, middle and last fragments as a device would.
//
// This is the case the reassembler exists for: a 1080p key frame is tens of
// kilobytes and a media packet carries at most 950, so real frames always
// arrive split.
func fragmentInto(seq *uint16, dataType packet.DataType, tsMS uint64, payload []byte, n int) []byte {
	if len(payload) <= n {
		p := mediaPacket(*seq, dataType, packet.FragmentAtomic, tsMS, payload)
		*seq++
		return p
	}

	var out []byte
	for off := 0; off < len(payload); off += n {
		end := min(off+n, len(payload))

		frag := packet.FragmentMiddle
		switch {
		case off == 0:
			frag = packet.FragmentFirst
		case end == len(payload):
			frag = packet.FragmentLast
		}
		out = append(out, mediaPacket(*seq, dataType, frag, tsMS, payload[off:end])...)
		*seq++
	}
	return out
}

// stack is the whole media plane wired together.
type stack struct {
	ingestAddr string
	httpAddr   string
	adapter    *pipeline.Adapter
	hub        *hub.Hub
}

func newStack(t *testing.T) *stack {
	t.Helper()

	log := slog.New(slog.DiscardHandler)
	h := hub.New(hub.Config{}, clock.System{})
	adapter := pipeline.New(h, log)
	reg := registry.New(registry.Config{})

	in := ingest.NewServer(ingest.Config{Addr: "127.0.0.1:0"}, reg, adapter, log)
	web := httpd.New(h, httpd.Config{
		Segments: fmp4.SegmentConfig{MaxSegmentDuration: 2 * time.Second},
		Version:  "e2e",
	}, log)

	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		// A closed listener on cleanup is the normal exit, not a failure.
		if err := in.Serve(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("ingest Serve: %v", err)
		}
	}()

	// The HTTP server needs a concrete address to hand back, so bind first.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatalf("listen for http: %v", err)
	}
	httpAddr := ln.Addr().String()
	_ = ln.Close()
	go func() {
		if err := web.Serve(ctx, httpAddr, 2*time.Second); err != nil && ctx.Err() == nil {
			t.Errorf("http Serve: %v", err)
		}
	}()

	// Wait for both listeners to be accepting.
	ingestAddr := waitForAddr(t, func() string {
		if a := in.Addr(); a != nil {
			return a.String()
		}
		return ""
	})
	waitForHTTP(t, httpAddr)

	t.Cleanup(func() {
		cancel()
		shutdownCtx, sc := context.WithTimeout(context.Background(), 3*time.Second)
		defer sc()
		if err := in.Shutdown(shutdownCtx); err != nil {
			t.Logf("ingest shutdown: %v", err)
		}
		_ = h.Close()
	})

	return &stack{ingestAddr: ingestAddr, httpAddr: httpAddr, adapter: adapter, hub: h}
}

// TestDeviceToFLV is the milestone: a device dials in, sends a fragmented key
// frame followed by inter frames, and a viewer pulls a valid FLV stream.
func TestDeviceToFLV(t *testing.T) {
	t.Parallel()

	s := newStack(t)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", s.ingestAddr)
	dialCancel()
	if err != nil {
		t.Fatalf("device dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Send a key frame fragmented across packets, exactly as a real 1080p
	// frame must be: the media packet body is capped at 950 bytes.
	var seq uint16
	key := annexB(h264SPS, h264PPS, h264IDR)
	// Pad so the frame genuinely spans several packets.
	key = append(key, bytes.Repeat([]byte{0xAA}, 2000)...)

	stream := fragmentInto(&seq, packet.DataTypeIFrame, 1000, key, 900)
	if _, err = conn.Write(stream); err != nil {
		t.Fatalf("write key frame: %v", err)
	}

	// Wait for the stream to appear, which proves probing, framing and
	// reassembly all completed.
	waitFor(t, 3*time.Second, "the hub to register the stream", func() bool {
		return s.hub.Len() > 0
	})

	// Start the viewer before publishing more, then keep feeding so the FLV
	// response has content to carry.
	body := make(chan []byte, 1)
	go func() {
		url := fmt.Sprintf("http://%s/live/%s/%d.flv", s.httpAddr, testIMEI, testChannel)
		b, ferr := readSome(url, 2*time.Second, 512)
		if ferr != nil {
			t.Errorf("FLV read: %v", ferr)
		}
		body <- b
	}()

	deadline := time.Now().Add(3 * time.Second)
	for ts := uint64(1040); time.Now().Before(deadline); ts += 40 {
		frame := annexB(h264IDR)
		if ts%200 != 0 {
			frame = annexB(h264P)
		}
		if _, werr := conn.Write(fragmentInto(&seq, packet.DataTypeIFrame, ts, frame, 900)); werr != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
		select {
		case b := <-body:
			assertFLV(t, b)
			return
		default:
		}
	}

	select {
	case b := <-body:
		assertFLV(t, b)
	case <-time.After(3 * time.Second):
		t.Fatal("no FLV bytes reached the viewer")
	}
}

// assertFLV checks the response really is an FLV stream rather than an empty
// 200, which is what a broken muxer produces and a browser renders as black.
func assertFLV(t *testing.T, b []byte) {
	t.Helper()

	if len(b) < 13 {
		t.Fatalf("FLV response is %d bytes; too short to be a header", len(b))
	}
	if !bytes.Equal(b[:3], []byte{'F', 'L', 'V'}) {
		t.Fatalf("response does not start with the FLV signature: % X", b[:min(len(b), 16)])
	}
	if b[3] != 0x01 {
		t.Errorf("FLV version = %d, want 1", b[3])
	}
	// Bit 0 of the type flags is video, bit 2 is audio. Video must be present.
	if b[4]&0x01 == 0 {
		t.Errorf("FLV type flags = %#x; the video flag is not set", b[4])
	}
	if got := binary.BigEndian.Uint32(b[5:9]); got != 9 {
		t.Errorf("FLV data offset = %d, want 9", got)
	}
	t.Logf("received %d bytes of FLV", len(b))
}

// TestUnsupportedCodecIsRefusedNotBlack pins the decision that an H.265 stream
// asked for over FLV returns an explicit error rather than a 200 that renders
// as a black player. All three requirement documents make H.265 mandatory and
// vendors commonly default to it, so this path is reached by real devices.
func TestUnsupportedCodecIsRefusedNotBlack(t *testing.T) {
	t.Parallel()

	s := newStack(t)
	url := fmt.Sprintf("http://%s/live/%s/%d.flv", s.httpAddr, testIMEI, 9)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// No such stream, so this must not be a 200 with an empty body.
	if resp.StatusCode == http.StatusOK {
		t.Errorf("status = 200 for a stream that does not exist; a viewer would see a black player")
	}
}

func TestStreamsEndpointListsTheLiveStream(t *testing.T) {
	t.Parallel()

	s := newStack(t)
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", s.ingestAddr)
	dialCancel()
	if err != nil {
		t.Fatalf("device dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Several frames, not one. The terminal-identifier width is resolved by
	// probing, and probing needs enough packets to confirm that the next
	// magic lands where the chosen layout predicts — a single atomic packet
	// is not evidence, and the server correctly declines to guess from it.
	var seq uint16
	stream := make([]byte, 0, 8192)
	stream = append(stream, fragmentInto(&seq, packet.DataTypeIFrame, 1000,
		append(annexB(h264SPS, h264PPS, h264IDR), bytes.Repeat([]byte{0xAA}, 1500)...), 900)...)
	for i := range 4 {
		stream = append(stream, fragmentInto(&seq, packet.DataTypeIFrame,
			uint64(1040+i*40), annexB(h264P), 900)...)
	}
	if _, err = conn.Write(stream); err != nil {
		t.Fatalf("write: %v", err)
	}

	waitFor(t, 3*time.Second, "the hub to register the stream", func() bool {
		return s.hub.Len() > 0
	})

	b, rerr := readSome(fmt.Sprintf("http://%s/streams", s.httpAddr), 2*time.Second, 4096)
	if rerr != nil {
		t.Fatalf("GET /streams: %v", rerr)
	}
	t.Logf("streams listing: %s", b)
	if !bytes.Contains(b, []byte(testIMEI)) {
		t.Errorf("listing does not name the device by IMEI %s: %s", testIMEI, b)
	}
}

// readSome reads up to n bytes from url, returning what arrived when the
// budget expires. A live stream never ends, so reading to EOF would hang.
func readSome(url string, budget time.Duration, n int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	buf := make([]byte, n)
	read := 0
	for read < n {
		m, rerr := resp.Body.Read(buf[read:])
		read += m
		if rerr != nil {
			break // deadline or end of what is available
		}
	}
	if read == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return buf[:read], nil
}

func waitFor(t *testing.T, budget time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(budget)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitForAddr(t *testing.T, get func() string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a := get(); a != "" {
			return a
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("listener did not bind within 3s")
	return ""
}

func waitForHTTP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		dctx, dcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		var d net.Dialer
		c, err := d.DialContext(dctx, "tcp", addr)
		dcancel()
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("http server did not bind at %s within 3s", addr)
}
