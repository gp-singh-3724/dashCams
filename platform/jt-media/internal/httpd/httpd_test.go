package httpd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/httpd"
	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// fixture is a hub with one live stream and an HTTP server in front of it.
type fixture struct {
	hub    *hub.Hub
	pub    *hub.Publisher
	server *httptest.Server
	params *au.ParamSets
	codec  au.Codec
	pts    time.Duration
}

func newFixture(t *testing.T, c au.Codec) *fixture {
	t.Helper()
	ctx := context.Background()
	h := hub.New(hub.Config{}, clock.NewFake(time.Unix(1700000000, 0)))

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "864000000000001", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}

	f := &fixture{hub: h, pub: pub, codec: c}
	switch c {
	case au.CodecH265:
		f.params = mediatest.H265Params(1280, 720)
	case au.CodecH264, au.CodecUnknown:
		f.params = mediatest.H264Params(1280, 720)
	default:
		f.params = mediatest.H264Params(1280, 720)
	}

	first := mediatest.VideoFrame(c, 0, true, 64)
	first.Params = f.params
	if err := pub.Publish(ctx, first); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	f.pts = 40 * time.Millisecond

	srv := httptest.NewServer(httpd.New(h, httpd.Config{Version: "test"}, nil))
	f.server = srv
	t.Cleanup(func() {
		srv.Close()
		_ = h.Close()
	})
	return f
}

// publish adds one more frame to the live stream.
func (f *fixture) publish(t *testing.T, key bool) {
	t.Helper()
	frame := mediatest.VideoFrame(f.codec, f.pts, key, 64)
	if err := f.pub.Publish(context.Background(), frame); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	f.pts += 40 * time.Millisecond
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestLiveFLVStreamsAndCleansUpOnDisconnect(t *testing.T) {
	f := newFixture(t, au.CodecH264)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	settle()
	before := runtime.NumGoroutine()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.server.URL+"/live/864000000000001/1.flv", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "video/x-flv" {
		t.Errorf("Content-Type = %q, want video/x-flv", got)
	}
	if got := resp.Header.Get("Cache-Control"); got == "" {
		t.Error("Cache-Control is unset; a caching proxy turns a live stream into a stalled one")
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Errorf("X-Accel-Buffering = %q, want no", got)
	}

	// The FLV signature must arrive without waiting for another frame,
	// because the GOP cache primed the subscriber with a key frame.
	head := make([]byte, 3)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	if !bytes.Equal(head, []byte("FLV")) {
		t.Fatalf("stream head = %q, want FLV", head)
	}

	waitFor(t, "the subscriber to attach", func() bool { return f.pub.Info().Subscribers == 1 })

	// A client aborting mid-stream is the normal case; nothing may survive it.
	cancel()
	_ = resp.Body.Close()

	waitFor(t, "the subscriber to detach", func() bool { return f.pub.Info().Subscribers == 0 })
	settle()
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Errorf("goroutines = %d after an aborted request, want at most %d", after, before+2)
	}
}

func TestLiveFLVRefusesH265(t *testing.T) {
	t.Parallel()
	f := newFixture(t, au.CodecH265)

	resp := get(t, f, "/live/864000000000001/1.flv")
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415: FLV cannot carry H.265 and a 200 would be a black player", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !bytes.Contains(body, []byte("mp4")) {
		t.Errorf("error body %q does not point the caller at the fMP4 endpoint", body)
	}
	if got := f.pub.Info().Subscribers; got != 0 {
		t.Errorf("Subscribers = %d after a refused request, want 0", got)
	}
}

func TestLiveMP4CarriesH265(t *testing.T) {
	f := newFixture(t, au.CodecH265)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.server.URL+"/live/864000000000001/1.mp4", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "video/mp4" {
		t.Errorf("Content-Type = %q, want video/mp4", got)
	}

	waitFor(t, "the subscriber to attach", func() bool { return f.pub.Info().Subscribers == 1 })
	// Drive enough frames to force a segment boundary.
	for i := range 80 {
		f.publish(t, i%25 == 0)
	}

	head := make([]byte, 8)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	// The init segment leads with an ftyp box: size then the four-character
	// type. An hvc1 sample entry inside it is what makes H.265 viewable.
	if !bytes.Equal(head[4:8], []byte("ftyp")) {
		t.Fatalf("first box = %q, want ftyp", head[4:8])
	}

	cancel()
	_ = resp.Body.Close()
	waitFor(t, "the subscriber to detach", func() bool { return f.pub.Info().Subscribers == 0 })
}

// TestLiveBeforeTheFirstFrameHonoursTheDeclaredCodec is the delivery half of
// the H.265 defect.
//
// A viewer clicks the moment the console lists a device, which is routinely
// before the device's first key frame has been reassembled. The endpoint used
// to read the codec off the stream's frames, so in that window it saw
// "unknown" and treated it as H.264: the .flv route answered 200 with
// video/x-flv and then wrote nothing at all, because the muxer refuses every
// H.265 frame — a black player with a success status, which is precisely the
// failure internal/mux/flv exists to prevent — and the .mp4 route wrote an
// avc1 sample entry over HEVC samples, which fails to initialise in MSE.
func TestLiveBeforeTheFirstFrameHonoursTheDeclaredCodec(t *testing.T) {
	t.Parallel()

	h := hub.New(hub.Config{}, clock.NewFake(time.Unix(1700000000, 0)))
	// Declared H.265 and not one frame published: exactly the window above.
	pub, err := h.Publisher(context.Background(),
		hub.StreamKey{TerminalID: "864000000000001", Channel: 1},
		hub.WithVideoCodec(au.CodecH265))
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	srv := httptest.NewServer(httpd.New(h, httpd.Config{Version: "test"}, nil))
	t.Cleanup(func() {
		srv.Close()
		_ = h.Close()
	})
	f := &fixture{hub: h, pub: pub, server: srv, codec: au.CodecH265}

	resp := get(t, f, "/live/864000000000001/1.flv")
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d with a %d-byte body, want 415: an H.265 channel served as FLV is a 200 with nothing in it",
			resp.StatusCode, len(body))
	}
	if !bytes.Contains(body, []byte("mp4")) {
		t.Errorf("error body %q does not point the caller at the fMP4 endpoint", body)
	}

	// The listing must not offer an FLV player for it either.
	info := pub.Info()
	if info.Codec != au.CodecH265.String() || info.FLVCapable {
		t.Errorf("stream info = codec %q flv_capable %v, want h265/false before the first frame",
			info.Codec, info.FLVCapable)
	}
	if got := pub.Info().Subscribers; got != 0 {
		t.Errorf("Subscribers = %d after a refused request, want 0", got)
	}
}

// TestLiveMP4RefusesAStreamWithNoKnownCodec covers the other half: with no
// declaration and no frame there is nothing to write a sample entry from, and
// guessing H.264 produces a moov that describes a codec the samples may not be.
func TestLiveMP4RefusesAStreamWithNoKnownCodec(t *testing.T) {
	t.Parallel()

	h := hub.New(hub.Config{}, clock.NewFake(time.Unix(1700000000, 0)))
	pub, err := h.Publisher(context.Background(), hub.StreamKey{TerminalID: "864000000000001", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	srv := httptest.NewServer(httpd.New(h, httpd.Config{Version: "test"}, nil))
	t.Cleanup(func() {
		srv.Close()
		_ = h.Close()
	})

	resp := get(t, &fixture{hub: h, pub: pub, server: srv}, "/live/864000000000001/1.mp4")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415 for a stream with no known video codec", resp.StatusCode)
	}
	if got := pub.Info().Subscribers; got != 0 {
		t.Errorf("Subscribers = %d after a refused request, want 0", got)
	}
}

func TestStreamsEndpoint(t *testing.T) {
	t.Parallel()
	f := newFixture(t, au.CodecH264)

	resp := get(t, f, "/streams")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	var payload struct {
		Streams []hub.StreamInfo `json:"streams"`
		Count   int              `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if payload.Count != 1 || len(payload.Streams) != 1 {
		t.Fatalf("count = %d, streams = %d, want 1/1", payload.Count, len(payload.Streams))
	}
	s := payload.Streams[0]
	if s.TerminalID != "864000000000001" || s.Channel != 1 {
		t.Errorf("stream = %s/%d, want 864000000000001/1", s.TerminalID, s.Channel)
	}
	if !s.FLVCapable || s.Codec != au.CodecH264.String() {
		t.Errorf("codec = %q flv_capable = %v, want h264/true", s.Codec, s.FLVCapable)
	}
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	f := newFixture(t, au.CodecH264)

	resp := get(t, f, "/healthz")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var payload struct {
		Status  string `json:"status"`
		Version string `json:"version"`
		Streams int    `json:"streams"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if payload.Status != "ok" || payload.Version != "test" || payload.Streams != 1 {
		t.Errorf("healthz = %+v, want ok/test/1", payload)
	}
}

func TestLiveErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t, au.CodecH264)

	for _, tc := range []struct {
		name string
		path string
		want int
	}{
		{"unknown stream", "/live/999/1.flv", http.StatusNotFound},
		{"unknown channel", "/live/864000000000001/7.flv", http.StatusNotFound},
		{"no extension", "/live/864000000000001/1", http.StatusBadRequest},
		{"non-numeric channel", "/live/864000000000001/main.flv", http.StatusBadRequest},
		// 415, not 404: this route uses 404 for "that device is not currently
		// publishing", which is the fleet's normal resting state. A container
		// we do not speak must be distinguishable from an idle device.
		{"unknown container", "/live/864000000000001/1.mkv", http.StatusUnsupportedMediaType},
		{"empty extension", "/live/864000000000001/1.", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := get(t, f, tc.path)
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.want {
				t.Errorf("GET %s status = %d, want %d", tc.path, resp.StatusCode, tc.want)
			}
		})
	}
}

func TestSubscribeOnAClosedStreamIsGone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, au.CodecH264)

	// A recorder handler wrapping a stream that closes between lookup and
	// subscribe is exactly what a device disconnecting mid-request produces.
	srv := httptest.NewServer(httpd.New(closedStreams{f.pub.Stream()}, httpd.Config{}, nil))
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/live/x/1.flv", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("status = %d, want 410", resp.StatusCode)
	}
}

// closedStreams resolves every key to a stream that is already closed.
type closedStreams struct{ s hub.Stream }

func (c closedStreams) Stream(hub.StreamKey) (hub.Stream, bool) {
	return closedStream(c), true
}

func (c closedStreams) Streams() []hub.StreamInfo { return nil }

type closedStream struct{ s hub.Stream }

func (c closedStream) Info() hub.StreamInfo { return c.s.Info() }

func (c closedStream) Subscribe(context.Context, hub.Sink) (func(), error) {
	return nil, hub.ErrClosed
}

func get(t *testing.T, f *fixture, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.server.URL+path, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	return resp
}

func TestServeStartsAndShutsDown(t *testing.T) {
	t.Parallel()
	h := hub.New(hub.Config{}, nil)
	defer func() { _ = h.Close() }()
	srv := httpd.New(h, httpd.Config{}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, "127.0.0.1:0", time.Second) }()

	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve() did not return after its context was cancelled")
	}
}

func TestServeReportsListenFailure(t *testing.T) {
	t.Parallel()
	h := hub.New(hub.Config{}, nil)
	defer func() { _ = h.Close() }()
	srv := httpd.New(h, httpd.Config{}, nil)
	if err := srv.Serve(context.Background(), "127.0.0.1:-1", time.Second); err == nil {
		t.Fatal("Serve() on an invalid address returned nil")
	}
}

func settle() {
	for range 5 {
		runtime.Gosched()
		time.Sleep(2 * time.Millisecond)
	}
}

// TestCORSHeadersArePresent guards the header the console depends on.
//
// The gateway API sets these and the media server did not, so the console could
// reach the control plane but every video request failed in the browser before
// the media server saw it — which presents as a broken stream, not a missing
// header. The two servers are one product to the operator and must agree.
func TestCORSHeadersArePresent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, au.CodecH264)

	resp := get(t, f, "/streams")
	defer func() { _ = resp.Body.Close() }()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, "*")
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodOptions, f.server.URL+"/streams", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	pre, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer func() { _ = pre.Body.Close() }()

	if pre.StatusCode != http.StatusNoContent {
		t.Errorf("OPTIONS /streams = %d, want %d", pre.StatusCode, http.StatusNoContent)
	}
	// Preflight must not advertise a method the media plane does not serve:
	// nothing here is mutable over HTTP.
	if got := pre.Header.Get("Access-Control-Allow-Methods"); got != "GET, OPTIONS" {
		t.Errorf("Access-Control-Allow-Methods = %q", got)
	}
}
