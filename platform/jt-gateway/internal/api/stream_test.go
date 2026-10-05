package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// streamWriter is a response writer safe to read from the test goroutine while
// the handler writes from its own. httptest.ResponseRecorder is not, and a
// server-sent event stream is by definition still being written when it is
// inspected.
type streamWriter struct {
	mu      sync.Mutex
	hdr     http.Header
	buf     strings.Builder
	status  int
	flushed bool
}

func newStreamWriter() *streamWriter {
	return &streamWriter{hdr: make(http.Header)}
}

func (s *streamWriter) Header() http.Header { return s.hdr }

func (s *streamWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(b)
}

func (s *streamWriter) WriteHeader(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func (s *streamWriter) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushed = true
}

func (s *streamWriter) body() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *streamWriter) started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status != 0
}

// waitFor polls until cond holds, failing the test rather than hanging forever.
// Polling rather than sleeping a fixed interval keeps the test fast and stops it
// being the flaky one that gets deleted.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// runStream starts the SSE handler and returns its writer plus a stop function.
func runStream(t *testing.T, h http.Handler, target string) (w *streamWriter, stop func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	w = newStreamWriter()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, req)
	}()

	// The handler subscribes before it writes its response header, so a written
	// header proves the subscription is in place and no frame can be missed.
	waitFor(t, "the stream to start", w.started)

	stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return w, stop
}

// TestCapturedFrameReachesTheStream is the live half of the packet inspector:
// the same per-frame object the frame endpoint serves, delivered as an SSE
// event named "frame".
func TestCapturedFrameReachesTheStream(t *testing.T) {
	t.Parallel()

	rec := newRecorderWithAuthFrame(t)
	w, _ := runStream(t, newServer(t, rec, nil), "/api/v1/stream")

	b := rec.Begin(testIMEI, "s1", capture.DirectionIn)
	if b == nil {
		t.Fatal("Begin returned nil for an enabled device")
	}
	b.SetWire([]byte{0x01, 0x02})
	b.SetHeader(0x0002, 4, "00000861234567890123", 2019, 2)
	b.Commit()

	waitFor(t, "the frame event", func() bool { return strings.Contains(w.body(), "event: frame") })

	body := w.body()
	if !strings.Contains(body, `"msgName":"heartbeat"`) {
		t.Errorf("the event does not carry the rendered frame: %s", body)
	}
	if !strings.Contains(body, `"deviceId":"`+testIMEI+`"`) {
		t.Errorf("the event does not name its device: %s", body)
	}
	if !strings.Contains(body, "id: ") {
		t.Errorf("the event has no id, so a reconnect cannot resume: %s", body)
	}
}

// TestStreamMasksCredentials pins that the live feed is never the unmasked one.
// A stream is opened once and runs for hours, so there is no request in which
// someone could have consented to disclosure.
func TestStreamMasksCredentials(t *testing.T) {
	t.Parallel()

	rec := capture.NewRecorder(capture.Config{Clock: clock.NewFake(testStart())})
	rec.SetDeviceEnabled(testIMEI, true)

	// reveal=1 on the stream must not be honoured either.
	w, _ := runStream(t, newServer(t, rec, nil), "/api/v1/stream?reveal=1")

	b := rec.Begin(testIMEI, "s1", capture.DirectionIn)
	b.SetWire([]byte{0xAA, 0xBB, 'S', 'E', 'C', 'R', 'E', 'T'})
	b.SetHeader(0x0102, 7, "00000861234567890123", 2019, 2)
	*b.Trace() = append(*b.Trace(), traceAuthField())
	b.Commit()

	waitFor(t, "the frame event", func() bool { return strings.Contains(w.body(), "event: frame") })

	if strings.Contains(w.body(), secretHex) {
		t.Errorf("the live stream disclosed a credential: %s", w.body())
	}
	if !strings.Contains(w.body(), capture.MaskedValue) {
		t.Errorf("the streamed frame is not marked as masked: %s", w.body())
	}
}

// TestStreamKindFilterSelectsFrames covers the console subscribing to the packet
// inspector's feed alone.
func TestStreamKindFilterSelectsFrames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		query string
		want  bool
	}{
		{name: "no filter", query: "", want: true},
		{name: "frames only", query: "?kinds=frame", want: true},
		{name: "events only", query: "?kinds=position"},
		{name: "matching device", query: "?device=" + testIMEI, want: true},
		{name: "matching session", query: "?device=s1", want: true},
		{name: "other device", query: "?device=999999999999999"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := newRecorderWithAuthFrame(t)
			w, _ := runStream(t, newServer(t, rec, nil), "/api/v1/stream"+tc.query)

			b := rec.Begin(testIMEI, "s1", capture.DirectionIn)
			b.SetWire([]byte{0x01})
			b.SetHeader(0x0002, 1, "", 2019, 1)
			b.Commit()

			if tc.want {
				waitFor(t, "the frame event", func() bool {
					return strings.Contains(w.body(), "event: frame")
				})
				return
			}
			// Nothing to wait for, so give the handler a moment to get it wrong.
			time.Sleep(20 * time.Millisecond)
			if strings.Contains(w.body(), "event: frame") {
				t.Errorf("a filtered-out frame reached the stream: %s", w.body())
			}
		})
	}
}

// TestStreamWithoutCaptureStillServesEvents pins that the packet inspector is
// optional: a gateway with no recorder still streams, it just never emits a
// frame event.
func TestStreamWithoutCaptureStillServesEvents(t *testing.T) {
	t.Parallel()

	w, stop := runStream(t, newServer(t, nil, nil), "/api/v1/stream")
	stop()

	if strings.Contains(w.body(), "event: frame") {
		t.Errorf("a gateway without capture emitted a frame event: %s", w.body())
	}
}
