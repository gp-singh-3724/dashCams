// Package httpd delivers live streams to clients over HTTP.
//
// Two live endpoints exist because one container cannot serve the fleet:
//
//   - .flv is HTTP-FLV for flv.js. It is the cheapest path to a picture — one
//     chunked response, about a second of latency, no manifest — but FLV
//     cannot represent H.265, so this endpoint refuses H.265 streams with a
//     clear error and points at the fMP4 endpoint instead. See
//     internal/mux/flv for why that matters on real hardware.
//   - .mp4 is fragmented MP4 over a chunked response, for Media Source
//     Extensions. It carries H.264 and H.265 alike and is the only endpoint
//     an H.265 channel can be viewed on.
//
// # Never leak a goroutine per aborted request
//
// A viewer aborting a request is the normal case, not the exceptional one:
// every page navigation does it. So every handler here is built around the
// request context. The subscription is cancelled on return, the cancel
// function blocks until the hub's subscriber goroutine has exited and the
// muxer has been closed, and the handler also wakes when the sink itself
// fails, which is what a client that stopped reading its socket looks like
// from inside the process. The result is that request lifetime, goroutine
// lifetime and subscription lifetime are the same interval, and a load
// generator that opens and aborts ten thousand requests leaves nothing behind.
//
// Responses are explicitly non-cacheable. A proxy that buffers or caches a
// live stream turns it into a stalled one, and this is a failure that only
// appears in production behind somebody else's CDN.
package httpd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mux/flv"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// Errors reported by the server.
var (
	// ErrBadPath indicates a request path that is not a live stream.
	ErrBadPath = errors.New("httpd: malformed stream path")
	// ErrNoFlusher indicates a response writer that cannot stream, which
	// makes live delivery impossible.
	ErrNoFlusher = errors.New("httpd: response writer cannot flush")
)

// Streams is the narrow view of the hub the HTTP layer needs. Keeping it an
// interface means the delivery tests drive a stub rather than a live hub, and
// the hub can grow without dragging the HTTP layer along.
type Streams interface {
	// Stream returns the live stream for key.
	Stream(key hub.StreamKey) (hub.Stream, bool)
	// Streams returns a snapshot of every live stream.
	Streams() []hub.StreamInfo
}

// Config tunes the server.
type Config struct {
	// FLV configures the HTTP-FLV muxer.
	FLV flv.Config
	// Segments configures the fMP4 muxer.
	Segments fmp4.SegmentConfig
	// Version is reported by /healthz.
	Version string
}

// Server routes live-delivery requests against a hub.
type Server struct {
	streams Streams
	cfg     Config
	log     *slog.Logger
	mux     *http.ServeMux
}

// New returns a Server serving streams.
func New(streams Streams, cfg Config, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{streams: streams, cfg: cfg, log: log, mux: http.NewServeMux()}
	s.routes()
	return s
}

// Handler returns the server's HTTP handler.
func (s *Server) Handler() http.Handler { return corsForConsole(s.mux) }

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.Handler().ServeHTTP(w, r) }

// corsForConsole permits the console to call the media server cross-origin.
//
// The gateway API already does this; without the same treatment here the
// console can reach the control plane but not the video, because the browser
// blocks the request before the media server ever sees it. That failure looks
// like a broken stream rather than a missing header, which is why it is worth
// stating: the two servers are one product to the operator and must agree.
//
// Permissive for the same reason the gateway is: this surface is read-only and
// runs inside a private network alongside the devices. Exposing it publicly
// requires real origin restriction and authentication first.
func corsForConsole(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		// GET only: nothing on the media plane is mutable over HTTP.
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	// The extension cannot be part of a wildcard pattern, so one route covers
	// both containers and the extension selects the muxer.
	s.mux.HandleFunc("GET /live/{terminal}/{file}", s.handleLive)
	s.mux.HandleFunc("GET /streams", s.handleStreams)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
}

// parseLive splits "{channel}.{ext}" into its parts.
func parseLive(terminal, file string) (hub.StreamKey, string, error) {
	if terminal == "" {
		return hub.StreamKey{}, "", fmt.Errorf("httpd: empty terminal: %w", ErrBadPath)
	}
	dot := strings.LastIndexByte(file, '.')
	if dot <= 0 || dot == len(file)-1 {
		return hub.StreamKey{}, "", fmt.Errorf("httpd: %q: %w", file, ErrBadPath)
	}
	ch, err := strconv.ParseUint(file[:dot], 10, 8)
	if err != nil {
		return hub.StreamKey{}, "", fmt.Errorf("httpd: channel %q: %w", file[:dot], ErrBadPath)
	}
	return hub.StreamKey{TerminalID: terminal, Channel: uint8(ch)}, strings.ToLower(file[dot+1:]), nil
}

func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	key, ext, err := parseLive(r.PathValue("terminal"), r.PathValue("file"))
	if err != nil {
		s.fail(r.Context(), w, http.StatusBadRequest, "bad request", err)
		return
	}

	stream, ok := s.streams.Stream(key)
	if !ok {
		s.fail(r.Context(), w, http.StatusNotFound, "stream not found",
			fmt.Errorf("httpd: %s: %w", key, hub.ErrStreamNotFound))
		return
	}
	info := stream.Info()

	flusher, ok := w.(http.Flusher)
	if !ok {
		s.fail(r.Context(), w, http.StatusInternalServerError, "cannot stream", ErrNoFlusher)
		return
	}
	fw := &flushWriter{w: w, f: flusher}

	var (
		sink        hub.Sink
		contentType string
	)
	switch ext {
	case "flv":
		// Refusing here rather than at the first frame is the whole point: an
		// H.265 channel served as FLV is a black player with a 200 OK, which
		// is indistinguishable from a broken pipeline.
		//
		// The test is FLVCapable rather than "is it H.265", because those are
		// not the same question. A stream whose codec is not yet known is not
		// H.265 and is not servable either, and answering it with a 200 and an
		// empty body produced exactly the failure this branch exists to
		// prevent. See [hub.StreamInfo.FLVCapable].
		if !info.FLVCapable {
			s.fail(r.Context(), w, http.StatusUnsupportedMediaType,
				"flv cannot carry this stream",
				fmt.Errorf("httpd: %s: codec %q: %w; request the .mp4 endpoint",
					key, info.Codec, flv.ErrCodecUnsupported))
			return
		}
		sink, contentType = flv.New(fw, s.cfg.FLV), "video/x-flv"
	case "mp4", "m4s":
		// No default to H.264. The muxer writes the sample entry from this
		// value, so guessing produces a response whose moov describes a codec
		// its samples are not — an avc1 track full of HEVC, which fails to
		// initialise in MSE and looks like a broken stream rather than a
		// wrongly chosen container.
		c := info.VideoCodec()
		if c == au.CodecUnknown {
			s.fail(r.Context(), w, http.StatusUnsupportedMediaType,
				"no video codec for this stream",
				fmt.Errorf("httpd: %s: codec %q: %w", key, info.Codec, fmp4.ErrCodecUnsupported))
			return
		}
		sink, contentType = fmp4.New(fw, c, s.cfg.Segments), "video/mp4"
	default:
		// 415 rather than 404, because 404 is already how this route says "that
		// device is not publishing" — by far its most common answer. A client
		// that only reads the status could not otherwise tell a device that is
		// simply idle from a request for a container we do not speak.
		s.fail(r.Context(), w, http.StatusUnsupportedMediaType, "unknown container",
			fmt.Errorf("httpd: extension %q: %w", ext, ErrBadPath))
		return
	}

	s.streamTo(r, w, stream, sink, contentType, key, ext)
}

// streamTo subscribes, writes until the client or the stream goes away, and
// unsubscribes. It is the only place in the package that owns a subscription.
func (s *Server) streamTo(
	r *http.Request,
	w http.ResponseWriter,
	stream hub.Stream,
	sink hub.Sink,
	contentType string,
	key hub.StreamKey,
	ext string,
) {
	ctx := r.Context()
	notify := newNotifySink(sink)

	cancel, err := stream.Subscribe(ctx, notify)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, hub.ErrClosed) {
			status = http.StatusGone
		}
		s.fail(ctx, w, status, "subscribe failed", err)
		return
	}
	// Blocks until the subscriber goroutine has exited and the muxer is
	// closed, so returning from this handler cannot leave anything running.
	defer cancel()

	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-cache, no-store, must-revalidate, private")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	// Live media must not be buffered by an intermediary; nginx in particular
	// buffers proxied responses by default and turns a live stream into a
	// stalled one.
	h.Set("X-Accel-Buffering", "no")
	h.Set("Connection", "close")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// Only now may the muxer touch the response writer.
	notify.release()

	s.log.InfoContext(ctx, "viewer attached",
		slog.String("stream", key.String()),
		slog.String("container", ext),
		slog.String("remote_addr", r.RemoteAddr),
	)

	select {
	case <-ctx.Done():
	case <-notify.done:
	}

	s.log.InfoContext(ctx, "viewer detached",
		slog.String("stream", key.String()),
		slog.String("container", ext),
		slog.String("reason", notify.reason()),
	)
}

func (s *Server) handleStreams(w http.ResponseWriter, r *http.Request) {
	list := s.streams.Streams()
	if list == nil {
		list = []hub.StreamInfo{}
	}
	body, err := json.Marshal(struct {
		Streams []hub.StreamInfo `json:"streams"`
		Count   int              `json:"count"`
	}{Streams: list, Count: len(list)})
	if err != nil {
		s.fail(r.Context(), w, http.StatusInternalServerError, "encode failed", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(body); err != nil {
		s.log.DebugContext(r.Context(), "streams write failed", slog.String("error", err.Error()))
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	body, err := json.Marshal(struct {
		Status  string `json:"status"`
		Version string `json:"version"`
		Streams int    `json:"streams"`
	}{Status: "ok", Version: s.cfg.Version, Streams: len(s.streams.Streams())})
	if err != nil {
		s.fail(r.Context(), w, http.StatusInternalServerError, "encode failed", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(body); err != nil {
		s.log.DebugContext(r.Context(), "healthz write failed", slog.String("error", err.Error()))
	}
}

// fail writes a JSON problem body. The message is a constant and the detail
// travels as an attribute, so log aggregation groups by cause rather than by
// unique string.
func (s *Server) fail(ctx context.Context, w http.ResponseWriter, status int, msg string, err error) {
	s.log.WarnContext(ctx, "request rejected",
		slog.Int("status", status),
		slog.String("reason", msg),
		slog.String("error", err.Error()),
	)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body, mErr := json.Marshal(struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}{Error: msg, Detail: err.Error()})
	if mErr != nil {
		return
	}
	if _, wErr := w.Write(body); wErr != nil {
		s.log.DebugContext(ctx, "error body write failed", slog.String("error", wErr.Error()))
	}
}

// flushWriter pushes each muxer write out to the client immediately.
//
// Both muxers emit one whole tag or one whole segment per Write, so flushing
// per write never puts a partial container structure on the wire, and it is
// what keeps latency at one frame rather than one buffer.
type flushWriter struct {
	w io.Writer
	f http.Flusher
}

// Write implements [io.Writer].
func (fw *flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err != nil {
		return n, fmt.Errorf("httpd: response write: %w", err)
	}
	fw.f.Flush()
	return n, nil
}

// notifySink wraps a muxer so the handler learns when delivery ended.
//
// Without it the handler could only observe client-side cancellation, and a
// subscription killed by a write error — the common case for a client that
// vanished — would leave the handler parked until the TCP stack noticed.
// It also gates the first write until the handler has sent the response
// status and headers. Subscribing before the headers are written is what makes
// a joining viewer see the GOP cache immediately, but the muxer runs on the
// hub's goroutine while the handler runs on the server's, and both touch the
// same [http.ResponseWriter]; without this gate the two race.
type notifySink struct {
	inner hub.Sink
	ready chan struct{}
	done  chan struct{}

	readyOnce sync.Once
	doneOnce  sync.Once
	mu        sync.Mutex
	err       error
}

func newNotifySink(inner hub.Sink) *notifySink {
	return &notifySink{inner: inner, ready: make(chan struct{}), done: make(chan struct{})}
}

// release lets the muxer start writing, once the response headers are out.
func (n *notifySink) release() { n.readyOnce.Do(func() { close(n.ready) }) }

// WriteFrame implements [hub.Sink].
func (n *notifySink) WriteFrame(ctx context.Context, f *hub.Frame) error {
	select {
	case <-n.ready:
	case <-ctx.Done():
		return fmt.Errorf("httpd: awaiting response headers: %w", ctx.Err())
	}
	if err := n.inner.WriteFrame(ctx, f); err != nil {
		n.setErr(err)
		return fmt.Errorf("httpd: sink: %w", err)
	}
	return nil
}

// Close implements [hub.Sink].
func (n *notifySink) Close() error {
	err := n.inner.Close()
	n.finish()
	if err != nil {
		return fmt.Errorf("httpd: sink close: %w", err)
	}
	return nil
}

func (n *notifySink) setErr(err error) {
	n.mu.Lock()
	if n.err == nil {
		n.err = err
	}
	n.mu.Unlock()
}

func (n *notifySink) finish() { n.doneOnce.Do(func() { close(n.done) }) }

func (n *notifySink) reason() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.err != nil {
		return n.err.Error()
	}
	return "client disconnected"
}

// Serve runs an HTTP server on addr until ctx is cancelled, then shuts it down
// gracefully within grace.
func (s *Server) Serve(ctx context.Context, addr string, grace time.Duration) error {
	srv := &http.Server{
		Addr:    addr,
		Handler: s.Handler(),
		// No write timeout: a live stream is a response that never ends, and
		// any write deadline would cut every viewer off at that interval.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(_ net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("httpd: serve %s: %w", addr, err)
		}
		return nil
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("httpd: shutdown: %w", err)
	}
	return nil
}
