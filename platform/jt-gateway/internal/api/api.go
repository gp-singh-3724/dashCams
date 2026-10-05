// Package api serves the gateway's operator surface: live session state,
// decoded events, and the protocol findings that drive device-profile work.
//
// Live data goes out over server-sent events rather than websockets. The
// console only ever consumes — it never pushes — and EventSource gives
// automatic reconnection with `Last-Event-ID` resume for free, survives
// corporate proxies that mangle websocket upgrades, and needs no framing
// protocol of its own. Websockets are reserved for the one case that genuinely
// needs binary and bidirectional traffic: the media plane's video transport.
//
// Everything here is read-only. Commands are dispatched through the command
// path, which carries the audit and confirmation semantics this package
// deliberately does not.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [Config].
const (
	// DefaultSubscriberQueue bounds how far a single console tab may fall
	// behind. Small on purpose: a browser that cannot keep up with a fleet's
	// event rate is not going to catch up, and buffering more only delays
	// discovering that while holding memory.
	DefaultSubscriberQueue = 256
	// DefaultFindingRing is how many recent findings are retained for the
	// console. Findings are also persisted downstream; this is the live view.
	DefaultFindingRing = 1000
	// DefaultKeepalive is the interval between SSE comment frames, which keep
	// intermediary proxies from closing an idle stream.
	DefaultKeepalive = 20 * time.Second
)

// Config configures a [Server].
type Config struct {
	Addr            string
	SubscriberQueue int
	FindingRing     int
	Keepalive       time.Duration
	Clock           clock.Clock
	Logger          *slog.Logger
	// Capture, when set, backs the packet inspector: the frame endpoints and
	// the live frame event. Nil disables all three, which is the default,
	// because retaining raw device traffic is a decision the process owner
	// makes rather than a side effect of running the API.
	Capture *capture.Recorder
	// Audit, when set, records credential disclosures in the tamper-evident
	// audit log. Nil falls back to a WARN log; see [Server.auditReveal].
	Audit AuditSink
	// Token, when set, is the bearer token every API request must present.
	// Empty disables authentication, which is correct only for a bring-up rig
	// on a trusted network.
	Token string
	// AllowCredentialReveal permits ?reveal=1 on the frame endpoints to return
	// a device's authentication code in the clear.
	//
	// False by default, and deliberately not togglable over HTTP. The code is
	// written to the device's flash once and replayed for the rest of its
	// service life with no remote way to reissue it, and this API has no
	// authentication of its own, so the default must be that reaching the port
	// is not enough to read it.
	AllowCredentialReveal bool
}

func (c Config) withDefaults() Config {
	if c.SubscriberQueue <= 0 {
		c.SubscriberQueue = DefaultSubscriberQueue
	}
	if c.FindingRing <= 0 {
		c.FindingRing = DefaultFindingRing
	}
	if c.Keepalive <= 0 {
		c.Keepalive = DefaultKeepalive
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// Stats is cumulative API activity.
type Stats struct {
	Subscribers     atomic.Int64
	EventsPublished atomic.Int64
	EventsDropped   atomic.Int64
	FindingsSeen    atomic.Int64
}

// FindingRecord is a finding with the context needed to act on it.
type FindingRecord struct {
	At        time.Time `json:"at"`
	DeviceID  string    `json:"device_id,omitempty"`
	SessionID string    `json:"session_id"`
	Kind      string    `json:"kind"`
	Key       string    `json:"key"`
	Detail    string    `json:"detail"`
	Offset    int       `json:"offset"`
	// Count is how many times this key has been seen. A finding seen once is a
	// curiosity; the same key seen ten thousand times is a device-profile gap.
	Count int `json:"count"`
}

// Server is the operator HTTP surface.
//
// It implements the gateway's event and finding sinks, so wiring it in is what
// makes the console live rather than polling.
type Server struct {
	cfg   Config
	reg   *session.Registry
	stats Stats

	mu          sync.RWMutex
	subscribers map[int64]chan canonical.Event
	nextSubID   atomic.Int64

	findMu    sync.Mutex
	findings  []FindingRecord
	findCount map[string]int

	// gatewayStats is an optional callback exposing transport and handler
	// counters, so the API does not need to import either.
	gatewayStats func() map[string]int64
	readiness    func(context.Context) []Unready
}

// NewServer returns an API server bound to a session registry.
func NewServer(cfg Config, reg *session.Registry) *Server {
	c := cfg.withDefaults()
	return &Server{
		cfg:         c,
		reg:         reg,
		subscribers: make(map[int64]chan canonical.Event),
		findings:    make([]FindingRecord, 0, c.FindingRing),
		findCount:   make(map[string]int),
	}
}

// SetReadiness supplies the check that decides whether this node should be
// receiving device connections.
//
// It is separate from liveness on purpose. /healthz answers "is this process
// running", which stays true while the database is unreachable, the bus is
// down and the archive is failing — so a load balancer using it keeps sending
// devices to a node that cannot record anything they say. Readiness is what a
// target group should test.
func (s *Server) SetReadiness(fn func(context.Context) []Unready) { s.readiness = fn }

// statusKey is the field every health and readiness response leads with, so an
// operator or a probe reads one shape regardless of which endpoint answered.
const statusKey = "status"

// Unready names one dependency that is not currently usable, and why.
type Unready struct {
	// Component is the dependency, for example "database" or "bus".
	Component string `json:"component"`
	// Detail says what is wrong in terms an operator can act on.
	Detail string `json:"detail"`
}

// SetStatsSource supplies a callback for gateway counters.
func (s *Server) SetStatsSource(fn func() map[string]int64) { s.gatewayStats = fn }

// Stats returns live counters.
func (s *Server) Stats() *Stats { return &s.stats }

// Publish implements the gateway's event sink.
//
// It never blocks the caller. The caller is a device connection goroutine, and
// stalling it because a console tab is slow would let one browser throttle a
// fleet — so a saturated subscriber loses events and the loss is counted.
func (s *Server) Publish(_ context.Context, ev canonical.Event) error {
	s.stats.EventsPublished.Add(1)

	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ch := range s.subscribers {
		select {
		case ch <- ev:
		default:
			s.stats.EventsDropped.Add(1)
		}
	}
	return nil
}

// Record implements the gateway's finding sink.
func (s *Server) Record(_ context.Context, deviceID, sessionID string, f protocol.Finding) {
	s.stats.FindingsSeen.Add(1)

	s.findMu.Lock()
	defer s.findMu.Unlock()

	s.findCount[f.Key]++
	rec := FindingRecord{
		At:        s.cfg.Clock.Now().UTC(),
		DeviceID:  deviceID,
		SessionID: sessionID,
		Kind:      findingKindName(f.Kind),
		Key:       f.Key,
		Detail:    f.Detail,
		Offset:    f.Offset,
		Count:     s.findCount[f.Key],
	}

	// A bounded ring: the live view is the most recent window, and durable
	// history belongs downstream rather than in the gateway's memory.
	if len(s.findings) >= s.cfg.FindingRing {
		copy(s.findings, s.findings[1:])
		s.findings[len(s.findings)-1] = rec
		return
	}
	s.findings = append(s.findings, rec)
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	mux.HandleFunc("GET /api/v1/devices", s.handleDevices)
	mux.HandleFunc("GET /api/v1/devices/{imei}", s.handleDevice)
	mux.HandleFunc("GET /api/v1/devices/{imei}/frames", s.handleFrames)
	mux.HandleFunc("POST /api/v1/devices/{imei}/capture", s.handleCaptureToggle)
	mux.HandleFunc("GET /api/v1/findings", s.handleFindings)
	mux.HandleFunc("GET /api/v1/stream", s.handleStream)
	// Order matters: CORS is outermost so a browser preflight is answered
	// before authentication rejects it. A preflight carries no Authorization
	// header by definition, so authenticating it would make every
	// cross-origin call fail with an opaque CORS error rather than a 401.
	return corsForConsole(s.requireToken(mux))
}

// requireToken gates the API behind a bearer token when one is configured.
//
// The surface this protects is not device-facing, but it lists devices,
// toggles frame capture on a live fleet, and can disclose a device's permanent
// authentication code. None of that should be available to anything that
// merely reaches the port.
//
// Off when no token is set, because the bring-up rig has no secret to share and
// requiring one would make the first-run experience a configuration puzzle. The
// deployment sets one; see the gateway's -api-token flag.
func (s *Server) requireToken(next http.Handler) http.Handler {
	want := s.cfg.Token
	if want == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Health is exempt so a load balancer probe does not need the secret,
		// and because it discloses nothing beyond liveness.
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if !tokenMatches(want, presentedToken(r)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gateway"`)
			writeError(r.Context(), w, http.StatusUnauthorized, "missing or invalid bearer token", s.cfg.Logger)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// presentedToken returns the credential the caller offered.
//
// The Authorization header is the only accepted form everywhere except the
// event stream. That exception exists because the browser EventSource API
// cannot set request headers at all, so an SSE subscription has no way to carry
// one — the choice is a query parameter or no live console.
//
// The cost is real and worth naming: a query string reaches access logs and
// browser history in a way a header does not. It is accepted here because the
// token is already compiled into the console's browser bundle and the whole
// surface is meant to sit inside the operator network, so this token is what
// keeps the API off an open port rather than a secret between two parties. A
// deployment that needs better should front this API with a proxy that
// authenticates, and leave this token unset.
func presentedToken(r *http.Request) string {
	if t := bearerToken(r); t != "" {
		return t
	}
	if r.URL.Path == streamPath {
		return r.URL.Query().Get("access_token")
	}
	return ""
}

// streamPath is the one route that may authenticate by query parameter.
const streamPath = "/api/v1/stream"

// bearerToken extracts the credential from an Authorization header.
func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return h[len(prefix):]
}

// tokenMatches compares in constant time, so the comparison does not leak the
// token's length or a matching prefix through timing.
func tokenMatches(want, got string) bool {
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// Serve runs the HTTP server until the context is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: an SSE stream is deliberately long-lived, and a
		// write deadline would sever it on a schedule.
		IdleTimeout: 120 * time.Second,
	}

	errc := make(chan error, 1)
	go func() {
		s.cfg.Logger.InfoContext(ctx, "api listening", slog.String("addr", s.cfg.Addr))
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("api: serve: %w", err)
	case <-ctx.Done():
		// Deliberately detached from ctx: ctx is already cancelled, so
		// deriving from it would make Shutdown return instantly and sever
		// in-flight SSE streams rather than draining them.
		//nolint:forbidigo // a cancelled parent cannot bound a graceful drain
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		//nolint:contextcheck // shutdownCtx is intentionally detached; see above
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("api: shutdown: %w", err)
		}
		return nil
	}
}

// deviceView is one live session as the console sees it.
type deviceView struct {
	DeviceID   string    `json:"device_id"`
	ClaimedID  string    `json:"claimed_id"`
	SessionID  string    `json:"session_id"`
	State      string    `json:"state"`
	Remote     string    `json:"remote"`
	ProfileID  string    `json:"profile_id,omitempty"`
	Variant    string    `json:"variant,omitempty"`
	OpenedAt   time.Time `json:"opened_at"`
	LastSeen   time.Time `json:"last_seen"`
	IdleSecond float64   `json:"idle_seconds"`
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.Clock.Now()
	out := make([]deviceView, 0, s.reg.Count())
	s.reg.Walk(func(sess *session.Session) bool {
		out = append(out, s.viewOf(sess, now))
		return true
	})
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{
		"count":   len(out),
		"devices": out,
	}, s.cfg.Logger)
}

func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request) {
	imei := r.PathValue("imei")
	id, err := canonical.ParseDeviceID(imei)
	if err != nil {
		writeError(r.Context(), w, http.StatusBadRequest, errDeviceIDNotIMEI, s.cfg.Logger)
		return
	}
	sess, ok := s.reg.Lookup(id)
	if !ok {
		writeError(r.Context(), w, http.StatusNotFound, "no live session for this device", s.cfg.Logger)
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, s.viewOf(sess, s.cfg.Clock.Now()), s.cfg.Logger)
}

func (s *Server) viewOf(sess *session.Session, now time.Time) deviceView {
	v := deviceView{
		DeviceID:   string(sess.DeviceID()),
		ClaimedID:  sess.ClaimedID(),
		SessionID:  sess.ID,
		State:      sess.State().String(),
		Remote:     sess.Remote.String(),
		OpenedAt:   sess.OpenedAt.UTC(),
		LastSeen:   sess.LastRX().UTC(),
		IdleSecond: now.Sub(sess.LastRX()).Seconds(),
	}
	if p := sess.Profile(); p != nil {
		v.ProfileID = p.ID
		v.Variant = p.Variant.String()
	}
	return v
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	s.findMu.Lock()
	out := make([]FindingRecord, len(s.findings))
	copy(out, s.findings)
	byKey := make(map[string]int, len(s.findCount))
	for k, v := range s.findCount {
		byKey[k] = v
	}
	s.findMu.Unlock()

	writeJSON(r.Context(), w, http.StatusOK, map[string]any{
		"recent": out,
		"by_key": byKey,
		"total":  s.stats.FindingsSeen.Load(),
	}, s.cfg.Logger)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	out := map[string]int64{
		"bound_devices":    s.reg.Count(),
		"takeovers":        s.reg.Evictions(),
		"subscribers":      s.stats.Subscribers.Load(),
		"events_published": s.stats.EventsPublished.Load(),
		"events_dropped":   s.stats.EventsDropped.Load(),
		"findings":         s.stats.FindingsSeen.Load(),
	}
	if s.gatewayStats != nil {
		for k, v := range s.gatewayStats() {
			out[k] = v
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, out, s.cfg.Logger)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Liveness only, deliberately: this answers "is the process running", which
	// is what a restart policy needs. It is exempt from authentication for the
	// same reason, and it must never gain a dependency check — a probe that
	// restarts the process because the database blinked turns a recoverable
	// outage into a fleet-wide reconnect storm. Readiness is /readyz.
	writeJSON(r.Context(), w, http.StatusOK, map[string]string{statusKey: "ok"}, s.cfg.Logger)
}

// handleReady reports whether this node can usefully serve devices.
//
// 503 takes the node out of the load balancer without killing it, so its
// existing device connections keep being served while new ones go elsewhere —
// which is the right behaviour for a dependency outage that will pass.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.readiness == nil {
		writeJSON(r.Context(), w, http.StatusOK,
			map[string]any{statusKey: "ok", "checked": false}, s.cfg.Logger)
		return
	}
	if problems := s.readiness(r.Context()); len(problems) > 0 {
		writeJSON(r.Context(), w, http.StatusServiceUnavailable,
			map[string]any{statusKey: "unready", "problems": problems}, s.cfg.Logger)
		return
	}
	writeJSON(r.Context(), w, http.StatusOK,
		map[string]any{statusKey: "ok", "checked": true}, s.cfg.Logger)
}

// handleStream is the live event feed.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	wanted := parseKinds(r.URL.Query().Get("kinds"))
	device := r.URL.Query().Get("device")

	id, ch := s.subscribe()
	defer s.unsubscribe(id)

	// Frames travel on their own channel rather than sharing the event queue,
	// so that a device under capture cannot flood a console tab's queue and
	// cost it the position and lifecycle events it actually watches. A nil
	// channel — capture not configured — blocks forever in the select below,
	// which is exactly the wanted behaviour.
	var frames <-chan capture.Frame
	if s.cfg.Capture != nil {
		fid, fch := s.cfg.Capture.Subscribe()
		defer s.cfg.Capture.Unsubscribe(fid)
		frames = fch
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // defeat nginx response buffering
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	keepalive := s.cfg.Clock.NewTicker(s.cfg.Keepalive)
	defer keepalive.Stop()

	var seq int64
	for {
		select {
		// Honouring the request context is what stops a goroutine leaking per
		// abandoned browser tab.
		case <-r.Context().Done():
			return
		case <-keepalive.C():
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case fr := <-frames:
			if !frameMatches(fr, wanted, device) {
				continue
			}
			// Always masked, whatever the request asked for. A live feed into a
			// browser is the screenshot risk the masking exists for, and there
			// is no per-frame consent to disclose on a stream that was opened
			// once and runs for hours; the frame endpoint is where a deliberate,
			// audited reveal happens.
			payload, err := json.Marshal(fr.Render(false))
			if err != nil {
				continue
			}
			seq++
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n",
				seq, eventNameFrame, payload); err != nil {
				return
			}
			flusher.Flush()
		case ev := <-ch:
			if !matches(ev, wanted, device) {
				continue
			}
			payload, err := json.Marshal(toWire(ev))
			if err != nil {
				continue
			}
			seq++
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n",
				seq, ev.Kind.String(), payload); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) subscribe() (id int64, events chan canonical.Event) {
	id = s.nextSubID.Add(1)
	events = make(chan canonical.Event, s.cfg.SubscriberQueue)

	s.mu.Lock()
	s.subscribers[id] = events
	s.mu.Unlock()

	s.stats.Subscribers.Add(1)
	return id, events
}

func (s *Server) unsubscribe(id int64) {
	s.mu.Lock()
	delete(s.subscribers, id)
	s.mu.Unlock()
	s.stats.Subscribers.Add(-1)
}

// wireEvent is the JSON shape the console consumes. It is deliberately flat and
// stable: the console is a debugging surface and its payloads end up pasted
// into vendor conversations.
type wireEvent struct {
	Kind       string   `json:"kind"`
	DeviceID   string   `json:"device_id"`
	TenantID   string   `json:"tenant_id,omitempty"`
	ProfileID  string   `json:"profile_id,omitempty"`
	OccurredAt string   `json:"occurred_at,omitempty"`
	ReceivedAt string   `json:"received_at"`
	ClockSkew  float64  `json:"clock_skew_seconds"`
	Sequence   uint16   `json:"sequence"`
	Latitude   *float64 `json:"lat,omitempty"`
	Longitude  *float64 `json:"lon,omitempty"`
	SpeedKPH   *float64 `json:"speed_kph,omitempty"`
	Heading    *uint16  `json:"heading,omitempty"`
	Fixed      *bool    `json:"fixed,omitempty"`
	Alarms     []string `json:"alarms,omitempty"`
	Transition string   `json:"transition,omitempty"`
	Unknown    int      `json:"unknown_tlvs,omitempty"`
}

func toWire(ev canonical.Event) wireEvent {
	w := wireEvent{
		Kind:       ev.Kind.String(),
		DeviceID:   string(ev.DeviceID),
		TenantID:   string(ev.TenantID),
		ProfileID:  ev.ProfileID,
		ReceivedAt: ev.ReceivedAt.UTC().Format(time.RFC3339Nano),
		ClockSkew:  ev.ClockSkew.Seconds(),
		Sequence:   ev.Sequence,
	}
	if !ev.OccurredAt.IsZero() {
		w.OccurredAt = ev.OccurredAt.UTC().Format(time.RFC3339Nano)
	}
	if p := ev.Position; p != nil {
		lat, lon, spd, hdg, fix := p.Latitude, p.Longitude, p.SpeedKPH, p.HeadingDeg, p.Fixed
		w.Latitude, w.Longitude, w.SpeedKPH, w.Heading, w.Fixed = &lat, &lon, &spd, &hdg, &fix
		w.Unknown = len(p.Unknown)
	}
	for _, a := range ev.Alarms {
		w.Alarms = append(w.Alarms, a.Kind.String())
	}
	if l := ev.Lifecycle; l != nil {
		w.Transition = l.Transition.String()
	}
	return w
}

// parseKinds splits a comma-separated kind filter. An empty filter means all.
func parseKinds(s string) map[string]bool {
	if s == "" {
		return nil
	}
	out := make(map[string]bool)
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out[s[start:i]] = true
			}
			start = i + 1
		}
	}
	return out
}

// frameMatches applies the stream's filters to a captured frame. The frame
// event answers to the kind name "frame", so a console that wants only the
// packet inspector's feed subscribes with kinds=frame and receives no events.
//
// The device filter matches three ways on purpose. A frame is keyed by the
// authenticated IMEI once there is one, by the identifier its header claims
// before that, and by its session when the frame did not decode far enough to
// name anything. Matching the session identifier too is what keeps a device's
// undecodable frames on the stream: those frames have no identity by
// definition, and dropping them would remove the single most useful thing the
// inspector shows.
func frameMatches(f capture.Frame, kinds map[string]bool, device string) bool {
	if device != "" && !frameNames(f, device) {
		return false
	}
	return len(kinds) == 0 || kinds[eventNameFrame]
}

// frameNames reports whether a filter value identifies this frame.
func frameNames(f capture.Frame, device string) bool {
	switch device {
	case f.DeviceKey, f.SessionID:
		return true
	}
	// A header carries the identifier zero padded into a BCD field, so
	// 000861234567890123 and 861234567890123 are the same device.
	return f.TerminalID != "" && strings.TrimLeft(f.TerminalID, "0") == strings.TrimLeft(device, "0")
}

func matches(ev canonical.Event, kinds map[string]bool, device string) bool {
	if device != "" && string(ev.DeviceID) != device {
		return false
	}
	return len(kinds) == 0 || kinds[ev.Kind.String()]
}

// errDeviceIDNotIMEI is the one error message every device-scoped route shares.
const errDeviceIDNotIMEI = "device id must be a 15-digit IMEI"

// writeError renders a failure in the single shape the console parses, so that
// no route invents a second one.
func writeError(ctx context.Context, w http.ResponseWriter, status int, msg string, log *slog.Logger) {
	writeJSON(ctx, w, status, map[string]string{"error": msg}, log)
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any, log *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.WarnContext(ctx, "write response", slog.String("error", err.Error()))
	}
}

// corsForConsole permits the Next.js dev server to call the API cross-origin.
//
// It is permissive because this surface is read-only and, per the program plan,
// runs inside a private network alongside the devices. Exposing it publicly
// would require real origin restriction and authentication first.
func corsForConsole(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		// POST is permitted for exactly one route, the per-device capture
		// toggle. Everything else here remains read-only.
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// nameUnspecified is the rendered form of an enum value with no defined name.
const nameUnspecified = "unspecified"

func findingKindName(k protocol.FindingKind) string {
	switch k {
	case protocol.FindingKindUnknownMessage:
		return "unknown_message"
	case protocol.FindingKindUnknownTLV:
		return "unknown_tlv"
	case protocol.FindingKindUnmappedAlarm:
		return "unmapped_alarm"
	case protocol.FindingKindAmbiguousDialect:
		return "ambiguous_dialect"
	case protocol.FindingKindChecksumMismatch:
		return "checksum_mismatch"
	case protocol.FindingKindMalformedBody:
		return "malformed_body"
	case protocol.FindingKindQuirkObserved:
		return "quirk_observed"
	case protocol.FindingKindUnspecified:
		return nameUnspecified
	default:
		return nameUnspecified
	}
}
