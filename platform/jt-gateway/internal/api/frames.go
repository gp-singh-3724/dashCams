package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-gateway/internal/store"
	"github.com/dashcams/platform/jt-protocol/canonical"
)

// Frame endpoint limits.
const (
	// DefaultFrameLimit is how many frames a request returns when it does not
	// say.
	DefaultFrameLimit = 100
	// MaxFrameLimit caps a request. The per-device ring is the real ceiling —
	// asking for more than it holds simply returns what it holds — but an
	// unbounded limit would let one request allocate a slice sized by the query
	// string, and that is a denial of service with a very short curl command.
	MaxFrameLimit = 1000
	// maxCaptureBodyBytes bounds the capture toggle's request body. The body is
	// one boolean; anything larger is a mistake or an attack.
	maxCaptureBodyBytes = 4 << 10
)

// SSE event name and audit vocabulary for this file.
const (
	// eventNameFrame is the server-sent event name carrying a captured frame.
	// It doubles as the value the ?kinds= filter matches, so a console that
	// wants only the packet inspector's feed asks for kinds=frame.
	eventNameFrame = "frame"

	// auditActionReveal is the audit action recorded when a masked credential is
	// disclosed.
	auditActionReveal = "capture.reveal"
	// auditActorConsole attributes a reveal to the operator surface rather than
	// to a person, because this API has no authentication yet. That is itself
	// worth recording: when the console gains identities, this constant is the
	// one place that changes, and until then the audit row says honestly that
	// the platform cannot name who looked.
	auditActorConsole = "console"
)

// AuditSink records operator actions in the tamper-evident audit log.
//
// It is an interface, and satisfied as written by *store.Store, so that the API
// can record a credential disclosure when a store is wired in without
// depending on one being wired in: a bring-up rig has no database, and refusing
// to serve the console because of that would be absurd. When it is nil the
// disclosure is logged at WARN instead — see [Server.auditReveal].
type AuditSink interface {
	AppendAudit(ctx context.Context, e store.AuditEntry) (store.AuditRecord, error)
}

// deviceIDParam parses and validates the {imei} path segment, writing the error
// response itself when it is not one.
func (s *Server) deviceIDParam(w http.ResponseWriter, r *http.Request) (canonical.DeviceID, bool) {
	id, err := canonical.ParseDeviceID(r.PathValue("imei"))
	if err != nil {
		writeError(r.Context(), w, http.StatusBadRequest, errDeviceIDNotIMEI, s.cfg.Logger)
		return "", false
	}
	return id, true
}

// captureConfigured reports whether frame capture is wired in, writing the
// error response itself when it is not.
func (s *Server) captureConfigured(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Capture == nil {
		writeError(r.Context(), w, http.StatusServiceUnavailable,
			"frame capture is not configured on this gateway", s.cfg.Logger)
		return false
	}
	return true
}

// handleFrames serves the packet inspector's frame list.
//
// GET /api/v1/devices/{imei}/frames?limit=N&reveal=1
//
// Frames come back oldest first, limit selecting the most recent N. Alongside
// them the response reports "captured" and "dropped" for the device, and
// "capture"/"capture_global", which is how the console renders its toggle from
// server state rather than from what one browser tab last asked for.
//
// Every byte offset in the response — each fields[].offset and each
// findings[].offset — is measured in the UNESCAPED PAYLOAD, offset zero being
// the high byte of the message identifier, which is the convention
// codec.DecodeError and refdec.OracleField already document. The hex string is
// the escaped on-wire frame including both 0x7E delimiters, so it is the
// offsets and not the hex that the console indexes fields by. A negative
// finding offset means the finding could not be tied to a byte at all.
//
// The response is deliberately masked by default; see [Server.auditReveal] for
// what asking for the unmasked form costs.
func (s *Server) handleFrames(w http.ResponseWriter, r *http.Request) {
	id, ok := s.deviceIDParam(w, r)
	if !ok {
		return
	}
	if !s.captureConfigured(w, r) {
		return
	}
	limit, ok := s.frameLimit(w, r)
	if !ok {
		return
	}

	reveal := revealRequested(r)
	if reveal && !s.cfg.AllowCredentialReveal {
		// Off unless the operator turned it on. This API has no authentication,
		// so anything that can reach the port can otherwise read a credential
		// that is unrotatable for the life of the device. Masking and auditing
		// are the right controls once disclosure is wanted; they are not a
		// reason for a default deployment to offer it at all.
		writeError(r.Context(), w, http.StatusForbidden,
			"reveal disabled: start the gateway with -allow-credential-reveal to permit it", s.cfg.Logger)
		return
	}
	if reveal && !s.auditReveal(r, string(id)) {
		// Disclosure that cannot be recorded does not happen. The credential
		// this reveals is unrotatable, so an unattributable look at it is the
		// one outcome worth refusing the request over; the masked view above is
		// still available and answers most questions.
		writeError(r.Context(), w, http.StatusServiceUnavailable,
			"reveal refused: the disclosure could not be recorded", s.cfg.Logger)
		return
	}

	frames, counters := s.cfg.Capture.Frames(string(id), limit)
	out := make([]capture.FrameJSON, 0, len(frames))
	for _, f := range frames {
		out = append(out, f.Render(reveal))
	}

	writeJSON(r.Context(), w, http.StatusOK, map[string]any{
		"frames":   out,
		"dropped":  counters.Dropped,
		"captured": counters.Captured,
		// Capture state is reported back so the console's toggle reflects the
		// gateway rather than the last thing that tab clicked. Both flags are
		// needed to explain what is on screen: frames can accumulate with the
		// per-device toggle off, because global capture is on.
		"capture":        s.cfg.Capture.DeviceEnabled(string(id)),
		"capture_global": s.cfg.Capture.GlobalEnabled(),
	}, s.cfg.Logger)
}

// captureRequest is the body of the capture toggle.
//
// Enabled is a pointer so that a body which omits it is rejected rather than
// silently read as false. Switching capture off when the operator meant to
// switch it on is a debugging session that quietly records nothing.
type captureRequest struct {
	Enabled *bool `json:"enabled"`
}

// handleCaptureToggle switches frame capture on or off for one device.
//
// Capture is off by default and this is how it is turned on, per device. There
// is deliberately no endpoint for the global switch: retaining every frame of
// every device is a memory and privacy decision for whoever runs the process,
// not something a console button should do to a fleet.
func (s *Server) handleCaptureToggle(w http.ResponseWriter, r *http.Request) {
	id, ok := s.deviceIDParam(w, r)
	if !ok {
		return
	}
	if !s.captureConfigured(w, r) {
		return
	}

	var req captureRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCaptureBodyBytes)).Decode(&req); err != nil {
		writeError(r.Context(), w, http.StatusBadRequest,
			"body must be JSON of the form {\"enabled\": true}", s.cfg.Logger)
		return
	}
	if req.Enabled == nil {
		writeError(r.Context(), w, http.StatusBadRequest,
			"field \"enabled\" is required", s.cfg.Logger)
		return
	}

	s.cfg.Capture.SetDeviceEnabled(string(id), *req.Enabled)

	// Logged at INFO on both edges: switching capture on begins retaining raw
	// device traffic, and when someone later asks why frames for a device exist
	// at all, this line is the answer.
	s.cfg.Logger.InfoContext(r.Context(), "frame capture toggled",
		slog.String("device_id", string(id)),
		slog.Bool("enabled", *req.Enabled),
		slog.String("remote_addr", r.RemoteAddr))

	writeJSON(r.Context(), w, http.StatusOK, map[string]any{
		"device_id":      string(id),
		"enabled":        *req.Enabled,
		"capture_global": s.cfg.Capture.GlobalEnabled(),
	}, s.cfg.Logger)
}

// frameLimit parses ?limit=, writing the error response itself when it is not a
// usable number.
func (s *Server) frameLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return DefaultFrameLimit, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		writeError(r.Context(), w, http.StatusBadRequest,
			"limit must be a positive integer", s.cfg.Logger)
		return 0, false
	}
	if n > MaxFrameLimit {
		n = MaxFrameLimit
	}
	return n, true
}

// revealRequested reports whether the caller asked for sensitive values in the
// clear.
func revealRequested(r *http.Request) bool {
	switch r.URL.Query().Get("reveal") {
	case "1", "true":
		return true
	default:
		return false
	}
}

// auditReveal records a credential disclosure, and reports whether it was
// recorded.
//
// Why this exists at all: message 0x0102 carries the device's authentication
// code in cleartext, and that code is the single unrotatable credential for the
// life of the device — it registers once, stores the code in flash, and replays
// it forever. Rendering it into a browser page puts it in screenshots, browser
// history, screen shares and support tickets, and there is no rotation to
// recover from any of those. Masking it by default makes looking at it a
// deliberate act; recording the act is what makes it accountable.
//
// A gateway with no store still serves the console, so the fallback is a WARN
// line. That is weaker than the hash-chained log — it is not tamper evident —
// which is precisely why it is WARN and not INFO.
func (s *Server) auditReveal(r *http.Request, deviceID string) bool {
	ctx := r.Context()
	if s.cfg.Audit == nil {
		s.cfg.Logger.WarnContext(ctx, "device credential revealed in packet inspector",
			slog.String("device_id", deviceID),
			slog.String("actor", auditActorConsole),
			slog.String("remote_addr", r.RemoteAddr),
			slog.String("user_agent", r.UserAgent()))
		return true
	}

	if _, err := s.cfg.Audit.AppendAudit(ctx, store.AuditEntry{
		Actor:   auditActorConsole,
		Action:  auditActionReveal,
		Subject: deviceID,
		Detail: map[string]any{
			"remote_addr": r.RemoteAddr,
			"user_agent":  r.UserAgent(),
			"path":        r.URL.Path,
		},
	}); err != nil {
		s.cfg.Logger.ErrorContext(ctx, "audit append failed for credential reveal",
			slog.String("device_id", deviceID),
			slog.String("error", err.Error()))
		return false
	}
	return true
}
