package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/api"
	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-gateway/internal/store"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-runtime/clock"
)

const (
	testIMEI     = "861234567890123"
	testTerminal = "00000861234567890123"
	framesPath   = "/api/v1/devices/" + testIMEI + "/frames"
	capturePath  = "/api/v1/devices/" + testIMEI + "/capture"
	secret       = "SECRET"
	secretHex    = "534543524554"
)

func testStart() time.Time { return time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC) }

// fakeAudit stands in for the store's hash-chained audit log.
type fakeAudit struct {
	mu      sync.Mutex
	entries []store.AuditEntry
	err     error
}

func (f *fakeAudit) AppendAudit(_ context.Context, e store.AuditEntry) (store.AuditRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return store.AuditRecord{}, f.err
	}
	f.entries = append(f.entries, e)
	return store.AuditRecord{Seq: int64(len(f.entries)), Action: e.Action}, nil
}

func (f *fakeAudit) snapshot() []store.AuditEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.AuditEntry(nil), f.entries...)
}

// newServer returns an API server, and the recorder behind it when one is
// wanted. A nil recorder is the default wiring: capture is opt in.
func newServer(t *testing.T, rec *capture.Recorder, audit api.AuditSink) http.Handler {
	t.Helper()
	srv := api.NewServer(api.Config{
		Clock:   clock.NewFake(testStart()),
		Logger:  slog.New(slog.DiscardHandler),
		Capture: rec,
		Audit:   audit,
		// Enabled here so the masking and audit behaviour below is exercised at
		// all. The shipped default is off; TestRevealIsRefusedUnlessEnabled
		// covers that.
		AllowCredentialReveal: true,
	}, session.NewRegistry())
	return srv.Handler()
}

// newRecorderWithAuthFrame returns a recorder holding one captured 0x0102 whose
// body is the credential "SECRET" after a two-byte stand-in header.
func newRecorderWithAuthFrame(t *testing.T) *capture.Recorder {
	t.Helper()

	rec := capture.NewRecorder(capture.Config{Clock: clock.NewFake(testStart())})
	rec.SetDeviceEnabled(testIMEI, true)

	b := rec.Begin(testIMEI, "s1", capture.DirectionIn)
	if b == nil {
		t.Fatal("Begin returned nil for an enabled device")
	}
	b.SetWire([]byte{0xAA, 0xBB, 'S', 'E', 'C', 'R', 'E', 'T'})
	b.SetHeader(0x0102, 7, testTerminal, 2019, 2)
	*b.Trace() = append(*b.Trace(), traceAuthField())
	b.Commit()
	return rec
}

// traceAuthField is the trace row a 0x0102 decode produces for the credential.
func traceAuthField() codec.TraceField {
	return codec.TraceField{
		Name: capture.FieldNameAuthCode, Offset: 0, Length: 6, Raw: secretHex, Value: secret,
	}
}

func do(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var payload io.Reader = http.NoBody
	if body != "" {
		payload = strings.NewReader(body)
	}
	r := httptest.NewRequestWithContext(t.Context(), method, target, payload)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	return got
}

func TestFramesRequestValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		target     string
		withRec    bool
		wantStatus int
	}{
		{
			name:       "not an imei",
			target:     "/api/v1/devices/123/frames",
			withRec:    true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "capture not configured",
			target:     framesPath,
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "limit is not a number",
			target:     framesPath + "?limit=lots",
			withRec:    true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "limit is zero",
			target:     framesPath + "?limit=0",
			withRec:    true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "limit is negative",
			target:     framesPath + "?limit=-3",
			withRec:    true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "limit above the cap is clamped, not refused",
			target:     framesPath + "?limit=999999",
			withRec:    true,
			wantStatus: http.StatusOK,
		},
		{
			name:       "no limit",
			target:     framesPath,
			withRec:    true,
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var rec *capture.Recorder
			if tc.withRec {
				rec = newRecorderWithAuthFrame(t)
			}
			w := do(t, newServer(t, rec, nil), http.MethodGet, tc.target, "")
			if w.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body)
			}
			if w.Code != http.StatusOK && !strings.Contains(w.Body.String(), `"error"`) {
				t.Errorf("failure response carries no error key: %s", w.Body)
			}
		})
	}
}

func TestFramesResponseShape(t *testing.T) {
	t.Parallel()

	w := do(t, newServer(t, newRecorderWithAuthFrame(t), nil), http.MethodGet, framesPath, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	got := decodeBody(t, w)

	for _, k := range []string{"frames", "dropped", "captured", "capture", "capture_global"} {
		if _, ok := got[k]; !ok {
			t.Errorf("response is missing key %q: %s", k, w.Body)
		}
	}
	if got["captured"] != float64(1) || got["dropped"] != float64(0) {
		t.Errorf("counters = %v/%v, want 1/0", got["captured"], got["dropped"])
	}
	// Capture state is reported back so the console's toggle can reflect the
	// gateway rather than the last thing one browser tab clicked.
	if got["capture"] != true || got["capture_global"] != false {
		t.Errorf("capture state = %v/%v, want true/false", got["capture"], got["capture_global"])
	}

	frames, ok := got["frames"].([]any)
	if !ok || len(frames) != 1 {
		t.Fatalf("frames = %v, want one", got["frames"])
	}
	frame, ok := frames[0].(map[string]any)
	if !ok {
		t.Fatalf("frame is not an object: %v", frames[0])
	}
	if frame["msgName"] != "authentication" || frame["direction"] != "in" {
		t.Errorf("frame = %v", frame)
	}
	if frame["sessionId"] != "s1" || frame["deviceId"] != testIMEI {
		t.Errorf("frame identity = %v/%v", frame["sessionId"], frame["deviceId"])
	}
}

// TestFramesAreMaskedByDefault is requirement four at the HTTP boundary: the
// credential must not leave the process unless it was asked for by name.
func TestFramesAreMaskedByDefault(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		query      string
		wantSecret bool
	}{
		{name: "default", query: ""},
		{name: "reveal absent", query: "?limit=10"},
		{name: "reveal zero", query: "?reveal=0"},
		{name: "reveal nonsense", query: "?reveal=yes-please"},
		{name: "reveal one", query: "?reveal=1", wantSecret: true},
		{name: "reveal true", query: "?reveal=true", wantSecret: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := do(t, newServer(t, newRecorderWithAuthFrame(t), nil), http.MethodGet, framesPath+tc.query, "")
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", w.Code, w.Body)
			}
			body := w.Body.String()
			if got := strings.Contains(body, secretHex); got != tc.wantSecret {
				t.Errorf("credential hex present = %v, want %v: %s", got, tc.wantSecret, body)
			}
			if got := strings.Contains(body, `"value":"`+secret+`"`); got != tc.wantSecret {
				t.Errorf("credential value present = %v, want %v", got, tc.wantSecret)
			}
			if !tc.wantSecret && !strings.Contains(body, capture.MaskedValue) {
				t.Errorf("masked response does not carry the mask marker: %s", body)
			}
		})
	}
}

func TestRevealIsAudited(t *testing.T) {
	t.Parallel()

	audit := &fakeAudit{}
	w := do(t, newServer(t, newRecorderWithAuthFrame(t), audit), http.MethodGet, framesPath+"?reveal=1", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}

	entries := audit.snapshot()
	if len(entries) != 1 {
		t.Fatalf("recorded %d audit entries, want 1", len(entries))
	}
	if entries[0].Action != "capture.reveal" || entries[0].Subject != testIMEI {
		t.Errorf("audit entry = %+v", entries[0])
	}
	if entries[0].Detail["remote_addr"] == nil {
		t.Errorf("audit detail lacks the caller: %+v", entries[0].Detail)
	}
}

// TestRevealIsRefusedWhenItCannotBeRecorded pins the fail-closed rule: an
// unrotatable credential is not disclosed unattributably.
func TestRevealIsRefusedWhenItCannotBeRecorded(t *testing.T) {
	t.Parallel()

	audit := &fakeAudit{err: errors.New("database is down")}
	w := do(t, newServer(t, newRecorderWithAuthFrame(t), audit), http.MethodGet, framesPath+"?reveal=1", "")

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
	if strings.Contains(w.Body.String(), secretHex) {
		t.Errorf("the refusal disclosed the credential anyway: %s", w.Body)
	}

	// The masked view still works, because it discloses nothing.
	ok := do(t, newServer(t, newRecorderWithAuthFrame(t), audit), http.MethodGet, framesPath, "")
	if ok.Code != http.StatusOK {
		t.Errorf("masked request status = %d, want 200", ok.Code)
	}
}

// TestRevealWithoutAStoreStillProceeds covers the bring-up rig: no database, so
// the disclosure is logged rather than chained, and the console still works.
func TestRevealWithoutAStoreStillProceeds(t *testing.T) {
	t.Parallel()

	w := do(t, newServer(t, newRecorderWithAuthFrame(t), nil), http.MethodGet, framesPath+"?reveal=1", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), secretHex) {
		t.Error("the revealed response does not contain the credential")
	}
}

func TestCaptureToggle(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		target     string
		body       string
		withRec    bool
		wantStatus int
		wantOn     bool
	}{
		{name: "enable", target: capturePath, body: `{"enabled":true}`, withRec: true, wantStatus: http.StatusOK, wantOn: true},
		{name: "disable", target: capturePath, body: `{"enabled":false}`, withRec: true, wantStatus: http.StatusOK},
		{name: "not an imei", target: "/api/v1/devices/nope/capture", body: `{"enabled":true}`, withRec: true, wantStatus: http.StatusBadRequest},
		{name: "capture not configured", target: capturePath, body: `{"enabled":true}`, wantStatus: http.StatusServiceUnavailable},
		{name: "not json", target: capturePath, body: `enabled`, withRec: true, wantStatus: http.StatusBadRequest},
		{name: "empty body", target: capturePath, body: "", withRec: true, wantStatus: http.StatusBadRequest},
		{name: "missing field", target: capturePath, body: `{}`, withRec: true, wantStatus: http.StatusBadRequest},
		{name: "wrong type", target: capturePath, body: `{"enabled":"yes"}`, withRec: true, wantStatus: http.StatusBadRequest},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var rec *capture.Recorder
			if tc.withRec {
				rec = capture.NewRecorder(capture.Config{Clock: clock.NewFake(testStart())})
			}
			w := do(t, newServer(t, rec, nil), http.MethodPost, tc.target, tc.body)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body)
			}
			if rec != nil && rec.DeviceEnabled(testIMEI) != tc.wantOn {
				t.Errorf("DeviceEnabled = %v, want %v", rec.DeviceEnabled(testIMEI), tc.wantOn)
			}
			if tc.wantStatus == http.StatusOK {
				got := decodeBody(t, w)
				if got["device_id"] != testIMEI || got["enabled"] != tc.wantOn {
					t.Errorf("response = %v", got)
				}
			}
		})
	}
}

// TestCaptureRouteAnswersPreflight covers the browser's first request: a
// cross-origin POST is preflighted, and a mux that only registers POST would
// answer the OPTIONS with 405 and the console would never send the real call.
func TestCaptureRouteAnswersPreflight(t *testing.T) {
	t.Parallel()

	h := newServer(t, capture.NewRecorder(capture.Config{Clock: clock.NewFake(testStart())}), nil)
	w := do(t, h, http.MethodOptions, capturePath, "")

	if w.Code != http.StatusNoContent {
		t.Errorf("preflight status = %d, want %d", w.Code, http.StatusNoContent)
	}
	if got := w.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, http.MethodPost) {
		t.Errorf("Access-Control-Allow-Methods = %q, want it to include POST", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q", got)
	}
}

func TestFramesForADeviceWithNoCapture(t *testing.T) {
	t.Parallel()

	rec := capture.NewRecorder(capture.Config{Clock: clock.NewFake(testStart())})
	w := do(t, newServer(t, rec, nil), http.MethodGet, framesPath, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	got := decodeBody(t, w)
	frames, ok := got["frames"].([]any)
	if !ok || len(frames) != 0 {
		t.Errorf("frames = %v, want an empty list rather than null", got["frames"])
	}
	if got["capture"] != false {
		t.Errorf("capture = %v, want false", got["capture"])
	}
}

// TestRevealIsRefusedUnlessEnabled pins the shipped default.
//
// The API has no authentication, so without this anything that can reach the
// port can read a device's authentication code. That code is written to flash
// once at registration and replayed for the rest of the device's service life
// with no remote way to reissue it, so disclosure is permanent. Masking and the
// audit trail are the right controls once an operator has decided they want
// disclosure; they are not a reason to offer it by default.
func TestRevealIsRefusedUnlessEnabled(t *testing.T) {
	t.Parallel()

	rec := newRecorderWithAuthFrame(t)
	srv := api.NewServer(api.Config{
		Clock:   clock.NewFake(testStart()),
		Logger:  slog.New(slog.DiscardHandler),
		Capture: rec,
	}, session.NewRegistry())

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/devices/"+testIMEI+"/frames?reveal=1", http.NoBody)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
	if !strings.Contains(w.Body.String(), "allow-credential-reveal") {
		t.Errorf("refusal does not name the flag that enables it: %s", w.Body.String())
	}

	// The masked view must still work, or refusing the reveal would take the
	// inspector down with it.
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/devices/"+testIMEI+"/frames", http.NoBody)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("masked view status = %d, want 200", w.Code)
	}
}
