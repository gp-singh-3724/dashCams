package api_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/api"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// otherIMEI is a second device, so that every filter and lookup test can prove
// it selected rather than merely returned something.
const otherIMEI = "861234567890999"

// deviceRemote is the address a bound session reports. Fixed so the rendered
// view is an exact assertion rather than a substring guess.
const deviceRemote = "10.20.30.40:5555"

// newAPI returns a server and the registry behind it. Tests populate the
// registry directly because the console's device views are a projection of live
// sessions: without that seam every route test would need a real TCP device.
func newAPI(t *testing.T, mutate func(*api.Config)) (*api.Server, *session.Registry) {
	t.Helper()

	cfg := api.Config{
		Clock:  clock.NewFake(testStart()),
		Logger: slog.New(slog.DiscardHandler),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	reg := session.NewRegistry()
	return api.NewServer(cfg, reg), reg
}

// bindDevice puts one authenticated session in the registry, opened 30 seconds
// before the fake clock's now so that idle_seconds is an exact number.
func bindDevice(t *testing.T, reg *session.Registry, imei, sessionID string, prof *profile.Compiled) *session.Session {
	t.Helper()

	s := session.New(sessionID, netip.MustParseAddrPort(deviceRemote),
		testStart().Add(-30*time.Second), session.Config{})
	t.Cleanup(s.Close)

	// The claimed identifier is the padded header form, which is what a device
	// actually asserts; the console must show both it and the authenticated one.
	s.SetClaimedID("00000" + imei)
	if prof != nil {
		s.BindProfile(prof)
	}
	s.MarkAuthenticated(canonical.DeviceID(imei))
	if _, err := reg.Bind(s); err != nil {
		t.Fatalf("bind %s: %v", imei, err)
	}
	return s
}

// testCompiledProfile is a compiled profile with only the fields the device view
// renders. It is built by hand rather than compiled from YAML because the view
// reads exactly two fields and nothing else here should be able to fail.
func testCompiledProfile() *profile.Compiled {
	return &profile.Compiled{ID: "vendor/front-rear", Version: 3, Variant: canonical.VariantFrontRear}
}

// TestHealthzAnswersWithoutAnyWiring pins the endpoint a load balancer polls. It
// must not depend on a store, a recorder or a bound device, because the whole
// point of the probe is to answer while everything else is still starting.
func TestHealthzAnswersWithoutAnyWiring(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	w := do(t, srv.Handler(), http.MethodGet, "/healthz", "")

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if got := decodeBody(t, w)["status"]; got != "ok" {
		t.Errorf("status field = %v, want \"ok\"", got)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
}

// TestDevicesListsEveryLiveSession is the console's fleet view. A device missing
// here is a device an operator believes is offline, so the count and the list
// must agree and every field the console renders must be populated.
func TestDevicesListsEveryLiveSession(t *testing.T) {
	t.Parallel()

	srv, reg := newAPI(t, nil)
	bindDevice(t, reg, testIMEI, "s1", testCompiledProfile())
	bindDevice(t, reg, otherIMEI, "s2", nil)

	w := do(t, srv.Handler(), http.MethodGet, "/api/v1/devices", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	body := decodeBody(t, w)
	if got := body["count"]; got != float64(2) {
		t.Errorf("count = %v, want 2", got)
	}

	devices, ok := body["devices"].([]any)
	if !ok || len(devices) != 2 {
		t.Fatalf("devices = %v, want two entries", body["devices"])
	}

	byID := make(map[string]map[string]any, len(devices))
	for _, d := range devices {
		v, isMap := d.(map[string]any)
		if !isMap {
			t.Fatalf("device entry is %T, want an object", d)
		}
		id, isStr := v["device_id"].(string)
		if !isStr {
			t.Fatalf("device_id is %T, want a string", v["device_id"])
		}
		byID[id] = v
	}

	profiled, found := byID[testIMEI]
	if !found {
		t.Fatalf("the profiled device is absent from %v", byID)
	}
	// Every one of these is something an operator acts on: the state tells them
	// whether the device is trusted, the profile tells them how its bytes are
	// being read, and the idle time is how a half-open socket is spotted.
	for field, want := range map[string]any{
		"claimed_id":   "00000" + testIMEI,
		"session_id":   "s1",
		"state":        "authenticated",
		"remote":       deviceRemote,
		"profile_id":   "vendor/front-rear",
		"variant":      canonical.VariantFrontRear.String(),
		"idle_seconds": float64(30),
	} {
		if got := profiled[field]; got != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}

	// A session with no profile bound must omit the profile fields rather than
	// render an empty string that looks like a profile named "".
	unprofiled := byID[otherIMEI]
	if _, present := unprofiled["profile_id"]; present {
		t.Errorf("an unprofiled session reported a profile: %v", unprofiled)
	}
}

// TestDevicesWithNoSessionsIsAnEmptyList pins that the fleet view answers with a
// list rather than JSON null. A null here makes the console's map iteration
// throw, which reads to an operator as the gateway being down.
func TestDevicesWithNoSessionsIsAnEmptyList(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	w := do(t, srv.Handler(), http.MethodGet, "/api/v1/devices", "")

	if got := w.Body.String(); !strings.Contains(got, `"devices":[]`) {
		t.Errorf("body = %s, want an empty array", got)
	}
}

// TestDeviceLookup covers the three answers the per-device route gives. The 400
// and 404 must stay distinct: "you asked for nonsense" and "that device is not
// connected" send an operator to completely different places.
func TestDeviceLookup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		imei     string
		wantCode int
		wantErr  string
	}{
		{name: "live device", imei: testIMEI, wantCode: http.StatusOK},
		{
			name:     "valid imei with no session",
			imei:     otherIMEI,
			wantCode: http.StatusNotFound,
			wantErr:  "no live session for this device",
		},
		{
			name:     "too short to be an imei",
			imei:     "12345",
			wantCode: http.StatusBadRequest,
			wantErr:  "device id must be a 15-digit IMEI",
		},
		{
			name:     "not digits",
			imei:     "abcdefghijklmno",
			wantCode: http.StatusBadRequest,
			wantErr:  "device id must be a 15-digit IMEI",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv, reg := newAPI(t, nil)
			bindDevice(t, reg, testIMEI, "s1", nil)

			w := do(t, srv.Handler(), http.MethodGet, "/api/v1/devices/"+tc.imei, "")
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.wantCode, w.Body)
			}

			body := decodeBody(t, w)
			if tc.wantErr != "" {
				if got := body["error"]; got != tc.wantErr {
					t.Errorf("error = %v, want %q", got, tc.wantErr)
				}
				return
			}
			if got := body["device_id"]; got != testIMEI {
				t.Errorf("device_id = %v, want %q", got, testIMEI)
			}
			if got := body["session_id"]; got != "s1" {
				t.Errorf("session_id = %v, want \"s1\"", got)
			}
		})
	}
}

// TestStatsMergesGatewayCounters pins the one page an operator looks at first.
// The registry counters and the transport/handler counters have to arrive
// together: two endpoints that disagree about how many devices are connected is
// worse than one endpoint that is merely incomplete.
func TestStatsMergesGatewayCounters(t *testing.T) {
	t.Parallel()

	srv, reg := newAPI(t, nil)
	bindDevice(t, reg, testIMEI, "s1", nil)

	// A takeover: the same device reconnecting evicts its previous session, and
	// the count of those is the signal that two devices share an identity.
	bindDevice(t, reg, testIMEI, "s2", nil)

	srv.Record(t.Context(), testIMEI, "s1", protocol.Finding{
		Kind: protocol.FindingKindUnknownTLV, Key: "tlv:0xE7", Detail: "4 bytes", Offset: -1,
	})
	if err := srv.Publish(t.Context(), canonical.Event{
		DeviceID: testIMEI, Kind: canonical.EventKindLifecycle,
		Lifecycle: &canonical.Lifecycle{Transition: canonical.LifecycleConnected},
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	srv.SetStatsSource(func() map[string]int64 {
		return map[string]int64{"frames_decoded": 42, "checksum_errors": 1}
	})

	w := do(t, srv.Handler(), http.MethodGet, "/api/v1/stats", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	body := decodeBody(t, w)
	for field, want := range map[string]any{
		"bound_devices":    float64(1),
		"takeovers":        float64(1),
		"subscribers":      float64(0),
		"events_published": float64(1),
		"events_dropped":   float64(0),
		"findings":         float64(1),
		"frames_decoded":   float64(42),
		"checksum_errors":  float64(1),
	} {
		if got := body[field]; got != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}
}

// TestStatsWithoutAStatsSource pins that the counters the API owns are served
// even before the gateway wires its own in. A nil callback dereferenced here
// would take down the whole operator surface on a bring-up rig.
func TestStatsWithoutAStatsSource(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	w := do(t, srv.Handler(), http.MethodGet, "/api/v1/stats", "")

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if _, ok := decodeBody(t, w)["bound_devices"]; !ok {
		t.Errorf("body = %s, want the registry counters", w.Body)
	}
}

// TestFindingRingIsBoundedAndKeepsTheNewest is the memory bound on the live
// finding view. A gateway watching a misprofiled fleet produces findings
// continuously and forever; an unbounded slice here is an out-of-memory kill on
// the process that device profiling depends on.
func TestFindingRingIsBoundedAndKeepsTheNewest(t *testing.T) {
	t.Parallel()

	const ring = 4
	srv, _ := newAPI(t, func(c *api.Config) { c.FindingRing = ring })

	// Twice the ring plus one, so the ring wraps more than once and the test
	// would fail on an off-by-one at either edge of the copy.
	const sent = ring*2 + 1
	for i := range sent {
		srv.Record(t.Context(), testIMEI, "s1", protocol.Finding{
			Kind:   protocol.FindingKindUnknownMessage,
			Key:    "msgid:0x0F01",
			Detail: detailFor(i),
			Offset: i,
		})
	}

	w := do(t, srv.Handler(), http.MethodGet, "/api/v1/findings", "")
	body := decodeBody(t, w)

	recent, ok := body["recent"].([]any)
	if !ok {
		t.Fatalf("recent = %v, want an array", body["recent"])
	}
	if len(recent) != ring {
		t.Fatalf("retained %d findings, want the ring size %d", len(recent), ring)
	}

	// Oldest first, and the window is the last `ring` findings recorded.
	for i, entry := range recent {
		rec, isMap := entry.(map[string]any)
		if !isMap {
			t.Fatalf("finding %d is %T, want an object", i, entry)
		}
		wantDetail := detailFor(sent - ring + i)
		if got := rec["detail"]; got != wantDetail {
			t.Errorf("finding %d detail = %v, want %v", i, got, wantDetail)
		}
	}

	// The per-key count keeps counting past the ring: a key seen far more times
	// than the ring holds is precisely the device-profile gap worth chasing, and
	// truncating the count with the ring would hide it.
	last, isMap := recent[len(recent)-1].(map[string]any)
	if !isMap {
		t.Fatalf("last finding is %T, want an object", recent[len(recent)-1])
	}
	if got := last["count"]; got != float64(sent) {
		t.Errorf("count = %v, want %d", got, sent)
	}

	byKey, ok := body["by_key"].(map[string]any)
	if !ok {
		t.Fatalf("by_key = %v, want an object", body["by_key"])
	}
	if got := byKey["msgid:0x0F01"]; got != float64(sent) {
		t.Errorf("by_key count = %v, want %d", got, sent)
	}
	if got := body["total"]; got != float64(sent) {
		t.Errorf("total = %v, want %d", got, sent)
	}
}

func detailFor(i int) string { return "finding-" + itoa(i) }

// itoa avoids strconv in an assertion helper so a formatting mistake cannot be
// mistaken for a ring-buffer mistake.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [8]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

// TestFindingRecordCarriesItsContext pins the fields that make a finding
// actionable. A finding without a device and a session is a line of text; with
// them it is a frame someone can go and look at in the inspector.
func TestFindingRecordCarriesItsContext(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	srv.Record(t.Context(), testIMEI, "s7", protocol.Finding{
		Kind:   protocol.FindingKindMalformedBody,
		Key:    "msgid:0x0200",
		Detail: "short read",
		Offset: 21,
	})

	body := decodeBody(t, do(t, srv.Handler(), http.MethodGet, "/api/v1/findings", ""))
	recent, ok := body["recent"].([]any)
	if !ok || len(recent) != 1 {
		t.Fatalf("recent = %v, want one finding", body["recent"])
	}
	rec, isMap := recent[0].(map[string]any)
	if !isMap {
		t.Fatalf("finding is %T, want an object", recent[0])
	}

	for field, want := range map[string]any{
		"device_id":  testIMEI,
		"session_id": "s7",
		"kind":       "malformed_body",
		"key":        "msgid:0x0200",
		"detail":     "short read",
		"offset":     float64(21),
		"count":      float64(1),
		// Stamped from the injected clock, not the wall clock: a finding whose
		// timestamp cannot be correlated with a capture is half useless.
		"at": testStart().Format(time.RFC3339Nano),
	} {
		if got := rec[field]; got != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}
}

// TestFindingKindNames pins the vocabulary the console filters on. These strings
// are a wire contract with the console and with the vendor reports pasted out of
// it, so a rename here is a breaking change and must fail loudly.
func TestFindingKindNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		kind protocol.FindingKind
		want string
	}{
		{kind: protocol.FindingKindUnknownMessage, want: "unknown_message"},
		{kind: protocol.FindingKindUnknownTLV, want: "unknown_tlv"},
		{kind: protocol.FindingKindUnmappedAlarm, want: "unmapped_alarm"},
		{kind: protocol.FindingKindAmbiguousDialect, want: "ambiguous_dialect"},
		{kind: protocol.FindingKindChecksumMismatch, want: "checksum_mismatch"},
		{kind: protocol.FindingKindMalformedBody, want: "malformed_body"},
		{kind: protocol.FindingKindQuirkObserved, want: "quirk_observed"},
		{kind: protocol.FindingKindUnspecified, want: "unspecified"},
		// A kind added upstream but not yet named here must render as
		// "unspecified" rather than crash the console with a missing value.
		{kind: protocol.FindingKind(200), want: "unspecified"},
	}

	for _, tc := range tests {
		t.Run(tc.want+"/"+itoa(int(tc.kind)), func(t *testing.T) {
			t.Parallel()

			srv, _ := newAPI(t, nil)
			srv.Record(t.Context(), "", "s1", protocol.Finding{Kind: tc.kind, Key: "k"})

			body := decodeBody(t, do(t, srv.Handler(), http.MethodGet, "/api/v1/findings", ""))
			recent, ok := body["recent"].([]any)
			if !ok || len(recent) != 1 {
				t.Fatalf("recent = %v, want one finding", body["recent"])
			}
			rec, isMap := recent[0].(map[string]any)
			if !isMap {
				t.Fatalf("finding is %T, want an object", recent[0])
			}
			if got := rec["kind"]; got != tc.want {
				t.Errorf("kind = %v, want %q", got, tc.want)
			}
			// An unauthenticated session has no device id, and the field must be
			// omitted rather than sent as an empty string the console would
			// render as a device named "".
			if _, present := rec["device_id"]; present {
				t.Errorf("device_id present for an unidentified session: %v", rec)
			}
		})
	}
}

// TestCORS covers the console being served from a different origin than the
// gateway, which is how it runs in development and behind a separate ingress in
// production. A preflight that is not answered makes every route unreachable
// from the browser while curl says everything is fine.
func TestCORS(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	h := srv.Handler()

	tests := []struct {
		name     string
		method   string
		target   string
		wantCode int
	}{
		{name: "preflight", method: http.MethodOptions, target: "/api/v1/stream", wantCode: http.StatusNoContent},
		{name: "get", method: http.MethodGet, target: "/healthz", wantCode: http.StatusOK},
		// A route that does not exist still answers with the headers, because
		// otherwise the browser reports a CORS failure and hides the 404.
		{name: "unknown route", method: http.MethodGet, target: "/api/v1/nope", wantCode: http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := do(t, h, tc.method, tc.target, "")
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
			}
			for header, want := range map[string]string{
				"Access-Control-Allow-Origin":  "*",
				"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
				"Access-Control-Allow-Headers": "Content-Type",
			} {
				if got := w.Header().Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
		})
	}
}

// TestPreflightDoesNotReachTheHandler pins that OPTIONS is terminated in the
// middleware. A preflight that fell through would be answered by the mux as a
// 405, and the browser would report the route as forbidden.
func TestPreflightDoesNotReachTheHandler(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	w := do(t, srv.Handler(), http.MethodOptions, "/api/v1/devices", "")

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNoContent)
	}
	if w.Body.Len() != 0 {
		t.Errorf("preflight returned a body: %s", w.Body)
	}
}

// TestZeroConfigIsUsable pins the defaults. A gateway started with nothing but a
// registry has to serve, because that is the shape every test rig and every
// first deployment starts in.
func TestZeroConfigIsUsable(t *testing.T) {
	t.Parallel()

	srv := api.NewServer(api.Config{
		// Negative values must fall back to the defaults rather than produce a
		// zero-capacity subscriber channel, which would drop every event.
		SubscriberQueue: -1,
		FindingRing:     -1,
		Keepalive:       -time.Second,
	}, session.NewRegistry())

	w := do(t, srv.Handler(), http.MethodGet, "/healthz", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	// The ring default has to be in force, not zero: a zero ring would discard
	// every finding the moment it was recorded.
	srv.Record(t.Context(), testIMEI, "s1", protocol.Finding{Key: "k"})
	body := decodeBody(t, do(t, srv.Handler(), http.MethodGet, "/api/v1/findings", ""))
	if recent, ok := body["recent"].([]any); !ok || len(recent) != 1 {
		t.Errorf("recent = %v, want the recorded finding", body["recent"])
	}
}

// failingWriter is a ResponseWriter whose body writes fail, standing in for a
// console that closed its tab mid-response.
type failingWriter struct {
	hdr    http.Header
	status int
}

func (f *failingWriter) Header() http.Header {
	if f.hdr == nil {
		f.hdr = make(http.Header)
	}
	return f.hdr
}
func (f *failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }
func (f *failingWriter) WriteHeader(status int)    { f.status = status }

// TestResponseWriteFailureIsNotFatal pins that a client vanishing mid-response
// is logged and shrugged off. A panic here would be a console tab closing at the
// wrong moment taking the gateway's whole HTTP surface with it.
func TestResponseWriteFailureIsNotFatal(t *testing.T) {
	t.Parallel()

	srv, _ := newAPI(t, nil)
	w := &failingWriter{}
	srv.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", http.NoBody))

	if w.status != http.StatusOK {
		t.Errorf("status = %d, want %d written before the failure", w.status, http.StatusOK)
	}
}

// TestServe covers the two ways the listener ends.
func TestServe(t *testing.T) {
	t.Parallel()

	t.Run("cancellation drains rather than errors", func(t *testing.T) {
		t.Parallel()

		srv, _ := newAPI(t, func(c *api.Config) { c.Addr = "127.0.0.1:0" })

		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() { errc <- srv.Serve(ctx) }()
		cancel()

		// A graceful shutdown must report success. Reporting the shutdown as a
		// failure would make every clean gateway restart look like a crash in
		// whatever supervises it.
		if err := recvWithin(t, errc, "Serve to return"); err != nil {
			t.Errorf("Serve after cancellation = %v, want nil", err)
		}
	})

	t.Run("an unusable address is reported", func(t *testing.T) {
		t.Parallel()

		// A port outside the 16-bit range: the failure has to surface rather
		// than leave the process running with no operator surface at all.
		srv, _ := newAPI(t, func(c *api.Config) { c.Addr = "127.0.0.1:99999" })

		errc := make(chan error, 1)
		go func() { errc <- srv.Serve(t.Context()) }()

		err := recvWithin(t, errc, "Serve to fail")
		if err == nil {
			t.Fatal("Serve on an unusable address returned nil")
		}
		if !strings.Contains(err.Error(), "api: serve") {
			t.Errorf("error = %v, want it to name the API listener", err)
		}
	})
}

// TestBearerTokenGatesTheAPI covers the authentication added because this
// surface grew teeth: it lists a fleet, toggles capture on live devices, and can
// disclose a device's permanent authentication code.
func TestBearerTokenGatesTheAPI(t *testing.T) {
	t.Parallel()

	const token = "s3cret-operator-token"
	srv := api.NewServer(api.Config{
		Clock:  clock.NewFake(testStart()),
		Logger: slog.New(slog.DiscardHandler),
		Token:  token,
	}, session.NewRegistry())
	h := srv.Handler()

	do := func(t *testing.T, path, auth string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	for _, tc := range []struct {
		name string
		auth string
	}{
		{"no header", ""},
		{"wrong token", "Bearer nope"},
		{"missing scheme", token},
		{"wrong scheme", "Basic " + token},
		// A prefix of the real token must not pass; constant-time comparison is
		// what keeps the length and any matching prefix from leaking.
		{"prefix of the token", "Bearer " + token[:8]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := do(t, "/api/v1/devices", tc.auth)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", w.Code)
			}
			if got := w.Header().Get("WWW-Authenticate"); got == "" {
				t.Error("401 carries no WWW-Authenticate header")
			}
		})
	}

	t.Run("correct token", func(t *testing.T) {
		t.Parallel()
		if w := do(t, "/api/v1/devices", "Bearer "+token); w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}
	})

	t.Run("scheme is case insensitive", func(t *testing.T) {
		t.Parallel()
		if w := do(t, "/api/v1/devices", "bearer "+token); w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200 (RFC 7235 makes the scheme case-insensitive)", w.Code)
		}
	})

	t.Run("health is exempt", func(t *testing.T) {
		t.Parallel()
		// A load balancer probe must not need the secret, and liveness
		// discloses nothing.
		if w := do(t, "/healthz", ""); w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}
	})

	t.Run("preflight is answered before authentication", func(t *testing.T) {
		t.Parallel()
		// A CORS preflight carries no Authorization header by definition.
		// Rejecting it would surface as an opaque CORS failure in the console
		// rather than an honest 401 on the real request.
		req := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/api/v1/devices", http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Errorf("preflight status = %d, want 204", w.Code)
		}
	})
}

// TestNoTokenLeavesTheAPIOpen pins the bring-up default: with no token
// configured the API is unauthenticated, because a rig on a laptop has no
// secret to share and requiring one would make first run a configuration
// puzzle. The deployment sets one.
func TestNoTokenLeavesTheAPIOpen(t *testing.T) {
	t.Parallel()

	srv := api.NewServer(api.Config{
		Clock:  clock.NewFake(testStart()),
		Logger: slog.New(slog.DiscardHandler),
	}, session.NewRegistry())

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/devices", http.NoBody)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

// TestStreamAcceptsAQueryToken covers the one authentication exception.
//
// The browser EventSource API cannot set request headers, so an SSE
// subscription has no way to carry an Authorization header — the choice is a
// query parameter on this route or no live console at all. The exception is
// deliberately confined to this one path, so a query token cannot be used to
// reach the frame endpoints that disclose credentials.
func TestStreamAcceptsAQueryToken(t *testing.T) {
	t.Parallel()

	const token = "s3cret-operator-token"
	srv := api.NewServer(api.Config{
		Clock:  clock.NewFake(testStart()),
		Logger: slog.New(slog.DiscardHandler),
		Token:  token,
	}, session.NewRegistry())
	h := srv.Handler()

	t.Run("rejected on other routes", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"/api/v1/devices?access_token="+token, http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401; a query token must not reach non-stream routes", w.Code)
		}
	})

	t.Run("wrong query token on the stream", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"/api/v1/stream?access_token=nope", http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", w.Code)
		}
	})

	t.Run("accepted on the stream", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		req := httptest.NewRequestWithContext(ctx, http.MethodGet,
			"/api/v1/stream?access_token="+token, http.NoBody)
		w := httptest.NewRecorder()

		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(w, req)
		}()
		// The stream stays open, so it is ended rather than waited on; reaching
		// the handler at all is what proves authentication passed.
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("stream handler did not return after cancellation")
		}
		if w.Code == http.StatusUnauthorized {
			t.Error("a valid query token was rejected on the stream route")
		}
	})
}

// TestReadinessIsSeparateFromLiveness pins the distinction that makes a health
// signal worth having.
//
// /healthz answers "is this process running", which stays true while the
// database is unreachable and the archive is failing — so a target group using
// it keeps handing devices to a node that cannot record anything they say. A
// 503 from /readyz takes the node out of rotation without killing it, so the
// connections it already holds keep being served while new ones go elsewhere.
func TestReadinessIsSeparateFromLiveness(t *testing.T) {
	t.Parallel()

	get := func(t *testing.T, h http.Handler, path string) int {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}

	t.Run("unready reports 503 while liveness stays 200", func(t *testing.T) {
		t.Parallel()
		srv := api.NewServer(api.Config{
			Clock:  clock.NewFake(testStart()),
			Logger: slog.New(slog.DiscardHandler),
		}, session.NewRegistry())
		srv.SetReadiness(func(context.Context) []api.Unready {
			return []api.Unready{{Component: "database", Detail: "connection refused"}}
		})
		h := srv.Handler()

		if got := get(t, h, "/readyz"); got != http.StatusServiceUnavailable {
			t.Errorf("/readyz = %d, want 503", got)
		}
		// The process is fine; only its dependency is not. Restarting it would
		// turn a recoverable outage into a fleet-wide reconnect storm.
		if got := get(t, h, "/healthz"); got != http.StatusOK {
			t.Errorf("/healthz = %d, want 200 — liveness must not follow readiness", got)
		}
	})

	t.Run("healthy reports 200", func(t *testing.T) {
		t.Parallel()
		srv := api.NewServer(api.Config{
			Clock:  clock.NewFake(testStart()),
			Logger: slog.New(slog.DiscardHandler),
		}, session.NewRegistry())
		srv.SetReadiness(func(context.Context) []api.Unready { return nil })
		if got := get(t, srv.Handler(), "/readyz"); got != http.StatusOK {
			t.Errorf("/readyz = %d, want 200", got)
		}
	})

	t.Run("no probe configured is ready", func(t *testing.T) {
		t.Parallel()
		srv := api.NewServer(api.Config{
			Clock:  clock.NewFake(testStart()),
			Logger: slog.New(slog.DiscardHandler),
		}, session.NewRegistry())
		if got := get(t, srv.Handler(), "/readyz"); got != http.StatusOK {
			t.Errorf("/readyz = %d, want 200 for a bring-up rig with no dependencies", got)
		}
	})
}
