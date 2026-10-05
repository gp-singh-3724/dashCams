package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// profileRoot is the shared profile corpus the gateway ships with. Loading it
// here means the binary's own start-up path is exercised against the same files
// production runs against, rather than against a fixture that could drift.
const profileRoot = "../../../testdata/profiles"

// TestNodeTokenSanitisesHostnames covers the flag-parsing bug that took the
// gateway down on a default configuration.
//
// The node identifier becomes a NATS subject token, and '.' is the subject
// separator. The default is the hostname, and hostnames contain dots on
// essentially every real machine ("gw-1.eu-west-1.internal", and every macOS
// box is "something.local"). Before this was sanitised the publisher rejected
// the subject and the process exited at start-up, with no flag set wrong.
func TestNodeTokenSanitisesHostnames(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"dotted hostname", "gw-1.eu-west-1.internal", "gw-1-eu-west-1-internal"},
		{"macos local", "Gurpreets-MacBook-Pro.local", "Gurpreets-MacBook-Pro-local"},
		{"already valid", "gateway_1", "gateway_1"},
		{"punctuation", "a:b/c d", "a-b-c-d"},
		{"all invalid", "...", "---"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sanitiseToken(tc.in); got != tc.want {
				t.Errorf("sanitiseToken(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	long := strings.Repeat("x", maxNodeTokenLen+20)
	if got := sanitiseToken(long); len(got) != maxNodeTokenLen {
		t.Errorf("sanitiseToken truncated to %d bytes, want %d", len(got), maxNodeTokenLen)
	}
}

// TestNodeTokenRejectsExplicitInvalidIdentifiers checks that an identifier the
// operator chose is validated rather than silently rewritten.
//
// An operator who names a node has to find that exact name again in the bus, in
// session rows, and in command routing. Quietly changing it would send them
// looking for a node that does not exist under the name they gave it, so this
// is the one case worth failing start-up over.
func TestNodeTokenRejectsExplicitInvalidIdentifiers(t *testing.T) {
	t.Parallel()

	if _, err := nodeToken("gw.1"); err == nil {
		t.Fatal("nodeToken(\"gw.1\") = nil error, want a refusal")
	}

	got, err := nodeToken("gw-1")
	if err != nil {
		t.Fatalf("nodeToken(\"gw-1\") error = %v", err)
	}
	if got != "gw-1" {
		t.Errorf("nodeToken(\"gw-1\") = %q, want it returned unchanged", got)
	}

	// An empty flag falls back to the hostname, which must always yield
	// something usable rather than an error.
	derived, err := nodeToken("")
	if err != nil {
		t.Fatalf("nodeToken(\"\") error = %v", err)
	}
	if derived == "" {
		t.Error("nodeToken(\"\") returned an empty identifier")
	}
	if got := sanitiseToken(derived); got != derived {
		t.Errorf("derived node id %q is not already a valid token", derived)
	}
}

// TestBootTokenIsDistinct guards the session primary-key collision.
//
// The transport numbers sessions "s1", "s2", ... from zero on every start, but
// session.id is a primary key that outlives the process. Without a per-boot
// component the first connection after a restart collides with the first
// connection of the previous run.
func TestBootTokenIsDistinct(t *testing.T) {
	t.Parallel()

	seen := make(map[string]bool, 32)
	for range 32 {
		tok := bootToken()
		if len(tok) != 8 {
			t.Fatalf("bootToken() = %q, want 8 hex characters", tok)
		}
		seen[tok] = true
	}
	if len(seen) < 2 {
		t.Error("bootToken() returned the same value every time; restarts would still collide")
	}

	r := &sessionRecorder{node: "gw-1", boot: "abcd1234"}
	if got, want := r.rowID("s1"), "gw-1-abcd1234-s1"; got != want {
		t.Errorf("rowID = %q, want %q", got, want)
	}
	// The same transport-local id on a different boot must not collide.
	other := &sessionRecorder{node: "gw-1", boot: "99998888"}
	if r.rowID("s1") == other.rowID("s1") {
		t.Error("rowID collides across boots; a restart would overwrite session history")
	}
}

// TestCloseReasonNamesACleanEnd checks that a nil reason is recorded as a clean
// end-of-file rather than as a missing value, so that "closed normally" and
// "we failed to record why" stay distinguishable in the session table.
func TestCloseReasonNamesACleanEnd(t *testing.T) {
	t.Parallel()

	if got := closeReason(nil); got != "eof" {
		t.Errorf("closeReason(nil) = %q, want %q", got, "eof")
	}
	if got := closeReason(errors.New("read timeout")); got != "read timeout" {
		t.Errorf("closeReason = %q", got)
	}
}

// failingSink records what it was handed and optionally fails.
type failingSink struct {
	got  int
	err  error
	name string
}

func (f *failingSink) Publish(context.Context, canonical.Event) error {
	f.got++
	return f.err
}

func (f *failingSink) Record(context.Context, string, string, protocol.Finding) { f.got++ }

// TestMultiSinkKeepsGoingAfterAFailure is the fan-out contract that keeps a
// device connection alive when one destination is unhealthy.
//
// The gateway publishes to the log, the console, the database and the bus at
// once. If a failing sink short-circuited the loop, losing the console feed
// would also cost the operator their database writes — and, worse, an error
// returned early would propagate into the connection goroutine that produced
// the event. One sick destination must never become a fleet-wide outage.
func TestMultiSinkKeepsGoingAfterAFailure(t *testing.T) {
	t.Parallel()

	boom := errors.New("sink unavailable")
	first := &failingSink{err: boom, name: "first"}
	second := &failingSink{name: "second"}
	third := &failingSink{err: errors.New("also down"), name: "third"}

	err := multiSink{first, second, third}.Publish(context.Background(), canonical.Event{})
	if !errors.Is(err, boom) {
		t.Errorf("Publish() error = %v, want the first failure %v", err, boom)
	}
	for _, s := range []*failingSink{first, second, third} {
		if s.got != 1 {
			t.Errorf("sink %q received %d events, want 1", s.name, s.got)
		}
	}

	fa, fb := &failingSink{}, &failingSink{}
	multiFindings{fa, fb}.Record(context.Background(), "861234567890123", "s1", protocol.Finding{Key: "k"})
	if fa.got != 1 || fb.got != 1 {
		t.Errorf("findings fan-out reached %d and %d sinks, want 1 each", fa.got, fb.got)
	}
}

// TestLogSinksRenderEvents checks the bring-up rig's only output.
//
// With no database and no bus configured these two sinks are the entire
// observable behaviour of the gateway, so an event that renders as an empty
// line makes the rig useless for the job it exists to do.
func TestLogSinksRenderEvents(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	err := logSink{log: log}.Publish(context.Background(), canonical.Event{
		Kind:     canonical.EventKindPosition,
		DeviceID: canonical.DeviceID("861234567890123"),
		Position: &canonical.Position{Latitude: 12.5, Longitude: 77.5, SpeedKPH: 42, Fixed: true},
		Alarms:   []canonical.Alarm{{Kind: canonical.AlarmKindCollision}},
	})
	if err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	for _, want := range []string{"861234567890123", "position", "12.5", "collision"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("event log is missing %q:\n%s", want, buf.String())
		}
	}

	buf.Reset()
	logFindings{log: log}.Record(context.Background(), "861234567890123", "s1",
		protocol.Finding{Key: "unknown_tlv", Detail: "id 0xE7", Offset: 42})
	for _, want := range []string{"unknown_tlv", "id 0xE7", "42"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("finding log is missing %q:\n%s", want, buf.String())
		}
	}
}

// TestLoadResolverCompilesTheShippedProfiles exercises the start-up path
// against the real corpus.
//
// A profile that no longer compiles is a gateway that will not start, and the
// corpus is edited far more often than this code is. Loading it here means that
// break is caught by the test suite rather than by a deployment.
func TestLoadResolverCompilesTheShippedProfiles(t *testing.T) {
	t.Parallel()

	src := dirSource{root: profileRoot}
	bootstrap, err := loadProfile(src, "baseline/probe")
	if err != nil {
		t.Fatalf("loadProfile(baseline/probe) error = %v", err)
	}

	resolver, n, err := loadResolver(src, profileRoot, bootstrap)
	if err != nil {
		t.Fatalf("loadResolver() error = %v", err)
	}
	if n == 0 {
		t.Fatal("loadResolver() compiled no vendor profiles")
	}
	if resolver == nil {
		t.Fatal("loadResolver() returned no resolver")
	}

	if _, err = loadProfile(src, "baseline/does-not-exist"); err == nil {
		t.Error("loadProfile() on a missing profile returned nil error")
	}
	if _, _, err = loadResolver(src, "./does-not-exist", bootstrap); err == nil {
		t.Error("loadResolver() on a missing directory returned nil error")
	}
}

// TestNewLoggerHonoursLevelAndFormat checks the two flags an operator reaches
// for first when something is wrong in the field.
func TestNewLoggerHonoursLevelAndFormat(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		level   string
		enabled slog.Level
		absent  slog.Level
	}{
		{"debug", slog.LevelDebug, slog.LevelDebug - 1},
		{"info", slog.LevelInfo, slog.LevelDebug},
		{"warn", slog.LevelWarn, slog.LevelInfo},
		{"error", slog.LevelError, slog.LevelWarn},
		{"nonsense", slog.LevelInfo, slog.LevelDebug},
	} {
		t.Run(tc.level, func(t *testing.T) {
			t.Parallel()
			log := newLogger(tc.level, "text")
			if !log.Enabled(context.Background(), tc.enabled) {
				t.Errorf("level %q does not admit %v", tc.level, tc.enabled)
			}
			if log.Enabled(context.Background(), tc.absent) {
				t.Errorf("level %q wrongly admits %v", tc.level, tc.absent)
			}
		})
	}

	if newLogger("info", "json") == nil {
		t.Error("newLogger(json) returned nil")
	}
}

// TestDirSourceRejectsMissingProfiles checks the error carries the profile name,
// because a bare "no such file" during start-up does not say which of a dozen
// inherited profiles was the one that could not be found.
func TestDirSourceRejectsMissingProfiles(t *testing.T) {
	t.Parallel()

	src := dirSource{root: profileRoot}
	rc, err := src.Open("baseline/jt808-2019")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer func() { _ = rc.Close() }()
	if _, err = io.ReadAll(rc); err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}

	if _, err = src.Open("nope/missing"); err == nil {
		t.Fatal("Open() on a missing profile returned nil error")
	} else if !strings.Contains(err.Error(), "nope/missing") {
		t.Errorf("error %q does not name the profile that was missing", err)
	}
}

// TestResolveSecretIsGenericOverFlagNames checks the shared helper both the
// DSN and the API token use, including that the error names the flag the
// operator actually typed rather than a generic one.
func TestResolveSecretIsGenericOverFlagNames(t *testing.T) {
	t.Setenv("SOME_TOKEN", "abc123")

	got, err := resolveSecret("-api-token", "", "-api-token-env", "SOME_TOKEN")
	if err != nil || got != "abc123" {
		t.Errorf("resolveSecret = %q, %v", got, err)
	}

	_, err = resolveSecret("-api-token", "inline", "-api-token-env", "SOME_TOKEN")
	if err == nil {
		t.Fatal("resolveSecret accepted both forms")
	}
	if !strings.Contains(err.Error(), "-api-token-env") {
		t.Errorf("error %q does not name the flag that was used", err)
	}

	// An unauthenticated API is a real state, so no token at all is allowed —
	// unlike a named variable that turns out to be empty.
	if got, err = resolveSecret("-api-token", "", "-api-token-env", ""); err != nil || got != "" {
		t.Errorf("resolveSecret = %q, %v; want the unauthenticated path", got, err)
	}
}

// TestResolveDSNPrefersTheEnvironment covers how the database password reaches
// the gateway in a container.
//
// The runtime image is distroless, so there is no shell to expand a variable
// into a flag, and a DSN passed as a flag would put the password into the
// process argument list and into the orchestrator's task definition anyway.
// Reading it from the environment is what lets a secret store inject it
// directly, so this path is the only way persistence is configured in
// production — and running without persistence is what strands a fleet.
func TestResolveDSNPrefersTheEnvironment(t *testing.T) {
	const dsn = "postgres://u:p@h:5432/d?sslmode=require"

	t.Run("flag only", func(t *testing.T) {
		got, err := resolveDSN(dsn, "")
		if err != nil || got != dsn {
			t.Errorf("resolveDSN = %q, %v", got, err)
		}
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv("GATEWAY_DSN", dsn)
		got, err := resolveDSN("", "GATEWAY_DSN")
		if err != nil || got != dsn {
			t.Errorf("resolveDSN = %q, %v", got, err)
		}
	})

	t.Run("both is refused", func(t *testing.T) {
		t.Setenv("GATEWAY_DSN", dsn)
		// A silent precedence rule is how an operator ends up connected to the
		// wrong database while looking at the right configuration.
		if _, err := resolveDSN(dsn, "GATEWAY_DSN"); err == nil {
			t.Error("resolveDSN accepted both -dsn and -dsn-env")
		}
	})

	t.Run("unset variable is refused", func(t *testing.T) {
		if _, err := resolveDSN("", "DEFINITELY_NOT_SET_ANYWHERE"); err == nil {
			t.Error("resolveDSN accepted a variable that is not set")
		}
	})

	t.Run("empty variable is refused", func(t *testing.T) {
		t.Setenv("GATEWAY_DSN", "")
		if _, err := resolveDSN("", "GATEWAY_DSN"); err == nil {
			t.Error("resolveDSN accepted an empty variable; the gateway would start with no persistence")
		}
	})

	t.Run("neither is no persistence", func(t *testing.T) {
		got, err := resolveDSN("", "")
		if err != nil || got != "" {
			t.Errorf("resolveDSN = %q, %v; want the bring-up rig path", got, err)
		}
	})
}
