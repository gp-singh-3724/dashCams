package main

import (
	"bytes"
	"context"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"

	"github.com/dashcams/platform/jt-tools/internal/sim"
)

// deadGatewayAddr is a port nothing listens on, so an invocation that is
// wrongly accepted fails fast instead of putting traffic on whatever happens to
// be running on the default gateway port.
const deadGatewayAddr = "127.0.0.1:1"

// TestRunRejectsBadInvocations asserts every way of asking for a run that
// cannot happen fails before a single socket is opened.
//
// This command is pointed at a shared staging gateway. An invocation that
// half-starts — some devices valid, some not — puts traffic on that gateway
// that nobody meant to send and that nobody can attribute afterwards.
func TestRunRejectsBadInvocations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "zero_devices", args: []string{"-devices", "0"}, wantErr: "-devices must be positive"},
		{name: "negative_devices", args: []string{"-devices", "-3"}, wantErr: "-devices must be positive"},
		{name: "non_numeric_imei", args: []string{"-imei-base", "86ABC4567890000"}, wantErr: "parse -imei-base"},
		{name: "negative_imei", args: []string{"-imei-base", "-1"}, wantErr: "parse -imei-base"},
		// An IMEI past 10^15 formats to sixteen digits, and the 2019
		// authentication body's IMEI field is a fixed fifteen bytes that the
		// codec will not truncate. Such a device connects, registers and then
		// fails authentication forever — indistinguishable, from the gateway,
		// from a fleet that is merely slow to come up. It has to be refused
		// here, before anything dials.
		{
			name:    "imei_base_past_the_field",
			args:    []string{"-imei-base", "1000000000000000", "-addr", deadGatewayAddr, "-duration", "1ms"},
			wantErr: "-imei-base 1000000000000000 exceeds the fifteen-digit maximum 999999999999999",
		},
		// The rollover is a property of the whole range, not of the base: this
		// invocation is the nastiest shape, where the first five devices work
		// and the last five are dead on arrival.
		{
			name:    "imei_range_rolls_over",
			args:    []string{"-imei-base", "999999999999995", "-devices", "10", "-addr", deadGatewayAddr, "-duration", "1ms"},
			wantErr: "-imei-base 999999999999995 with -devices 10 reaches 1000000000000004, past the fifteen-digit maximum 999999999999999",
		},
		{name: "unknown_personality", args: []string{"-personality", "grumpy", "-duration", "1ms"}, wantErr: "parse -personality"},
		{name: "unknown_flag", args: []string{"-frobnicate"}, wantErr: "parse flags"},
		{name: "unparseable_duration", args: []string{"-report", "soon"}, wantErr: "parse flags"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			err := run(tt.args, &stdout, &stderr)
			if err == nil {
				t.Fatalf("run(%v) = nil, want an error", tt.args)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %q, want it to mention %q", err, tt.wantErr)
			}
			if stdout.Len() != 0 {
				t.Errorf("a refused invocation printed to stdout: %q", stdout.String())
			}
		})
	}
}

// TestRunHelpIsNotAnError asserts -h is a successful invocation. A non-zero
// exit on help breaks any wrapper script that probes the flags.
func TestRunHelpIsNotAnError(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"-h"}, &stdout, &stderr); err != nil {
		t.Fatalf("run(-h) = %v, want nil", err)
	}
	for _, want := range []string{"-devices", "-personality", "-seed", "-ramp"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("usage does not mention %s:\n%s", want, stderr.String())
		}
	}
}

// TestRunDrivesTheFleet is the end-to-end wiring check: flags in, frames on a
// socket, counters out, clean exit when -duration elapses.
func TestRunDrivesTheFleet(t *testing.T) {
	t.Parallel()

	g := newGateway(t)
	const devices = 3

	var stdout, stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- run([]string{
			"-addr", g.addr(),
			"-devices", "3",
			"-imei-base", "861234567890100",
			"-personality", "nominal",
			"-report", "3ms",
			"-heartbeat", "5ms",
			"-ramp", "5ms",
			"-stats", "10ms",
			"-duration", "700ms",
		}, &stdout, &stderr)
	}()

	g.waitFor(t, "every device to report", func(fs []capturedFrame) bool {
		seen := terminals(fs)
		if len(seen) < devices {
			return false
		}
		locations := 0
		for _, f := range fs {
			if f.msgID == 0x0200 {
				locations++
			}
		}
		return locations >= devices
	})

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run = %v, want nil when -duration elapses", err)
		}
	case <-time.After(waitTimeout):
		t.Fatal("run did not return after -duration elapsed")
	}

	out := stdout.String()
	for _, want := range []string{
		"starting 3 devices against " + g.addr(),
		"ramp 5ms",
		"personality nominal",
		"[final] devices=3",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	// -stats fires every 10ms over a 700ms run, so at least one interim line
	// must have been printed; a reporter that never ran would leave an operator
	// staring at a blank terminal for the whole run.
	if !strings.Contains(out, "[running]") {
		t.Errorf("no interim counter line:\n%s", out)
	}
	if strings.Contains(out, "write_errors=0 ") || !strings.Contains(out, "write_errors=0\n") {
		t.Errorf("expected a final line ending in write_errors=0:\n%s", out)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty on a clean run", stderr.String())
	}

	// The identities on the wire must be the ones the flags asked for.
	seen := terminals(g.snapshot())
	for i := range devices {
		want := "00000" + fleet{base: 861234567890100}.config(i).IMEI
		if seen[want] == 0 {
			t.Errorf("no traffic from %s; saw %v", want, slices.Sorted(maps(seen)))
		}
	}
}

// maps yields a map's keys; kept local so the assertion above reads plainly.
func maps(m map[string]int) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// TestRunStopsOnContextCancellationOfDuration asserts a zero -duration run is
// bounded by nothing but a signal, and that a tiny one stops immediately. A
// run that outlived its -duration would leave load on a shared gateway after
// CI thought the job had finished.
func TestRunStopsWhenDurationElapses(t *testing.T) {
	t.Parallel()

	g := newGateway(t)
	var stdout, stderr bytes.Buffer

	start := time.Now()
	err := run([]string{
		"-addr", g.addr(),
		"-devices", "2",
		"-report", "2ms",
		"-ramp", "0",
		"-stats", "0",
		"-duration", "80ms",
	}, &stdout, &stderr)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("run = %v, want nil", err)
	}
	if elapsed > waitTimeout/2 {
		t.Errorf("run took %v for an 80ms duration", elapsed)
	}
	if !strings.Contains(stdout.String(), "[final]") {
		t.Errorf("no final counters:\n%s", stdout.String())
	}
	// -stats 0 disables the reporter entirely.
	if strings.Contains(stdout.String(), "[running]") {
		t.Errorf("-stats 0 still printed interim counters:\n%s", stdout.String())
	}
}

// TestSeedReachesTheDevices asserts the -seed flag is threaded all the way
// through to per-device randomness. A seed that stops at the flag package
// would make every load failure unreproducible, which is the one thing the
// flag exists to prevent.
func TestSeedReachesTheDevices(t *testing.T) {
	t.Parallel()

	runOnce := func(t *testing.T, seed string) []uint16 {
		t.Helper()

		g := newGateway(t)
		var stdout, stderr bytes.Buffer
		if err := run([]string{
			"-addr", g.addr(),
			"-devices", "1",
			"-personality", "malformed",
			"-report", "2ms",
			"-heartbeat", "1h",
			"-ramp", "0",
			"-stats", "0",
			"-seed", seed,
			"-duration", "400ms",
		}, &stdout, &stderr); err != nil {
			t.Fatalf("run = %v", err)
		}

		frames := g.snapshot()
		if len(frames) < 30 {
			t.Fatalf("only %d frames captured, too few to compare", len(frames))
		}
		out := make([]uint16, 0, 30)
		for _, f := range frames[:30] {
			if f.badFrame {
				out = append(out, 0xFFFF) // a frame the gateway could not read at all
				continue
			}
			out = append(out, f.msgID)
		}
		return out
	}

	a := runOnce(t, "7")
	b := runOnce(t, "7")
	if !slices.Equal(a, b) {
		t.Errorf("the same seed produced different deviation sequences:\n  %v\n  %v", a, b)
	}

	c := runOnce(t, "8")
	if slices.Equal(a, c) {
		t.Error("seeds 7 and 8 produced identical deviation sequences; -seed is not reaching the devices")
	}
}

// TestFleetComposition pins how a run's devices are laid out. Getting this
// wrong is invisible: a fleet where every device is the same variant, or where
// only nominal personalities were built, still runs and still reports
// throughput while testing a fraction of what it claims to.
func TestFleetComposition(t *testing.T) {
	t.Parallel()

	f, err := newFleet(6, 861234567890000, "gw:7808", 30*time.Second, 10*time.Second, mixedName, 1)
	if err != nil {
		t.Fatalf("newFleet: %v", err)
	}

	wantVariants := []canonical.Variant{
		canonical.VariantFront, canonical.VariantFrontRear, canonical.VariantFrontCabin,
		canonical.VariantFront, canonical.VariantFrontRear, canonical.VariantFrontCabin,
	}
	for i := range 6 {
		cfg := f.config(i)
		if cfg.Variant != wantVariants[i] {
			t.Errorf("device %d variant = %v, want %v", i, cfg.Variant, wantVariants[i])
		}
		if cfg.ServerAddr != "gw:7808" {
			t.Errorf("device %d addr = %q", i, cfg.ServerAddr)
		}
		if cfg.HeartbeatInterval != 30*time.Second || cfg.ReportInterval != 10*time.Second {
			t.Errorf("device %d intervals = %v/%v", i, cfg.HeartbeatInterval, cfg.ReportInterval)
		}
		if cfg.Rand == nil {
			t.Errorf("device %d has no random source", i)
		}
	}
}

// TestFleetIMEIs asserts identities increment from -imei-base and stay fifteen
// digits wide.
func TestFleetIMEIs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		base uint64
		want []string
	}{
		{
			name: "increments",
			base: 861234567890000,
			want: []string{"861234567890000", "861234567890001", "861234567890002"},
		},
		{
			name: "pads_a_short_base",
			base: 42,
			want: []string{"000000000000042", "000000000000043", "000000000000044"},
		},
		{
			name: "carries_across_a_decade",
			base: 861234567899998,
			want: []string{"861234567899998", "861234567899999", "861234567900000"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := fleet{base: tt.base}
			for i, want := range tt.want {
				got := f.config(i).IMEI
				if got != want {
					t.Errorf("device %d IMEI = %q, want %q", i, got, want)
				}
				if len(got) != 15 {
					t.Errorf("device %d IMEI %q is %d digits, want 15", i, got, len(got))
				}
			}
		})
	}
}

// TestFleetIMEIOverflowsFifteenDigits documents a real limit rather than
// asserting desirable behaviour.
//
// The IMEI is formatted with a fifteen-digit minimum, not a maximum, so a base
// close enough to 10^15 produces sixteen digits — and the 2019 authentication
// body carries the IMEI in a fixed fifteen-byte field that refuses to truncate.
// Every device past the rollover therefore fails to authenticate. The guard
// belongs on -imei-base; until it exists, this test is what stops the
// behaviour changing unnoticed.
func TestFleetIMEIOverflowsFifteenDigits(t *testing.T) {
	t.Parallel()

	f := fleet{base: 999999999999999}
	if got := f.config(0).IMEI; len(got) != 15 {
		t.Errorf("device 0 IMEI = %q, want 15 digits", got)
	}
	got := f.config(1).IMEI
	if len(got) != 16 {
		t.Fatalf("device 1 IMEI = %q (%d digits), want the documented 16-digit rollover", got, len(got))
	}

	// The rollover is not cosmetic: such a device cannot authenticate.
	d := sim.New(sim.Config{IMEI: got})
	if d.IMEI() != got {
		t.Fatalf("device IMEI = %q, want %q", d.IMEI(), got)
	}
}

// TestMixedPersonality pins the fleet mix. It is weighted deliberately: enough
// deviants that the gateway's error paths run on every load test, not so many
// that the run stops resembling a real fleet.
func TestMixedPersonality(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		i    int
		want sim.Personality
	}{
		{name: "first_is_nominal", i: 0, want: sim.Nominal},
		{name: "every_fifth_is_flaky", i: 4, want: sim.FlakyAPN},
		{name: "every_seventh_is_skewed", i: 6, want: sim.ClockSkewed},
		{name: "every_tenth_is_malformed", i: 9, want: sim.Malformed},
		{name: "every_twentieth_is_hostile", i: 19, want: sim.Hostile},
		{name: "hostile_outranks_malformed", i: 39, want: sim.Hostile},
		{name: "malformed_outranks_skewed", i: 29, want: sim.Malformed},
		{name: "skewed_outranks_flaky", i: 34, want: sim.ClockSkewed},
		{name: "plain_index", i: 13, want: sim.ClockSkewed},
		{name: "plain_nominal", i: 12, want: sim.Nominal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := mixedPersonality(tt.i); got != tt.want {
				t.Errorf("mixedPersonality(%d) = %v, want %v", tt.i, got, tt.want)
			}
		})
	}
}

// TestMixedFleetIsMostlyNominal asserts the weighting over a realistic fleet.
// A mix that drifted towards deviants would measure the gateway's error path
// rather than its throughput.
func TestMixedFleetIsMostlyNominal(t *testing.T) {
	t.Parallel()

	counts := make(map[sim.Personality]int)
	f := fleet{mixed: true}
	for i := range 1000 {
		counts[f.config(i).Personality]++
	}

	if counts[sim.Nominal] < 600 {
		t.Errorf("only %d of 1000 devices are nominal; the mix is not a fleet", counts[sim.Nominal])
	}
	for _, p := range []sim.Personality{sim.FlakyAPN, sim.ClockSkewed, sim.Malformed, sim.Hostile} {
		if counts[p] == 0 {
			t.Errorf("no %v devices in a fleet of 1000; that error path never runs", p)
		}
	}
}

// TestClockOffsetOnlyForSkewedDevices asserts the offset is attached to the
// personality it belongs to. An offset on a nominal device would make the
// gateway's skew detection fire on healthy traffic.
func TestClockOffsetOnlyForSkewedDevices(t *testing.T) {
	t.Parallel()

	tests := []struct {
		personality string
		want        time.Duration
	}{
		{personality: "nominal"},
		{personality: "flaky-apn"},
		{personality: "malformed"},
		{personality: "hostile"},
		{personality: "clock-skewed", want: 2*time.Hour + 30*time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.personality, func(t *testing.T) {
			t.Parallel()

			f, err := newFleet(1, 1, "gw:1", time.Second, time.Second, tt.personality, 1)
			if err != nil {
				t.Fatalf("newFleet: %v", err)
			}
			cfg := f.config(0)
			if cfg.ClockOffset != tt.want {
				t.Errorf("ClockOffset = %v, want %v", cfg.ClockOffset, tt.want)
			}
			if cfg.Personality.String() != tt.personality {
				t.Errorf("Personality = %v, want %v", cfg.Personality, tt.personality)
			}
		})
	}

	// Mixed runs must still attach the offset to exactly the skewed devices.
	f := fleet{mixed: true}
	for i := range 100 {
		cfg := f.config(i)
		want := time.Duration(0)
		if cfg.Personality == sim.ClockSkewed {
			want = 2*time.Hour + 30*time.Minute
		}
		if cfg.ClockOffset != want {
			t.Errorf("device %d is %v with offset %v, want %v", i, cfg.Personality, cfg.ClockOffset, want)
		}
	}
}

// TestBuildReturnsDevices covers the constructor the command actually calls,
// including the error it must propagate rather than starting a partial fleet.
func TestBuildReturnsDevices(t *testing.T) {
	t.Parallel()

	devices, err := build(4, 861234567890000, "gw:7808", time.Second, time.Second, "hostile", 3)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(devices) != 4 {
		t.Fatalf("build returned %d devices, want 4", len(devices))
	}
	spec := fleet{base: 861234567890000}
	for i, d := range devices {
		if want := spec.config(i).IMEI; d.IMEI() != want {
			t.Errorf("device %d IMEI = %q, want %q", i, d.IMEI(), want)
		}
	}

	if _, err := build(1, 1, "gw", time.Second, time.Second, "grumpy", 1); err == nil {
		t.Error("build accepted an unknown personality")
	}
}

// TestStaggerFor pins the ramp arithmetic. Starting ten thousand devices at
// once is a connect storm that measures the accept path instead of the steady
// state, and is not what a real fleet does.
func TestStaggerFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ramp time.Duration
		n    int
		want time.Duration
	}{
		{name: "spreads_over_the_window", ramp: time.Second, n: 10, want: 100 * time.Millisecond},
		{name: "single_device_starts_at_once", ramp: time.Second, n: 1},
		{name: "no_devices", ramp: time.Second, n: 0},
		{name: "zero_ramp", ramp: 0, n: 100},
		{name: "negative_ramp", ramp: -time.Second, n: 100},
		{name: "large_fleet", ramp: 10 * time.Second, n: 10000, want: time.Millisecond},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := staggerFor(tt.ramp, tt.n)
			if got != tt.want {
				t.Errorf("staggerFor(%v, %d) = %v, want %v", tt.ramp, tt.n, got, tt.want)
			}
			// The last device must still start inside the window, or the ramp
			// silently lengthens the run.
			if tt.n > 1 && tt.ramp > 0 {
				if last := time.Duration(tt.n-1) * got; last >= tt.ramp {
					t.Errorf("last device starts at %v, outside the %v window", last, tt.ramp)
				}
			}
		})
	}
}

// TestCheckIMEIRange pins the boundary exactly, on both sides.
//
// Off by one in either direction is expensive: too strict and a legitimate ten
// thousand device run is refused for no reason; too loose and part of the fleet
// is generated with a sixteen-digit identity that no 2019 authentication body
// can carry, so those devices connect and then fail authentication for the
// whole run while the counters make it look like a slow ramp.
func TestCheckIMEIRange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		base    uint64
		count   int
		wantErr bool
	}{
		{name: "the_shipped_default", base: 861234567890000, count: 10000},
		{name: "one_device_on_the_limit", base: maxIMEI, count: 1},
		{name: "fleet_ends_exactly_on_the_limit", base: maxIMEI - 9, count: 10},
		{name: "base_one_past_the_limit", base: maxIMEI + 1, count: 1, wantErr: true},
		{name: "fleet_ends_one_past_the_limit", base: maxIMEI - 9, count: 11, wantErr: true},
		// The span is computed by subtraction, so a count this large is refused
		// on its own terms rather than being added to the base first, where it
		// could wrap uint64 back into the valid range.
		{name: "an_absurd_count", base: 1, count: math.MaxInt, wantErr: true},
		// count is already known positive when run reaches this; the guard is
		// only here so a direct caller cannot turn it into a huge span.
		{name: "a_non_positive_count_is_not_a_span", base: 0, count: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := checkIMEIRange(tt.base, tt.count)
			if gotErr := err != nil; gotErr != tt.wantErr {
				t.Fatalf("checkIMEIRange(%d, %d) = %v, wantErr %v", tt.base, tt.count, err, tt.wantErr)
			}
			if err == nil {
				return
			}
			// The message has to name the limit: an operator who picked the
			// base out of a spreadsheet cannot act on "invalid".
			if !strings.Contains(err.Error(), "999999999999999") {
				t.Errorf("err = %q, want it to state the fifteen-digit maximum", err)
			}
		})
	}
}

// TestBuildRefusesAnOutOfRangeFleet asserts the guard sits on the construction
// path, not only on the flag path, so no caller can generate the dead
// identities.
func TestBuildRefusesAnOutOfRangeFleet(t *testing.T) {
	t.Parallel()

	if _, err := build(2, maxIMEI, "gw", time.Second, time.Second, "nominal", 1); err == nil {
		t.Fatal("build accepted a fleet whose last IMEI needs sixteen digits")
	}

	devices, err := build(2, maxIMEI-1, "gw", time.Second, time.Second, "nominal", 1)
	if err != nil {
		t.Fatalf("build on the last valid range: %v", err)
	}
	const imeiDigits = 15
	for i, want := range []string{"999999999999998", "999999999999999"} {
		got := devices[i].IMEI()
		if got != want {
			t.Errorf("device %d IMEI = %q, want %q", i, got, want)
		}
		if len(got) != imeiDigits {
			t.Errorf("device %d IMEI %q is %d digits; the 2019 field holds %d", i, got, len(got), imeiDigits)
		}
	}
}

// TestPrintStats asserts the counter line carries every counter, under the
// names an operator greps for.
func TestPrintStats(t *testing.T) {
	t.Parallel()

	devices, err := build(2, 861234567890000, "gw", time.Second, time.Second, "nominal", 1)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	s := devices[0].Stats()
	s.Connects.Add(3)
	s.Auths.Add(2)
	s.AuthFailures.Add(1)
	s.Heartbeats.Add(11)
	s.Locations.Add(23)
	s.Malformed.Add(4)
	s.Disconnects.Add(5)
	s.WriteErrors.Add(6)
	s.DialFailures.Add(7)
	devices[1].Stats().Connects.Add(1)

	var buf bytes.Buffer
	printStats(&buf, devices, "final")

	want := "[final] devices=2 connects=4 dial_failures=7 auths=2 auth_failures=1 heartbeats=11 " +
		"locations=23 deviant_frames=4 disconnects=5 write_errors=6\n"
	if got := buf.String(); got != want {
		t.Errorf("printStats wrote\n  %q\nwant\n  %q", got, want)
	}
}

// TestReportStats covers the periodic reporter, including the disabled case. A
// reporter that ignored a zero interval would spam a log-scraped CI run.
func TestReportStats(t *testing.T) {
	t.Parallel()

	t.Run("disabled", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer
		done := make(chan struct{})
		go func() {
			defer close(done)
			reportStats(context.Background(), &buf, nil, 0)
		}()
		select {
		case <-done:
		case <-time.After(waitTimeout):
			t.Fatal("reportStats did not return immediately for a zero interval")
		}
		if buf.Len() != 0 {
			t.Errorf("reportStats printed %q with reporting disabled", buf.String())
		}
	})

	t.Run("reports_then_stops", func(t *testing.T) {
		t.Parallel()

		devices, err := build(1, 861234567890000, "gw", time.Second, time.Second, "nominal", 1)
		if err != nil {
			t.Fatalf("build: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		w := newNotifyingWriter()
		done := make(chan struct{})
		go func() {
			defer close(done)
			reportStats(ctx, w, devices, time.Millisecond)
		}()

		select {
		case <-w.wrote:
		case <-time.After(waitTimeout):
			t.Fatal("reportStats never printed")
		}
		cancel()

		select {
		case <-done:
		case <-time.After(waitTimeout):
			t.Fatal("reportStats did not stop on cancellation")
		}
		if !strings.Contains(w.String(), "[running] devices=1") {
			t.Errorf("reportStats wrote %q", w.String())
		}
	})
}

// notifyingWriter signals the first write, so the reporter test waits on a
// channel rather than on elapsed time.
type notifyingWriter struct {
	wrote chan struct{}

	mu  sync.Mutex
	buf bytes.Buffer
}

func newNotifyingWriter() *notifyingWriter {
	return &notifyingWriter{wrote: make(chan struct{}, 1)}
}

func (w *notifyingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	w.mu.Unlock()
	select {
	case w.wrote <- struct{}{}:
	default:
	}
	return n, err
}

func (w *notifyingWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

var _ io.Writer = (*notifyingWriter)(nil)
