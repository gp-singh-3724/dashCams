// Command simulator drives a fleet of simulated JT/T 808 dashcams against a
// gateway.
//
// It exists so the platform can be built, load-tested and demonstrated before
// any hardware arrives — which the program plan identifies as the most likely
// thing to slip. A run mixes device variants and personalities, so the gateway
// is exercised against carrier churn, clock skew and malformed traffic rather
// than only against well-behaved devices.
//
//	simulator -addr 127.0.0.1:7808 -devices 100
//	simulator -addr host:7808 -devices 10000 -report 30s -personality flaky-apn
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-tools/internal/sim"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "simulator: %v\n", err)
		os.Exit(1)
	}
}

// run is main with its arguments and output injected, so the whole command is
// testable. It mirrors cmd/jtdump.
func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("simulator", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		addr        = fs.String("addr", "127.0.0.1:7808", "gateway address")
		count       = fs.Int("devices", 10, "number of simulated devices")
		baseIMEI    = fs.String("imei-base", "861234567890000", "first IMEI; subsequent devices increment it")
		heartbeat   = fs.Duration("heartbeat", 30*time.Second, "heartbeat interval")
		report      = fs.Duration("report", 10*time.Second, "position report interval")
		ramp        = fs.Duration("ramp", 5*time.Second, "spread device start-up over this window")
		duration    = fs.Duration("duration", 0, "stop after this long; zero runs until interrupted")
		statsEvery  = fs.Duration("stats", 10*time.Second, "how often to print counters")
		personality = fs.String("personality", mixedName, "nominal, flaky-apn, clock-skewed, malformed, hostile, or mixed")
		seed        = fs.Uint64("seed", 1, "random seed, so a run is reproducible")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("parse flags: %w", err)
	}

	if *count <= 0 {
		return errors.New("-devices must be positive")
	}
	base, err := strconv.ParseUint(*baseIMEI, 10, 64)
	if err != nil {
		return fmt.Errorf("parse -imei-base: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	devices, err := build(*count, base, *addr, *heartbeat, *report, *personality, *seed)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "starting %d devices against %s (ramp %v, personality %s)\n",
		len(devices), *addr, *ramp, *personality)

	var wg sync.WaitGroup
	stagger := staggerFor(*ramp, len(devices))

	for i, d := range devices {
		wg.Add(1)
		go func(i int, d *sim.Device) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(i) * stagger):
			}
			d.Run(ctx)
		}(i, d)
	}

	// The reporter is joined rather than abandoned. Every device goroutine
	// exits only when ctx is done, so by the time wg.Wait returns the reporter
	// is already on its way out; waiting for it is what keeps it from writing
	// a counter line after — or during — the final one.
	statsDone := make(chan struct{})
	go func() {
		defer close(statsDone)
		reportStats(ctx, stdout, devices, *statsEvery)
	}()

	wg.Wait()
	<-statsDone
	printStats(stdout, devices, "final")
	return nil
}

// staggerFor spreads n device start-ups over the ramp window.
//
// Ramping matters: starting ten thousand devices at once is a connect storm
// that tests the accept path rather than the steady state, and it is not what a
// real fleet does.
func staggerFor(ramp time.Duration, n int) time.Duration {
	if ramp <= 0 || n <= 1 {
		return 0
	}
	return ramp / time.Duration(n)
}

// mixedName is the -personality value that spreads personalities across the
// fleet instead of fixing one. It is not a [sim.Personality]: no single device
// is "mixed".
const mixedName = "mixed"

// fleet is a run's device population, resolved from the flags.
//
// It exists as a value so the composition of a run — identities, variants,
// personalities, clock offsets — can be asserted device by device without
// standing up sockets for a fleet of ten thousand.
type fleet struct {
	count     int
	base      uint64
	addr      string
	heartbeat time.Duration
	report    time.Duration
	seed      uint64

	// fixed is the personality every device gets unless mixed is set.
	fixed sim.Personality
	mixed bool
}

// variants are the three device families, cycled so all of them are
// represented in the same run.
var variants = []canonical.Variant{
	canonical.VariantFront,
	canonical.VariantFrontRear,
	canonical.VariantFrontCabin,
}

// maxIMEI is the largest identity the fleet generator may hand out.
//
// The 2019 authentication body carries the IMEI in a fixed fifteen-byte field
// and the codec refuses to truncate, so a sixteen-digit identity cannot
// authenticate at all. %015d is a minimum width, not a maximum, so nothing
// downstream catches the rollover: the devices past it connect, register, and
// then fail authentication forever while the run reports a fleet that is
// merely "slow to come up". Refusing the invocation is the only place this can
// be seen for what it is.
const maxIMEI uint64 = 999_999_999_999_999

// checkIMEIRange rejects a fleet whose last identity would need sixteen
// digits. It is the whole range that matters, not the base: -imei-base
// 999999999999990 -devices 100 is a run where ninety devices are dead on
// arrival and ten are fine, which is the hardest version of this to diagnose
// from the gateway side.
func checkIMEIRange(base uint64, count int) error {
	if base > maxIMEI {
		return fmt.Errorf("-imei-base %d exceeds the fifteen-digit maximum %d", base, maxIMEI)
	}
	// Subtract rather than add: base+count-1 can wrap uint64 and silently pass.
	// count is already known positive by the time run gets here; the guard
	// keeps a direct caller from turning count <= 0 into a huge unsigned span.
	if count > 1 && uint64(count-1) > maxIMEI-base {
		return fmt.Errorf("-imei-base %d with -devices %d reaches %d, past the fifteen-digit maximum %d",
			base, count, base+uint64(count-1), maxIMEI)
	}
	return nil
}

// newFleet resolves the personality flag.
func newFleet(count int, base uint64, addr string, heartbeat, report time.Duration, personality string, seed uint64) (fleet, error) {
	if err := checkIMEIRange(base, count); err != nil {
		return fleet{}, err
	}
	f := fleet{
		count: count, base: base, addr: addr,
		heartbeat: heartbeat, report: report, seed: seed,
		mixed: personality == mixedName,
	}
	if !f.mixed {
		p, err := sim.ParsePersonality(personality)
		if err != nil {
			return fleet{}, fmt.Errorf("parse -personality: %w", err)
		}
		f.fixed = p
	}
	return f, nil
}

// config describes device i.
func (f fleet) config(i int) sim.Config {
	p := f.fixed
	if f.mixed {
		p = mixedPersonality(i)
	}

	// A clock-skewed device reports Beijing time from an Indian vehicle,
	// which is the exact failure the profile timezone exists to catch.
	var offset time.Duration
	if p == sim.ClockSkewed {
		offset = 2*time.Hour + 30*time.Minute
	}

	return sim.Config{
		IMEI:              fmt.Sprintf("%015d", f.base+uint64(max(i, 0))),
		Variant:           variants[i%len(variants)],
		Personality:       p,
		ServerAddr:        f.addr,
		HeartbeatInterval: f.heartbeat,
		ReportInterval:    f.report,
		ClockOffset:       offset,
		// Seeded per device so a run replays identically; not security-relevant.
		Rand: rand.New(rand.NewPCG(f.seed, uint64(i))), //nolint:gosec // reproducibility is the point
	}
}

// build constructs the fleet.
func build(count int, base uint64, addr string, heartbeat, report time.Duration, personality string, seed uint64) ([]*sim.Device, error) {
	f, err := newFleet(count, base, addr, heartbeat, report, personality, seed)
	if err != nil {
		return nil, err
	}
	out := make([]*sim.Device, 0, f.count)
	for i := range f.count {
		out = append(out, sim.New(f.config(i)))
	}
	return out, nil
}

// mixedPersonality weights the fleet towards well-behaved devices, with enough
// deviants to keep the gateway's error paths exercised on every run.
func mixedPersonality(i int) sim.Personality {
	switch {
	case i%20 == 19:
		return sim.Hostile
	case i%10 == 9:
		return sim.Malformed
	case i%7 == 6:
		return sim.ClockSkewed
	case i%5 == 4:
		return sim.FlakyAPN
	default:
		return sim.Nominal
	}
}

func reportStats(ctx context.Context, w io.Writer, devices []*sim.Device, every time.Duration) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			printStats(w, devices, "running")
		}
	}
}

func printStats(w io.Writer, devices []*sim.Device, label string) {
	var connects, dialFail, auths, authFail, hb, loc, mal, disc, werr int64
	for _, d := range devices {
		s := d.Stats()
		connects += s.Connects.Load()
		dialFail += s.DialFailures.Load()
		auths += s.Auths.Load()
		authFail += s.AuthFailures.Load()
		hb += s.Heartbeats.Load()
		loc += s.Locations.Load()
		mal += s.Malformed.Load()
		disc += s.Disconnects.Load()
		werr += s.WriteErrors.Load()
	}
	// dial_failures sits next to connects because the two together are how an
	// operator tells "the gateway is refusing us" from "the gateway is
	// dropping us"; disconnects alone cannot distinguish them.
	fmt.Fprintf(w, "[%s] devices=%d connects=%d dial_failures=%d auths=%d auth_failures=%d heartbeats=%d locations=%d deviant_frames=%d disconnects=%d write_errors=%d\n",
		label, len(devices), connects, dialFail, auths, authFail, hb, loc, mal, disc, werr)
}
