package clock_test

import (
	"testing"
	"time"

	"github.com/dashcams/platform/jt-runtime/clock"
)

func TestSystemClock(t *testing.T) {
	t.Parallel()
	var c clock.Clock = clock.System{}

	start := c.Now()
	if start.IsZero() {
		t.Fatal("Now() returned the zero time")
	}
	c.Sleep(time.Millisecond)
	if c.Since(start) <= 0 {
		t.Errorf("Since() = %v, want a positive duration", c.Since(start))
	}

	timer := c.NewTimer(time.Millisecond)
	select {
	case <-timer.C():
	case <-time.After(time.Second):
		t.Fatal("timer did not fire")
	}
	if timer.Stop() {
		t.Error("Stop() on a fired timer reported it was pending")
	}
	timer.Reset(time.Hour)
	if !timer.Stop() {
		t.Error("Stop() after Reset reported the timer was not pending")
	}

	ticker := c.NewTicker(time.Millisecond)
	defer ticker.Stop()
	select {
	case <-ticker.C():
	case <-time.After(time.Second):
		t.Fatal("ticker did not fire")
	}
}

func TestFakeAdvancesDeterministically(t *testing.T) {
	t.Parallel()
	start := time.Unix(1700000000, 0)
	f := clock.NewFake(start)

	if !f.Now().Equal(start) {
		t.Fatalf("Now() = %v, want %v", f.Now(), start)
	}

	timer := f.NewTimer(5 * time.Second)
	f.Advance(4 * time.Second)
	select {
	case <-timer.C():
		t.Fatal("timer fired early")
	default:
	}
	f.Advance(time.Second)
	select {
	case at := <-timer.C():
		if !at.Equal(start.Add(5 * time.Second)) {
			t.Errorf("timer fired at %v, want %v", at, start.Add(5*time.Second))
		}
	default:
		t.Fatal("timer did not fire after its deadline passed")
	}

	if got := f.Since(start); got != 5*time.Second {
		t.Errorf("Since() = %v, want 5s", got)
	}
	f.Sleep(time.Second)
	if got := f.Since(start); got != 6*time.Second {
		t.Errorf("Since() after Sleep = %v, want 6s", got)
	}
}

func TestFakeTickerRepeats(t *testing.T) {
	t.Parallel()
	f := clock.NewFake(time.Unix(0, 0))
	ticker := f.NewTicker(time.Second)

	for i := range 3 {
		f.Advance(time.Second)
		select {
		case <-ticker.C():
		default:
			t.Fatalf("ticker did not fire on tick %d", i)
		}
	}

	ticker.Stop()
	f.Advance(time.Second)
	select {
	case <-ticker.C():
		t.Error("stopped ticker fired")
	default:
	}
}

func TestFakeTimerStopAndReset(t *testing.T) {
	t.Parallel()
	f := clock.NewFake(time.Unix(0, 0))
	timer := f.NewTimer(time.Second)
	if !timer.Stop() {
		t.Error("Stop() on a pending timer reported it was not pending")
	}
	f.Advance(2 * time.Second)
	select {
	case <-timer.C():
		t.Fatal("stopped timer fired")
	default:
	}
	if timer.Reset(time.Second) {
		t.Error("Reset() on a stopped timer reported it was pending")
	}
	f.Advance(time.Second)
	select {
	case <-timer.C():
	default:
		t.Fatal("reset timer did not fire")
	}
}

// TestFakeTimerReArmsAfterFiring covers the reusable-timer idiom that every
// timeout and backoff loop is built on: Reset in a loop, on the same Timer.
//
// A fired one-shot was dropped from the clock's waiter list while still marked
// registered, so Reset declined to re-append it and the timer never fired
// again. A timeout test written against that either hangs or, far worse, passes
// while asserting nothing — the timeout it is waiting on can no longer occur.
func TestFakeTimerReArmsAfterFiring(t *testing.T) {
	t.Parallel()

	f := clock.NewFake(time.Unix(0, 0).UTC())
	timer := f.NewTimer(time.Second)

	for round := range 3 {
		f.Advance(time.Second)
		select {
		case <-timer.C():
		default:
			t.Fatalf("round %d: timer did not fire after Reset re-armed it", round)
		}
		// A fired timer is not pending, which is what the drain idiom relies on.
		if timer.Stop() {
			t.Errorf("round %d: Stop() reported a fired timer as still pending", round)
		}
		if timer.Reset(time.Second) {
			t.Errorf("round %d: Reset() reported a fired timer as still pending", round)
		}
	}
}

// TestFakeTickerSkipsMissedTicks pins the catch-up semantics of [time.Ticker].
//
// The runtime pushes a periodic timer's deadline forward by whole periods until
// it is in the future, and ticks nobody consumed are lost rather than queued.
// A fake that advanced the deadline by exactly one interval leaves it in the
// past after any longer advance, and then every later Advance fires again — of
// a nanosecond, of anything. That breaks assertions in both directions: "the
// reaper did not run a second time" fails, and "a tick arrived" is satisfied by
// an advance far shorter than the interval, so the test silently stops proving
// the interval is the one the code actually uses.
func TestFakeTickerSkipsMissedTicks(t *testing.T) {
	t.Parallel()
	f := clock.NewFake(time.Unix(0, 0))
	ticker := f.NewTicker(time.Second)
	defer ticker.Stop()

	// Ten periods pass while nothing is reading. They coalesce into one tick.
	f.Advance(10 * time.Second)
	select {
	case <-ticker.C():
	default:
		t.Fatal("ticker did not fire after a ten-period advance")
	}
	select {
	case <-ticker.C():
		t.Fatal("a ten-period advance queued more than one tick")
	default:
	}

	// The deadline is now in the future, so nothing shorter than a full
	// interval may produce another tick.
	for i := range 5 {
		f.Advance(time.Nanosecond)
		select {
		case <-ticker.C():
			t.Fatalf("ticker fired %dns after the catch-up, well inside its 1s interval", i+1)
		default:
		}
	}

	// And the interval still means something: one more period does tick.
	f.Advance(time.Second)
	select {
	case <-ticker.C():
	default:
		t.Fatal("ticker did not fire a full interval after catching up")
	}
}

// TestFakeTickerAlignsToTheOriginalPhase checks that catching up lands on the
// original schedule rather than on an arbitrary offset from the advance, so a
// ticker created at t0 keeps firing at multiples of its interval from t0.
func TestFakeTickerAlignsToTheOriginalPhase(t *testing.T) {
	t.Parallel()
	start := time.Unix(0, 0)
	f := clock.NewFake(start)
	ticker := f.NewTicker(time.Second)
	defer ticker.Stop()

	// Land between periods: due at 1s..10s, now 10.5s. The next deadline is
	// 11s, not 11.5s.
	f.Advance(10*time.Second + 500*time.Millisecond)
	select {
	case <-ticker.C():
	default:
		t.Fatal("ticker did not fire")
	}

	f.Advance(499 * time.Millisecond) // 10.999s
	select {
	case <-ticker.C():
		t.Fatal("ticker fired before the next multiple of its interval")
	default:
	}
	f.Advance(time.Millisecond) // 11.000s
	select {
	case <-ticker.C():
	default:
		t.Fatal("ticker did not fire at the next multiple of its interval")
	}
}
