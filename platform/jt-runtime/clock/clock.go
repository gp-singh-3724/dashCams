// Package clock supplies time to both servers.
//
// Nothing outside this package calls [time.Now]; the linter enforces it. That
// is not stylistic. The behaviour hardest to get right in this platform is
// time-dependent — dispatch timeouts, retry backoff, idle-session reaping,
// subpackage expiry on the control plane; GOP-cache expiry, segment duration
// and slow-consumer deadlines on the media plane — and every one of those is
// untestable or flaky if it reads the wall clock directly. A test that must
// wait a real second to observe a timeout is a test nobody runs.
//
// It lives in the shared module because both servers had their own copy of this
// file, and the copies drifted: the same Reset-after-fire bug had to be found
// and fixed twice, independently, months apart.
//
// With an injected clock, a test advances time explicitly and the behaviour is
// deterministic: a five-minute reap interval is exercised in microseconds, and
// a retry schedule is asserted exactly rather than approximately.
package clock

import (
	"sync"
	"time"
)

// Clock supplies the current time and timers.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// Since returns the elapsed time since t.
	Since(t time.Time) time.Duration
	// NewTimer returns a timer that fires after d.
	NewTimer(d time.Duration) Timer
	// NewTicker returns a ticker firing every d.
	NewTicker(d time.Duration) Ticker
	// Sleep blocks for d.
	Sleep(d time.Duration)
}

// Timer is a one-shot timer.
type Timer interface {
	// C returns the channel the timer fires on.
	C() <-chan time.Time
	// Stop halts the timer, reporting whether it was still pending.
	Stop() bool
	// Reset restarts the timer for d, reporting whether it was still pending.
	Reset(d time.Duration) bool
}

// Ticker fires repeatedly.
type Ticker interface {
	// C returns the channel the ticker fires on.
	C() <-chan time.Time
	// Stop halts the ticker.
	Stop()
}

// System is the real clock. It is the only place the package calls into the
// time package's ambient functions.
type System struct{}

// Now implements [Clock].
func (System) Now() time.Time { return time.Now() } //nolint:forbidigo // the one permitted call site

// Since implements [Clock].
func (System) Since(t time.Time) time.Duration { return time.Since(t) }

// Sleep implements [Clock].
func (System) Sleep(d time.Duration) { time.Sleep(d) }

// NewTimer implements [Clock].
func (System) NewTimer(d time.Duration) Timer { return &systemTimer{t: time.NewTimer(d)} }

// NewTicker implements [Clock].
func (System) NewTicker(d time.Duration) Ticker { return &systemTicker{t: time.NewTicker(d)} }

type systemTimer struct{ t *time.Timer }

func (s *systemTimer) C() <-chan time.Time        { return s.t.C }
func (s *systemTimer) Stop() bool                 { return s.t.Stop() }
func (s *systemTimer) Reset(d time.Duration) bool { return s.t.Reset(d) }

type systemTicker struct{ t *time.Ticker }

func (s *systemTicker) C() <-chan time.Time { return s.t.C }
func (s *systemTicker) Stop()               { s.t.Stop() }

// Fake is a manually advanced clock for tests.
//
// It is safe for concurrent use, because the code under test typically runs in
// its own goroutines while the test advances time from another.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	waiters []*fakeWaiter
}

type fakeWaiter struct {
	at       time.Time
	ch       chan time.Time
	interval time.Duration // non-zero for tickers
	stopped  bool
	// registered records whether the waiter is still in the clock's list.
	// Advance drops stopped waiters so a test that creates many timers does
	// not accumulate them, and Reset puts one back.
	registered bool
}

// NewFake returns a Fake set to start.
func NewFake(start time.Time) *Fake { return &Fake{now: start} }

// Now implements [Clock].
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Since implements [Clock].
func (f *Fake) Since(t time.Time) time.Duration { return f.Now().Sub(t) }

// Sleep implements [Clock] by advancing time rather than blocking, so a test
// never actually waits.
func (f *Fake) Sleep(d time.Duration) { f.Advance(d) }

// Advance moves the clock forward and fires everything now due.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	now := f.now

	var fire []*fakeWaiter
	kept := f.waiters[:0]
	for _, w := range f.waiters {
		switch {
		case w.stopped:
			w.registered = false
			continue
		case !w.at.After(now):
			fire = append(fire, w)
			if w.interval > 0 {
				w.at = nextTick(w.at, w.interval, now)
				kept = append(kept, w)
			} else {
				// A one-shot is spent until Reset re-arms it. Without clearing
				// this the waiter is dropped from the list while still marked
				// registered, so Reset declines to re-append it and the timer
				// never fires again — which silently breaks the reusable-timer
				// idiom every timeout and backoff loop is built on.
				w.registered = false
			}
		default:
			kept = append(kept, w)
		}
	}
	f.waiters = kept
	f.mu.Unlock()

	// Sends are non-blocking so that a test which never drains a ticker cannot
	// deadlock the advance.
	for _, w := range fire {
		select {
		case w.ch <- now:
		default:
		}
	}
}

// nextTick returns the first deadline strictly after now for a ticker that was
// due at at and repeats every interval.
//
// Missed periods are skipped rather than queued, which is what [time.Ticker]
// does: the runtime moves a periodic timer's deadline forward by whole periods
// until it is in the future, and a tick nobody consumed is simply lost.
//
// Advancing by a single interval instead is subtly corrosive to every
// time-dependent test in the platform, because it leaves the deadline in the
// past. Every later Advance — of a nanosecond, of anything — then fires the
// ticker again, so "the reaper did not run a second time" fails, and worse,
// "a tick arrived" is satisfied by an advance far shorter than the interval, so
// the test quietly stops proving that the interval is the one the code uses.
func nextTick(at time.Time, interval time.Duration, now time.Time) time.Time {
	next := at.Add(interval)
	if next.After(now) {
		return next
	}
	// One interval was not enough, so skip whole periods in a single step; a
	// loop here would run for as many iterations as the advance contains
	// periods, and tests advance by hours over microsecond tickers.
	missed := int64(now.Sub(next)/interval) + 1
	return next.Add(time.Duration(missed * int64(interval)))
}

// NewTimer implements [Clock].
func (f *Fake) NewTimer(d time.Duration) Timer {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := &fakeWaiter{at: f.now.Add(d), ch: make(chan time.Time, 1), registered: true}
	f.waiters = append(f.waiters, w)
	return &fakeTimer{f: f, w: w}
}

// NewTicker implements [Clock].
func (f *Fake) NewTicker(d time.Duration) Ticker {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := &fakeWaiter{at: f.now.Add(d), ch: make(chan time.Time, 1), interval: d, registered: true}
	f.waiters = append(f.waiters, w)
	return &fakeTicker{f: f, w: w}
}

type fakeTimer struct {
	f *Fake
	w *fakeWaiter
}

func (t *fakeTimer) C() <-chan time.Time { return t.w.ch }

func (t *fakeTimer) Stop() bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	was := t.pendingLocked()
	t.w.stopped = true
	return was
}

// pendingLocked reports whether the timer is armed and has not yet fired.
//
// Reporting a fired timer as pending breaks the standard drain idiom
// "if !t.Stop() { <-t.C() }": the caller skips the drain, the stale value stays
// buffered, and the next wait observes a timeout that never happened.
func (t *fakeTimer) pendingLocked() bool { return !t.w.stopped && t.w.registered }

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	was := t.pendingLocked()
	t.w.stopped = false
	t.w.at = t.f.now.Add(d)
	if !t.w.registered {
		t.w.registered = true
		t.f.waiters = append(t.f.waiters, t.w)
	}
	return was
}

type fakeTicker struct {
	f *Fake
	w *fakeWaiter
}

func (t *fakeTicker) C() <-chan time.Time { return t.w.ch }

func (t *fakeTicker) Stop() {
	t.f.mu.Lock()
	defer t.f.mu.Unlock()
	t.w.stopped = true
}

// Compile-time proof both implementations satisfy the interface.
var (
	_ Clock = System{}
	_ Clock = (*Fake)(nil)
)
