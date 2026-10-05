package registry

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

var testStart = time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)

func newTestRegistry(t *testing.T, cfg Config) (*Registry, *clock.Fake) {
	t.Helper()
	fake := clock.NewFake(testStart)
	cfg.Clock = fake
	return New(cfg), fake
}

func mustExpect(t *testing.T, r *Registry, req Request) *Pending {
	t.Helper()
	p, err := r.Expect(req)
	if err != nil {
		t.Fatalf("Expect(%+v) = %v", req, err)
	}
	return p
}

func TestExpectAndClaimExactMatch(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})

	p := mustExpect(t, r, Request{
		DeviceID:  "013800138000",
		Channel:   1,
		Role:      canonical.ChannelRoleFront,
		Stream:    canonical.StreamKindSub,
		Media:     canonical.MediaSelectionAudioVideo,
		Requester: "operator@example.com",
	})

	claimed, err := r.Claim("013800138000", 1)
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if claimed != p {
		t.Fatalf("Claim returned a different handle")
	}
	if got := p.Outcome(); got != OutcomeClaimed {
		t.Fatalf("Outcome = %v, want claimed", got)
	}

	// The same request cannot be claimed twice: a second connection for the
	// same device and channel is an orphan, not a duplicate of the first.
	if _, err := r.Claim("013800138000", 1); !errors.Is(err, ErrNoPendingRequest) {
		t.Fatalf("second Claim = %v, want ErrNoPendingRequest", err)
	}

	st := r.Stats()
	if st.Expected != 1 || st.Claimed != 1 || st.Orphans != 1 || st.ClaimedFuzzy != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestClaimWrongChannelDoesNotMatch(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1})

	if _, err := r.Claim("013800138000", 2); !errors.Is(err, ErrNoPendingRequest) {
		t.Fatalf("Claim on channel 2 = %v, want ErrNoPendingRequest", err)
	}
	if got := len(r.PendingRequests()); got != 1 {
		t.Fatalf("pending after failed claim = %d, want 1", got)
	}
}

// A device whose firmware keeps the JT/T 1078-2016 BCD[6] width has to
// truncate a twenty digit identifier to make it fit, so the media header
// carries a suffix of the identifier the control plane knows.
func TestClaimMatchesTruncatedIdentifier(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	// Twenty digits from the control plane; the BCD[6] media header can carry
	// only the last twelve of them.
	mustExpect(t, r, Request{DeviceID: "86123456789012345678", Channel: 2})

	if _, err := r.Claim("789012345678", 2); err != nil {
		t.Fatalf("Claim on truncated id: %v", err)
	}
	if st := r.Stats(); st.ClaimedFuzzy != 1 {
		t.Fatalf("ClaimedFuzzy = %d, want 1", st.ClaimedFuzzy)
	}
}

// A twelve digit identifier written into a BCD[10] field gains eight leading
// zeroes, which carry no meaning and must not defeat matching.
func TestClaimMatchesZeroPaddedIdentifier(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	mustExpect(t, r, Request{DeviceID: "138001380000", Channel: 1})

	if _, err := r.Claim("00000000138001380000", 1); err != nil {
		t.Fatalf("Claim on zero-padded id: %v", err)
	}
	if st := r.Stats(); st.Claimed != 1 || st.ClaimedFuzzy != 0 {
		t.Fatalf("stats = %+v, want an exact claim", st)
	}
}

func TestClaimIsOldestFirst(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	first := mustExpect(t, r, Request{DeviceID: "111111111111", Channel: 1, Requester: "a"})
	second := mustExpect(t, r, Request{DeviceID: "111111111111", Channel: 1, Requester: "b"})

	got, err := r.Claim("111111111111", 1)
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if got != first {
		t.Fatalf("claim took the wrong request")
	}
	if second.Outcome() != OutcomeWaiting {
		t.Fatalf("second request settled early: %v", second.Outcome())
	}
}

func TestExpectRejectsNonNumericIdentifier(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	for _, id := range []string{"", "abc", "1234-5678"} {
		if _, err := r.Expect(Request{DeviceID: id, Channel: 1}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Expect(%q) = %v, want ErrInvalidRequest", id, err)
		}
	}
}

func TestPendingExpiresAfterTTL(t *testing.T) {
	r, fake := newTestRegistry(t, Config{TTL: 30 * time.Second})
	p := mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1})

	fake.Advance(29 * time.Second)
	if n := r.Expire(); n != 0 {
		t.Fatalf("Expire before TTL = %d, want 0", n)
	}
	if p.Outcome() != OutcomeWaiting {
		t.Fatalf("settled early")
	}

	fake.Advance(2 * time.Second)
	if n := r.Expire(); n != 1 {
		t.Fatalf("Expire after TTL = %d, want 1", n)
	}
	if got := p.Outcome(); got != OutcomeExpired {
		t.Fatalf("Outcome = %v, want expired", got)
	}
	if _, err := r.Claim("013800138000", 1); !errors.Is(err, ErrNoPendingRequest) {
		t.Fatalf("expired request was still claimable")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := p.Wait(ctx); !errors.Is(err, ErrExpired) {
		t.Fatalf("Wait = %v, want ErrExpired", err)
	}
	if st := r.Stats(); st.Expired != 1 {
		t.Fatalf("Expired = %d, want 1", st.Expired)
	}
}

func TestPerRequestTTLOverridesDefault(t *testing.T) {
	r, fake := newTestRegistry(t, Config{TTL: time.Hour})
	p := mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1, TTL: time.Second})

	fake.Advance(2 * time.Second)
	if n := r.Expire(); n != 1 {
		t.Fatalf("Expire = %d, want 1", n)
	}
	if p.Outcome() != OutcomeExpired {
		t.Fatalf("Outcome = %v, want expired", p.Outcome())
	}
}

// Expiry must also happen without anyone calling Expire, or a caller that only
// ever claims would accumulate stale entries forever.
func TestExpiryIsDrivenLazily(t *testing.T) {
	r, fake := newTestRegistry(t, Config{TTL: time.Second})
	mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1})
	fake.Advance(2 * time.Second)

	if _, err := r.Claim("013800138000", 1); !errors.Is(err, ErrNoPendingRequest) {
		t.Fatalf("Claim = %v, want ErrNoPendingRequest", err)
	}
	if got := len(r.PendingRequests()); got != 0 {
		t.Fatalf("pending = %d, want 0", got)
	}
}

func TestCancelSettlesPending(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	p := mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1})

	r.Cancel(p)
	r.Cancel(p) // idempotent
	r.Cancel(nil)

	if got := p.Outcome(); got != OutcomeCancelled {
		t.Fatalf("Outcome = %v, want cancelled", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := p.Wait(ctx); !errors.Is(err, ErrCancelled) {
		t.Fatalf("Wait = %v, want ErrCancelled", err)
	}
	if st := r.Stats(); st.Cancelled != 1 {
		t.Fatalf("Cancelled = %d, want 1", st.Cancelled)
	}
}

func TestWaitReturnsStreamIDOnClaim(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	p := mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1, Role: canonical.ChannelRoleFront})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	var got string
	var werr error
	go func() {
		defer close(done)
		got, werr = p.Wait(ctx)
	}()

	claimed, err := r.Claim("013800138000", 1)
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	h, err := r.Open(Opening{TerminalID: "013800138000", Channel: 1, Pending: claimed})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	<-done
	if werr != nil {
		t.Fatalf("Wait: %v", werr)
	}
	// The stream identifier is attached by Open, which may land after Wait
	// returns; what matters is that the handle carries it.
	if p.StreamID() != h.ID() {
		t.Fatalf("StreamID = %q, want %q", p.StreamID(), h.ID())
	}
	if got != "" && got != h.ID() {
		t.Fatalf("Wait returned %q, want %q or empty", got, h.ID())
	}
}

func TestWaitHonoursContext(t *testing.T) {
	r, _ := newTestRegistry(t, Config{})
	p := mustExpect(t, r, Request{DeviceID: "013800138000", Channel: 1})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait = %v, want context.Canceled", err)
	}
}

func TestPendingTableIsBounded(t *testing.T) {
	r, _ := newTestRegistry(t, Config{MaxPending: 2})
	mustExpect(t, r, Request{DeviceID: "111111111111", Channel: 1})
	mustExpect(t, r, Request{DeviceID: "222222222222", Channel: 1})

	if _, err := r.Expect(Request{DeviceID: "333333333333", Channel: 1}); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("Expect over bound = %v, want ErrTooManyPending", err)
	}
}

func TestStreamTableIsBounded(t *testing.T) {
	r, _ := newTestRegistry(t, Config{MaxStreams: 1})
	if _, err := r.Open(Opening{TerminalID: "111111111111", Channel: 1}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := r.Open(Opening{TerminalID: "222222222222", Channel: 1}); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("Open over bound = %v, want ErrTooManyStreams", err)
	}
	if st := r.Stats(); st.Rejected != 1 {
		t.Fatalf("Rejected = %d, want 1", st.Rejected)
	}
}

func TestOrphanStreamIsRecordedAndAdoptable(t *testing.T) {
	r, fake := newTestRegistry(t, Config{})

	// The device dials in with nothing outstanding.
	if _, err := r.Claim("013800138000", 1); !errors.Is(err, ErrNoPendingRequest) {
		t.Fatalf("Claim = %v, want ErrNoPendingRequest", err)
	}
	h, err := r.Open(Opening{
		TerminalID: "013800138000",
		Channel:    1,
		RemoteAddr: "10.0.0.1:5000",
		StartedAt:  fake.Now(),
		Layout:     "BCD[6]",
		Confidence: "high",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !h.Orphan() {
		t.Fatalf("stream is not an orphan")
	}

	snap := r.Streams()
	if len(snap) != 1 || !snap[0].Orphan || snap[0].DeviceID != "013800138000" {
		t.Fatalf("streams = %+v", snap)
	}

	// The 0x9101 lands after the device already dialled in.
	p := mustExpect(t, r, Request{
		DeviceID: "013800138000", Channel: 1,
		Role: canonical.ChannelRoleCabin, Requester: "late",
	})
	claimed, err := r.Claim("013800138000", 1)
	if err != nil {
		t.Fatalf("late Claim: %v", err)
	}
	h.Adopt(claimed)
	h.Adopt(claimed) // adopting twice must not double-count
	h.Adopt(nil)

	got := h.Snapshot()
	if got.Orphan || got.Role != canonical.ChannelRoleCabin || got.Requester != "late" {
		t.Fatalf("after adoption: %+v", got)
	}
	if p.StreamID() != h.ID() {
		t.Fatalf("request was not attached to the stream")
	}
	if st := r.Stats(); st.Adopted != 1 {
		t.Fatalf("Adopted = %d, want 1", st.Adopted)
	}
}

func TestStreamCountersAndSnapshot(t *testing.T) {
	r, fake := newTestRegistry(t, Config{})
	h, err := r.Open(Opening{TerminalID: "013800138000", Channel: 3, Role: canonical.ChannelRoleRear})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	fake.Advance(time.Second)
	now := fake.Now()
	h.NotePacket(900, now)
	h.NotePacket(900, now)
	h.NoteUnit(1800, now)
	h.NoteDrops(2)
	h.NoteDrops(0)
	h.NoteLost(2)
	h.NoteLost(0)
	h.NoteCodec("H.264")
	h.NoteCodec("H.265") // first observation wins
	h.NoteCodec("")

	got := h.Snapshot()
	if got.Packets != 2 || got.Bytes != 1800 || got.Units != 1 || got.UnitBytes != 1800 {
		t.Fatalf("counters = %+v", got)
	}
	if got.Drops != 2 || got.Lost != 2 || got.Codec != "H.264" {
		t.Fatalf("counters = %+v", got)
	}
	if !got.UpdatedAt.Equal(now) {
		t.Fatalf("UpdatedAt = %v, want %v", got.UpdatedAt, now)
	}
	if loss := got.PacketLoss(); loss != 0.5 {
		t.Fatalf("PacketLoss = %v, want 0.5", loss)
	}
	if (Stream{}).PacketLoss() != 0 {
		t.Fatalf("PacketLoss of an empty stream must be zero")
	}

	byID, err := r.Stream(h.ID())
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if byID.ID != h.ID() || byID.Role != canonical.ChannelRoleRear {
		t.Fatalf("Stream = %+v", byID)
	}

	h.Close()
	h.Close() // idempotent
	if _, err := r.Stream(h.ID()); !errors.Is(err, ErrUnknownStream) {
		t.Fatalf("Stream after close = %v, want ErrUnknownStream", err)
	}
	if got := len(r.Streams()); got != 0 {
		t.Fatalf("live streams after close = %d", got)
	}
	if st := r.Stats(); st.Opened != 1 || st.Closed != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestStreamsAreOrderedOldestFirst(t *testing.T) {
	r, fake := newTestRegistry(t, Config{})
	for i := range 4 {
		if _, err := r.Open(Opening{
			TerminalID: "13800138000" + strconv.Itoa(i),
			Channel:    uint8(i),
			StartedAt:  fake.Now().Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("Open: %v", err)
		}
	}
	streams := r.Streams()
	for i := 1; i < len(streams); i++ {
		if streams[i].StartedAt.Before(streams[i-1].StartedAt) {
			t.Fatalf("streams are not ordered: %+v", streams)
		}
	}

	// Streams opened in the same instant fall back to identifier order.
	same := []Stream{{ID: "st2", StartedAt: testStart}, {ID: "st1", StartedAt: testStart}}
	sortStreams(same)
	if same[0].ID != "st1" {
		t.Fatalf("tie-break order = %+v", same)
	}
}

func TestPendingSnapshotAndAccessors(t *testing.T) {
	r, fake := newTestRegistry(t, Config{TTL: 10 * time.Second})
	req := Request{DeviceID: "013800138000", Channel: 1, Requester: "ops"}
	p := mustExpect(t, r, req)

	if p.ID() == "" || p.Request().Requester != "ops" {
		t.Fatalf("accessors = %q %+v", p.ID(), p.Request())
	}
	if !p.RequestedAt().Equal(fake.Now()) {
		t.Fatalf("RequestedAt = %v", p.RequestedAt())
	}
	if !p.ExpiresAt().Equal(fake.Now().Add(10 * time.Second)) {
		t.Fatalf("ExpiresAt = %v", p.ExpiresAt())
	}
	select {
	case <-p.Done():
		t.Fatalf("Done closed while waiting")
	default:
	}

	snaps := r.PendingRequests()
	if len(snaps) != 1 || snaps[0].ID != p.ID() || snaps[0].Outcome != OutcomeWaiting {
		t.Fatalf("snapshots = %+v", snaps)
	}
}

func TestOutcomeString(t *testing.T) {
	cases := map[Outcome]string{
		OutcomeWaiting:   "waiting",
		OutcomeClaimed:   "claimed",
		OutcomeExpired:   "expired",
		OutcomeCancelled: "cancelled",
		Outcome(99):      "outcome 99",
	}
	for o, want := range cases {
		if got := o.String(); got != want {
			t.Fatalf("Outcome(%d).String() = %q, want %q", o, got, want)
		}
	}
}

func TestIdentifierNormalisation(t *testing.T) {
	if got := normalizeID("000"); got != "0" {
		t.Fatalf("normalizeID(000) = %q", got)
	}
	if got := normalizeID("00123"); got != "123" {
		t.Fatalf("normalizeID(00123) = %q", got)
	}
	// A short suffix is coincidence, not truncation.
	if suffixMatch("1234567890", "7890") {
		t.Fatalf("a four digit suffix must not match")
	}
	if suffixMatch("123456", "123456") {
		t.Fatalf("equal lengths are handled by exact matching")
	}
	if !suffixMatch("861234567890", "234567890") {
		t.Fatalf("a nine digit suffix should match")
	}
	if suffixMatch("861234567890", "234567891") {
		t.Fatalf("a differing suffix must not match")
	}
}

func TestConcurrentUse(t *testing.T) {
	r, _ := newTestRegistry(t, Config{MaxPending: 4096, MaxStreams: 4096})
	const workers = 8
	const each = 50

	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := "13800138" + strconv.Itoa(1000+w)
			for i := range each {
				p, err := r.Expect(Request{DeviceID: id, Channel: uint8(w), Requester: "load"})
				if err != nil {
					t.Errorf("Expect: %v", err)
					return
				}
				claimed, cerr := r.Claim(id, uint8(w))
				if cerr != nil {
					t.Errorf("Claim: %v", cerr)
					return
				}
				h, oerr := r.Open(Opening{TerminalID: id, Channel: uint8(w), Pending: claimed})
				if oerr != nil {
					t.Errorf("Open: %v", oerr)
					return
				}
				h.NotePacket(100, testStart)
				h.NoteUnit(100, testStart)
				h.NoteLost(1)
				_ = h.Snapshot()
				_ = p.Outcome()
				h.Close()
				if i%10 == 0 {
					_ = r.Streams()
					_ = r.PendingRequests()
					_ = r.Stats()
				}
			}
		}()
	}
	wg.Wait()

	if st := r.Stats(); st.Claimed != workers*each || st.Opened != workers*each {
		t.Fatalf("stats = %+v", st)
	}
	if got := len(r.Streams()); got != 0 {
		t.Fatalf("live streams = %d, want 0", got)
	}
}
