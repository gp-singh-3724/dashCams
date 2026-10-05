package subpackage_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/subpackage"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

var t0 = time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)

const terminal = "00000861234567890123"

// part builds one frame header of a subpackaged message.
func part(msgID, serial, total, index uint16) header.Header {
	return header.Header{
		MsgID: msgID,
		Props: header.Properties{
			Subpackage:  true,
			VersionFlag: true,
		},
		Version:      message.V2019,
		TerminalID:   terminal,
		SerialNo:     serial,
		PackageTotal: total,
		PackageIndex: index,
	}
}

// single builds a frame header with no subpackage flag.
func single(msgID, serial uint16) header.Header {
	return header.Header{
		MsgID:      msgID,
		Props:      header.Properties{VersionFlag: true},
		Version:    message.V2019,
		TerminalID: terminal,
		SerialNo:   serial,
	}
}

// TestUnsubpackagedPassesThrough covers the ergonomic contract: a caller can
// route every frame through the reassembler without first checking the flag.
func TestUnsubpackagedPassesThrough(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{})
	c, drops, err := r.Push(single(0x0200, 7), []byte("body"), t0)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if len(drops) != 0 {
		t.Errorf("drops = %+v, want none", drops)
	}
	if c == nil {
		t.Fatal("an unsubpackaged frame produced no message")
	}
	if string(c.Body) != "body" || c.Parts != 1 {
		t.Errorf("Complete = %+v", c)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0", r.Pending())
	}
}

func TestInOrderReassembly(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{})
	var got *subpackage.Complete

	for i := uint16(1); i <= 3; i++ {
		c, drops, err := r.Push(part(0x0801, 100+i, 3, i), []byte{byte('a' + i - 1)}, t0)
		if err != nil {
			t.Fatalf("part %d: %v", i, err)
		}
		if len(drops) != 0 {
			t.Fatalf("part %d produced drops %+v", i, drops)
		}
		if i < 3 && c != nil {
			t.Fatalf("part %d completed the message early", i)
		}
		got = c
	}

	if got == nil {
		t.Fatal("the last part did not complete the message")
	}
	if !bytes.Equal(got.Body, []byte("abc")) {
		t.Errorf("Body = %q, want %q", got.Body, "abc")
	}
	if got.Parts != 3 {
		t.Errorf("Parts = %d, want 3", got.Parts)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0 after completion", r.Pending())
	}
}

// TestOutOfOrderReassembly matters because a lossy cellular link reorders
// frames routinely; parts must be placed by index, not by arrival.
func TestOutOfOrderReassembly(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{})
	order := []uint16{3, 1, 2}
	payload := map[uint16]byte{1: 'a', 2: 'b', 3: 'c'}

	var got *subpackage.Complete
	for _, idx := range order {
		c, _, err := r.Push(part(0x0801, 200+idx, 3, idx), []byte{payload[idx]}, t0)
		if err != nil {
			t.Fatalf("part %d: %v", idx, err)
		}
		if c != nil {
			got = c
		}
	}

	if got == nil {
		t.Fatal("out-of-order parts never completed")
	}
	if !bytes.Equal(got.Body, []byte("abc")) {
		t.Errorf("Body = %q, want %q — parts must assemble by index, not arrival", got.Body, "abc")
	}
}

// TestDuplicatePartIgnored covers retransmission, which is routine over a
// lossy link. The first copy wins and the message must still complete.
func TestDuplicatePartIgnored(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{})
	if _, _, err := r.Push(part(0x0801, 1, 2, 1), []byte("a"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Push(part(0x0801, 1, 2, 1), []byte("X"), t0); err != nil {
		t.Fatal(err)
	}
	c, _, err := r.Push(part(0x0801, 2, 2, 2), []byte("b"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil {
		t.Fatal("message did not complete after a duplicate part")
	}
	if !bytes.Equal(c.Body, []byte("ab")) {
		t.Errorf("Body = %q, want %q — the first copy of a part must win", c.Body, "ab")
	}
	if got := r.Stats().DuplicateParts; got != 1 {
		t.Errorf("DuplicateParts = %d, want 1", got)
	}
}

// TestRestartedGroupIsNotSpliced pins a real corruption risk: a device that
// retries a message from part one must never have its abandoned parts spliced
// into the new attempt. The two grouping strategies reach that guarantee by
// different routes, so both are covered.
func TestRestartedGroupIsNotSpliced(t *testing.T) {
	t.Parallel()

	// Under msgid_total the declared total is part of the key, so a restart
	// with a different total is already a distinct group and the old one is
	// simply left to expire. Nothing is spliced because nothing is shared.
	t.Run("msgid_total_keeps_them_distinct", func(t *testing.T) {
		t.Parallel()
		r := subpackage.New(subpackage.Config{})
		if _, _, err := r.Push(part(0x0801, 1, 3, 1), []byte("old"), t0); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.Push(part(0x0801, 10, 2, 1), []byte("new"), t0); err != nil {
			t.Fatal(err)
		}
		if r.Pending() != 2 {
			t.Fatalf("Pending = %d, want 2 distinct groups", r.Pending())
		}

		c, _, err := r.Push(part(0x0801, 11, 2, 2), []byte("er"), t0)
		if err != nil {
			t.Fatal(err)
		}
		if c == nil {
			t.Fatal("restarted message did not complete")
		}
		if !bytes.Equal(c.Body, []byte("newer")) {
			t.Errorf("Body = %q, want %q — abandoned parts must not be spliced in", c.Body, "newer")
		}
	})

	// Under first_serial the key does not carry the total, so a restart lands
	// on the same key. That is where the group must be explicitly replaced
	// rather than merged.
	t.Run("first_serial_replaces", func(t *testing.T) {
		t.Parallel()
		r := subpackage.New(subpackage.Config{Key: profile.SubpackageKeyFirstSerialNo})
		if _, _, err := r.Push(part(0x0801, 1, 3, 1), []byte("old"), t0); err != nil {
			t.Fatal(err)
		}

		_, drops, err := r.Push(part(0x0801, 1, 2, 1), []byte("new"), t0)
		if err != nil {
			t.Fatal(err)
		}
		if len(drops) != 1 || drops[0].Reason != subpackage.DropReplaced {
			t.Fatalf("drops = %+v, want one replaced", drops)
		}

		c, _, err := r.Push(part(0x0801, 2, 2, 2), []byte("er"), t0)
		if err != nil {
			t.Fatal(err)
		}
		if c == nil {
			t.Fatal("restarted message did not complete")
		}
		if !bytes.Equal(c.Body, []byte("newer")) {
			t.Errorf("Body = %q, want %q — old parts must not survive a restart", c.Body, "newer")
		}
	})
}

func TestExpiryReportsMissingParts(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{TTL: time.Second})
	if _, _, err := r.Push(part(0x0801, 1, 4, 1), []byte("a"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Push(part(0x0801, 3, 4, 3), []byte("c"), t0); err != nil {
		t.Fatal(err)
	}

	if drops := r.Expire(t0.Add(500 * time.Millisecond)); len(drops) != 0 {
		t.Fatalf("expired early: %+v", drops)
	}

	drops := r.Expire(t0.Add(2 * time.Second))
	if len(drops) != 1 || drops[0].Reason != subpackage.DropExpired {
		t.Fatalf("drops = %+v, want one expired", drops)
	}
	// The missing list is exactly what a 0x8003 retransmission request carries.
	want := []uint16{2, 4}
	if len(drops[0].Missing) != len(want) {
		t.Fatalf("Missing = %v, want %v", drops[0].Missing, want)
	}
	for i := range want {
		if drops[0].Missing[i] != want[i] {
			t.Fatalf("Missing = %v, want %v", drops[0].Missing, want)
		}
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0", r.Pending())
	}
}

func TestGroupCountBoundEvictsOldest(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{MaxGroups: 2})
	for i := uint16(1); i <= 2; i++ {
		if _, _, err := r.Push(part(0x0800+i, i, 2, 1), []byte("x"), t0); err != nil {
			t.Fatal(err)
		}
	}
	if r.Pending() != 2 {
		t.Fatalf("Pending = %d, want 2", r.Pending())
	}

	_, drops, err := r.Push(part(0x0899, 99, 2, 1), []byte("y"), t0)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if len(drops) != 1 || drops[0].Reason != subpackage.DropEvicted {
		t.Fatalf("drops = %+v, want one evicted", drops)
	}
	if r.Pending() != 2 {
		t.Errorf("Pending = %d, want 2 after eviction", r.Pending())
	}
}

// TestByteBound covers the memory-exhaustion path any device on the shared APN
// can reach: a message that declares many parts and keeps sending.
func TestByteBound(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{MaxBytes: 8})
	if _, _, err := r.Push(part(0x0801, 1, 3, 1), []byte("aaaaa"), t0); err != nil {
		t.Fatal(err)
	}
	_, drops, err := r.Push(part(0x0801, 2, 3, 2), []byte("bbbbb"), t0)
	if !errors.Is(err, subpackage.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if len(drops) != 1 || drops[0].Reason != subpackage.DropTooLarge {
		t.Errorf("drops = %+v, want one too_large", drops)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0", r.Pending())
	}
}

func TestBadIndexRejected(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{})
	tests := []struct {
		name         string
		total, index uint16
		wantErr      error
	}{
		{name: "zero_total", total: 0, index: 1, wantErr: subpackage.ErrBadIndex},
		{name: "zero_index", total: 3, index: 0, wantErr: subpackage.ErrBadIndex},
		{name: "index_past_total", total: 3, index: 4, wantErr: subpackage.ErrBadIndex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := r.Push(part(0x0801, 1, tt.total, tt.index), []byte("x"), t0); !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestTooManyPartsRejected(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{MaxParts: 4})
	if _, _, err := r.Push(part(0x0801, 1, 100, 1), []byte("x"), t0); !errors.Is(err, subpackage.ErrTooManyParts) {
		t.Errorf("err = %v, want ErrTooManyParts", err)
	}
}

// TestFirstSerialGroupingStrategy covers the vendor disagreement this package
// exists to absorb: some firmware identifies a group by its first frame's
// serial number rather than by the message id and total.
func TestFirstSerialGroupingStrategy(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{Key: profile.SubpackageKeyFirstSerialNo})

	// Two concurrent messages of the same id and total, distinguished only by
	// their serial runs. Under the msgid_total strategy these would merge.
	if _, _, err := r.Push(part(0x0801, 500, 2, 1), []byte("A"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Push(part(0x0801, 700, 2, 1), []byte("B"), t0); err != nil {
		t.Fatal(err)
	}
	if r.Pending() != 2 {
		t.Fatalf("Pending = %d, want 2 distinct groups", r.Pending())
	}

	c1, _, err := r.Push(part(0x0801, 501, 2, 2), []byte("1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	c2, _, err := r.Push(part(0x0801, 701, 2, 2), []byte("2"), t0)
	if err != nil {
		t.Fatal(err)
	}

	if c1 == nil || !bytes.Equal(c1.Body, []byte("A1")) {
		t.Errorf("first message = %v, want body A1", c1)
	}
	if c2 == nil || !bytes.Equal(c2.Body, []byte("B2")) {
		t.Errorf("second message = %v, want body B2", c2)
	}
}

// TestPendingRetransmits checks both halves of the contract: the request is
// produced when the profile says the firmware honours 0x8003, and suppressed
// when it does not.
func TestPendingRetransmits(t *testing.T) {
	t.Parallel()

	t.Run("honoured", func(t *testing.T) {
		t.Parallel()
		r := subpackage.New(subpackage.Config{TTL: 10 * time.Second, RequestRetransmit: true})
		if _, _, err := r.Push(part(0x0801, 42, 3, 1), []byte("a"), t0); err != nil {
			t.Fatal(err)
		}

		if got := r.PendingRetransmits(t0.Add(time.Second), 2*time.Second); len(got) != 0 {
			t.Errorf("asked too early: %+v", got)
		}
		got := r.PendingRetransmits(t0.Add(5*time.Second), 2*time.Second)
		if len(got) != 1 {
			t.Fatalf("requests = %+v, want 1", got)
		}
		if got[0].OriginalSerial != 42 {
			t.Errorf("OriginalSerial = %d, want 42", got[0].OriginalSerial)
		}
		if len(got[0].Missing) != 2 || got[0].Missing[0] != 2 || got[0].Missing[1] != 3 {
			t.Errorf("Missing = %v, want [2 3]", got[0].Missing)
		}
	})

	t.Run("not_honoured", func(t *testing.T) {
		t.Parallel()
		// Asking firmware that does not understand 0x8003 wastes a round trip
		// and on some vendors provokes a reset.
		r := subpackage.New(subpackage.Config{TTL: 10 * time.Second, RequestRetransmit: false})
		if _, _, err := r.Push(part(0x0801, 42, 3, 1), []byte("a"), t0); err != nil {
			t.Fatal(err)
		}
		if got := r.PendingRetransmits(t0.Add(5*time.Second), time.Second); got != nil {
			t.Errorf("requests = %+v, want none when the profile says 0x8003 is unsupported", got)
		}
	})
}

func TestFromProfile(t *testing.T) {
	t.Parallel()

	p, err := profile.Compile(profile.Profile{
		ID:     "test",
		Status: profile.StatusCandidate,
		Transport: profile.Transport{
			HeaderDialect: profile.DialectAuto,
			Timezone:      "UTC",
			Strings:       profile.EncodingGBK,
			Subpackage: profile.Subpackage{
				Key:        profile.SubpackageKeyFirstSerialNo,
				TTL:        5 * time.Second,
				Retransmit: true,
				MaxGroups:  2,
				MaxBytes:   1024,
			},
		},
		SMS: profile.SMS{Commands: unsupportedSMS()},
	})
	if err != nil {
		t.Fatalf("compile profile: %v", err)
	}

	r := subpackage.New(subpackage.FromProfile(p))
	// The profile's grouping strategy must actually take effect.
	if _, _, perr := r.Push(part(0x0801, 500, 2, 1), []byte("A"), t0); perr != nil {
		t.Fatal(perr)
	}
	if _, _, perr := r.Push(part(0x0801, 700, 2, 1), []byte("B"), t0); perr != nil {
		t.Fatal(perr)
	}
	if r.Pending() != 2 {
		t.Errorf("Pending = %d, want 2 — the profile's first_serial strategy was not applied", r.Pending())
	}
}

func TestReset(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{})
	if _, _, err := r.Push(part(0x0801, 1, 2, 1), []byte("a"), t0); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if r.Pending() != 0 {
		t.Errorf("Pending = %d after Reset, want 0", r.Pending())
	}
}

func TestDropReasonString(t *testing.T) {
	t.Parallel()

	for _, d := range []subpackage.DropReason{
		subpackage.DropNone, subpackage.DropExpired,
		subpackage.DropEvicted, subpackage.DropTooLarge, subpackage.DropReplaced,
	} {
		if d.String() == "" {
			t.Errorf("DropReason(%d).String() is empty", d)
		}
	}
	if subpackage.DropReason(99).String() == "" {
		t.Error("an undefined DropReason rendered empty")
	}
}

func TestStatsAccumulate(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{TTL: time.Second})
	if _, _, err := r.Push(part(0x0801, 1, 2, 1), []byte("a"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Push(part(0x0801, 2, 2, 2), []byte("b"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Push(part(0x0802, 3, 2, 1), []byte("c"), t0); err != nil {
		t.Fatal(err)
	}
	r.Expire(t0.Add(2 * time.Second))

	s := r.Stats()
	if s.GroupsCompleted != 1 {
		t.Errorf("GroupsCompleted = %d, want 1", s.GroupsCompleted)
	}
	if s.GroupsDropped != 1 {
		t.Errorf("GroupsDropped = %d, want 1", s.GroupsDropped)
	}
	if s.BytesCompleted != 2 {
		t.Errorf("BytesCompleted = %d, want 2", s.BytesCompleted)
	}
	if s.DropsByReason[subpackage.DropExpired] != 1 {
		t.Errorf("expired drops = %d, want 1", s.DropsByReason[subpackage.DropExpired])
	}
}

// TestConcurrentPush exercises the lock discipline: frames arrive on a
// connection goroutine while expiry runs from the reap loop.
func TestConcurrentPush(t *testing.T) {
	t.Parallel()

	r := subpackage.New(subpackage.Config{MaxGroups: 64, TTL: time.Hour})
	done := make(chan struct{})

	go func() {
		defer close(done)
		for i := range 200 {
			id := uint16(0x0800 + i%16)
			if _, _, err := r.Push(part(id, uint16(i), 2, 1), []byte("x"), t0); err != nil {
				continue // bounds are expected to bite; the race detector is the point
			}
		}
	}()
	for range 200 {
		r.Expire(t0)
		_ = r.Pending()
		_ = r.Stats()
	}
	<-done
}

func unsupportedSMS() map[canonical.CommandKind]profile.SMSCommand {
	m := make(map[canonical.CommandKind]profile.SMSCommand)
	for _, k := range profile.SMSCommandSet() {
		m[k] = profile.SMSCommand{Unsupported: true, Reason: "test"}
	}
	return m
}
