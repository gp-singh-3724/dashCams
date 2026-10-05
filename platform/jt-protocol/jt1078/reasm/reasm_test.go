package reasm_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
)

var t0 = time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)

const testTerminal = "00000861234567890123"

// frag builds one media packet.
func frag(seq uint16, ts uint64, f packet.Fragment, body string) packet.Packet {
	return packet.Packet{
		Sequence:       seq,
		TerminalID:     testTerminal,
		LogicalChannel: 1,
		DataType:       packet.DataTypeIFrame,
		PayloadType:    packet.PayloadTypeH264,
		Fragment:       f,
		Timestamp:      ts,
		Body:           []byte(body),
	}
}

func TestAtomicCompletesImmediately(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	u, drops, err := r.Push(frag(1, 1000, packet.FragmentAtomic, "whole-frame"), t0)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if len(drops) != 0 {
		t.Errorf("drops = %v, want none", drops)
	}
	if u == nil {
		t.Fatal("atomic packet did not complete a unit")
	}
	if string(u.Data) != "whole-frame" {
		t.Errorf("Data = %q", u.Data)
	}
	if u.Fragments != 1 {
		t.Errorf("Fragments = %d, want 1", u.Fragments)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0", r.Pending())
	}
}

func TestInOrderReassembly(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	seq := []struct {
		f    packet.Fragment
		body string
	}{
		{packet.FragmentFirst, "aaa"},
		{packet.FragmentMiddle, "bbb"},
		{packet.FragmentMiddle, "ccc"},
		{packet.FragmentLast, "ddd"},
	}

	var got *reasm.Unit
	for i, s := range seq {
		u, drops, err := r.Push(frag(uint16(i), 1000, s.f, s.body), t0)
		if err != nil {
			t.Fatalf("fragment %d: %v", i, err)
		}
		if len(drops) != 0 {
			t.Fatalf("fragment %d produced drops %v", i, drops)
		}
		if i < len(seq)-1 && u != nil {
			t.Fatalf("fragment %d completed a unit early", i)
		}
		got = u
	}

	if got == nil {
		t.Fatal("last fragment did not complete the unit")
	}
	if string(got.Data) != "aaabbbcccddd" {
		t.Errorf("Data = %q, want %q", got.Data, "aaabbbcccddd")
	}
	if got.Fragments != 4 {
		t.Errorf("Fragments = %d, want 4", got.Fragments)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0 after completion", r.Pending())
	}
}

// TestSequenceGapDropsUnit is the most important rule in the package. A
// truncated access unit is worse than a missing one: the muxer accepts it and
// the player stalls forever. A gap must abandon the unit, not bridge it.
func TestSequenceGapDropsUnit(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	if _, _, err := r.Push(frag(0, 1000, packet.FragmentFirst, "aaa"), t0); err != nil {
		t.Fatalf("first: %v", err)
	}

	// Sequence 1 is lost; 2 arrives next.
	u, drops, err := r.Push(frag(2, 1000, packet.FragmentLast, "ccc"), t0)
	if err != nil {
		t.Fatalf("push after gap: %v", err)
	}
	if u != nil {
		t.Fatalf("a unit was emitted across a sequence gap: %q", u.Data)
	}
	if len(drops) != 1 || drops[0].Reason != reasm.DropSequenceGap {
		t.Fatalf("drops = %+v, want one sequence_gap", drops)
	}
	if drops[0].BytesLost != 3 {
		t.Errorf("BytesLost = %d, want 3", drops[0].BytesLost)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0 after dropping", r.Pending())
	}
}

func TestOrphanFragmentReported(t *testing.T) {
	t.Parallel()

	// A middle fragment with no opener: what every mid-frame reconnect looks
	// like. It must be counted, not treated as a fatal error.
	r := reasm.New(reasm.Config{})
	u, drops, err := r.Push(frag(5, 1000, packet.FragmentMiddle, "orphan"), t0)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if u != nil {
		t.Error("an orphan fragment produced a unit")
	}
	if len(drops) != 1 || drops[0].Reason != reasm.DropOutOfOrder {
		t.Errorf("drops = %+v, want one out_of_order", drops)
	}
}

func TestInterleavedChannels(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	mk := func(ch uint8, seq uint16, f packet.Fragment, s string) packet.Packet {
		p := frag(seq, 2000, f, s)
		p.LogicalChannel = ch
		return p
	}

	// Two channels fragmenting at the same timestamp must not merge.
	if _, _, err := r.Push(mk(1, 0, packet.FragmentFirst, "one-"), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Push(mk(2, 0, packet.FragmentFirst, "two-"), t0); err != nil {
		t.Fatal(err)
	}
	u1, _, err := r.Push(mk(1, 1, packet.FragmentLast, "A"), t0)
	if err != nil {
		t.Fatal(err)
	}
	u2, _, err := r.Push(mk(2, 1, packet.FragmentLast, "B"), t0)
	if err != nil {
		t.Fatal(err)
	}

	if u1 == nil || string(u1.Data) != "one-A" {
		t.Errorf("channel 1 unit = %v", u1)
	}
	if u2 == nil || string(u2.Data) != "two-B" {
		t.Errorf("channel 2 unit = %v", u2)
	}
}

func TestExpiry(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{TTL: time.Second})
	if _, _, err := r.Push(frag(0, 1000, packet.FragmentFirst, "aaa"), t0); err != nil {
		t.Fatal(err)
	}
	if r.Pending() != 1 {
		t.Fatalf("Pending = %d, want 1", r.Pending())
	}

	if drops := r.Expire(t0.Add(500 * time.Millisecond)); len(drops) != 0 {
		t.Errorf("expired early: %+v", drops)
	}
	drops := r.Expire(t0.Add(2 * time.Second))
	if len(drops) != 1 || drops[0].Reason != reasm.DropExpired {
		t.Fatalf("drops = %+v, want one expired", drops)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0", r.Pending())
	}
}

// TestUnitSizeBound covers the memory-exhaustion path a misbehaving device on
// the shared APN can reach: a unit that never ends.
func TestUnitSizeBound(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{MaxUnitBytes: 16})
	if _, _, err := r.Push(frag(0, 1000, packet.FragmentFirst, "aaaaaaaa"), t0); err != nil {
		t.Fatal(err)
	}
	_, drops, err := r.Push(frag(1, 1000, packet.FragmentMiddle, "bbbbbbbbbbbb"), t0)
	if !errors.Is(err, reasm.ErrUnitTooLarge) {
		t.Fatalf("err = %v, want ErrUnitTooLarge", err)
	}
	if len(drops) != 1 || drops[0].Reason != reasm.DropTooLarge {
		t.Errorf("drops = %+v, want one too_large", drops)
	}
	if r.Pending() != 0 {
		t.Errorf("Pending = %d, want 0", r.Pending())
	}
}

func TestUnitCountBoundEvictsOldest(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{MaxUnits: 2})
	for i := range 2 {
		p := frag(uint16(i*10), uint64(1000+i), packet.FragmentFirst, "x")
		if _, _, err := r.Push(p, t0); err != nil {
			t.Fatal(err)
		}
	}
	if r.Pending() != 2 {
		t.Fatalf("Pending = %d, want 2", r.Pending())
	}

	_, drops, err := r.Push(frag(30, 3000, packet.FragmentFirst, "y"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(drops) != 1 || drops[0].Reason != reasm.DropEvicted {
		t.Fatalf("drops = %+v, want one evicted", drops)
	}
	if drops[0].TimestampMS != 1000 {
		t.Errorf("evicted timestamp %d, want the oldest (1000)", drops[0].TimestampMS)
	}
	if r.Pending() != 2 {
		t.Errorf("Pending = %d, want 2 after eviction", r.Pending())
	}
}

func TestChannelBound(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{MaxChannels: 2})
	for ch := range 2 {
		p := frag(0, 1000, packet.FragmentAtomic, "x")
		p.LogicalChannel = uint8(ch)
		if _, _, err := r.Push(p, t0); err != nil {
			t.Fatal(err)
		}
	}
	p := frag(0, 1000, packet.FragmentAtomic, "x")
	p.LogicalChannel = 99
	if _, _, err := r.Push(p, t0); !errors.Is(err, reasm.ErrTooManyChannels) {
		t.Errorf("err = %v, want ErrTooManyChannels", err)
	}
}

func TestPassThroughIsNotAUnit(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	p := frag(0, 0, packet.FragmentAtomic, "vendor-blob")
	p.DataType = packet.DataTypePassThrough

	u, drops, err := r.Push(p, t0)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if u != nil {
		t.Error("pass-through data was emitted as a media unit")
	}
	if len(drops) != 0 {
		t.Errorf("drops = %+v, want none", drops)
	}
}

func TestStatsAttributeDrops(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	push := func(p packet.Packet) {
		t.Helper()
		if _, _, err := r.Push(p, t0); err != nil {
			t.Fatalf("Push: %v", err)
		}
	}
	push(frag(0, 1000, packet.FragmentFirst, "aaa"))
	push(frag(9, 1000, packet.FragmentLast, "bbb")) // sequence gap
	push(frag(0, 2000, packet.FragmentAtomic, "cc"))

	s := r.Stats()
	if s.PacketsIn != 3 {
		t.Errorf("PacketsIn = %d, want 3", s.PacketsIn)
	}
	if s.UnitsCompleted != 1 {
		t.Errorf("UnitsCompleted = %d, want 1", s.UnitsCompleted)
	}
	if s.UnitsDropped != 1 {
		t.Errorf("UnitsDropped = %d, want 1", s.UnitsDropped)
	}
	if s.DropsByReason[reasm.DropSequenceGap] != 1 {
		t.Errorf("sequence_gap drops = %d, want 1", s.DropsByReason[reasm.DropSequenceGap])
	}
	if s.BytesCompleted != 2 {
		t.Errorf("BytesCompleted = %d, want 2", s.BytesCompleted)
	}
}

// TestRestartedFrameIsAttributed is the regression test for bytes vanishing
// with the statistics reporting a healthy channel.
//
// A repeated first fragment under the same key replaced the partial unit
// outright, discarding everything accumulated for the previous attempt with no
// Drop returned, no UnitsDropped and no DropsByReason entry — 1800 bytes gone
// while Stats said UnitsDropped=0. That contradicts this package's stated rule
// that every drop is attributed, and it hides loss in the direction that
// matters: "video is choppy" with a clean drop count points the investigation
// at everything except the reassembler.
func TestRestartedFrameIsAttributed(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	if _, _, err := r.Push(frag(0, 1000, packet.FragmentFirst, "aaaaaa"), t0); err != nil {
		t.Fatalf("first: %v", err)
	}
	if _, _, err := r.Push(frag(1, 1000, packet.FragmentMiddle, "bbbbbb"), t0); err != nil {
		t.Fatalf("middle: %v", err)
	}

	// The sender gives up and restarts the same frame.
	u, drops, err := r.Push(frag(7, 1000, packet.FragmentFirst, "cc"), t0)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if u != nil {
		t.Errorf("a restarted frame emitted a unit: %q", u.Data)
	}
	if len(drops) != 1 || drops[0].Reason != reasm.DropRestarted {
		t.Fatalf("drops = %+v, want one restarted", drops)
	}
	if drops[0].BytesLost != 12 {
		t.Errorf("BytesLost = %d, want the 12 bytes the abandoned attempt held", drops[0].BytesLost)
	}

	s := r.Stats()
	if s.UnitsDropped != 1 {
		t.Errorf("UnitsDropped = %d, want 1; discarded bytes must be counted", s.UnitsDropped)
	}
	if s.DropsByReason[reasm.DropRestarted] != 1 {
		t.Errorf("restarted drops = %d, want 1", s.DropsByReason[reasm.DropRestarted])
	}

	// The restart itself is still a valid opener: the new attempt completes.
	if _, _, err = r.Push(frag(8, 1000, packet.FragmentLast, "dd"), t0); err != nil {
		t.Fatalf("last: %v", err)
	}
	if s = r.Stats(); s.UnitsCompleted != 1 {
		t.Errorf("UnitsCompleted = %d, want 1; the restarted frame must still finish", s.UnitsCompleted)
	}
}

// TestOneLostPacketIsOneDroppedUnit is the regression test for a drop rate
// inflated by roughly the fragment count of a frame.
//
// A 1080p key frame arrives as dozens of packets. Losing one killed the unit —
// correctly, once — and then every remaining fragment arrived with nothing to
// attach to and was counted as another dropped unit. One lost packet in a
// 51-fragment frame reported UnitsDropped=49, so a 2% link loss read as a
// catastrophically broken channel and the number stopped being usable for the
// one thing it exists for: telling a lossy link apart from a stalled sender.
func TestOneLostPacketIsOneDroppedUnit(t *testing.T) {
	t.Parallel()

	const fragments = 51

	r := reasm.New(reasm.Config{})
	if _, _, err := r.Push(frag(0, 1000, packet.FragmentFirst, "aa"), t0); err != nil {
		t.Fatalf("first: %v", err)
	}

	// Sequence 1 never arrives. Everything from 2 onwards does, as it would on
	// a real connection: the sender does not know the packet was lost.
	var reported []reasm.Drop
	for seq := 2; seq < fragments; seq++ {
		f := packet.FragmentMiddle
		if seq == fragments-1 {
			f = packet.FragmentLast
		}
		u, drops, err := r.Push(frag(uint16(seq), 1000, f, "bb"), t0)
		if err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
		if u != nil {
			t.Fatalf("seq %d emitted a unit across a hole: %q", seq, u.Data)
		}
		reported = append(reported, drops...)
	}

	if len(reported) != 1 || reported[0].Reason != reasm.DropSequenceGap {
		t.Fatalf("reported drops = %+v, want exactly one sequence_gap for one lost packet", reported)
	}

	s := r.Stats()
	if s.UnitsDropped != 1 {
		t.Errorf("UnitsDropped = %d, want 1; one lost packet loses one unit however many "+
			"fragments of it keep arriving", s.UnitsDropped)
	}
	if s.DropsByReason[reasm.DropOutOfOrder] != 0 {
		t.Errorf("out_of_order drops = %d, want 0; the stragglers belong to a unit already counted",
			s.DropsByReason[reasm.DropOutOfOrder])
	}

	// A genuinely new frame is still counted: absorbing stragglers must not
	// deafen the reassembler to the next real loss.
	if _, _, err := r.Push(frag(80, 2000, packet.FragmentMiddle, "zz"), t0); err != nil {
		t.Fatalf("new frame orphan: %v", err)
	}
	if s = r.Stats(); s.UnitsDropped != 2 {
		t.Errorf("UnitsDropped = %d, want 2 after an orphan of a different frame", s.UnitsDropped)
	}
}

// TestUndefinedFragmentIsRejectedAndCounted pins the last silent discard.
//
// A fragment nibble outside 0-3 names neither a start, a middle nor an end, so
// there is no correct place to put the packet's bytes. It used to return
// (nil, nil, nil): no error, no drop, no stat, and the payload simply gone.
func TestUndefinedFragmentIsRejectedAndCounted(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	u, drops, err := r.Push(frag(0, 1000, packet.Fragment(9), "lost-bytes"), t0)
	if !errors.Is(err, reasm.ErrInvalidFragment) {
		t.Fatalf("err = %v, want ErrInvalidFragment", err)
	}
	if u != nil || len(drops) != 0 {
		t.Errorf("u = %v, drops = %+v; a rejected packet completes and abandons nothing", u, drops)
	}
	if s := r.Stats(); s.PacketsRejected != 1 {
		t.Errorf("PacketsRejected = %d, want 1", s.PacketsRejected)
	}
	// It is a rejected packet, not an abandoned unit: conflating the two would
	// make a device with a bad nibble read as a lossy link.
	if s := r.Stats(); s.UnitsDropped != 0 {
		t.Errorf("UnitsDropped = %d, want 0", s.UnitsDropped)
	}
}

func TestReset(t *testing.T) {
	t.Parallel()

	r := reasm.New(reasm.Config{})
	if _, _, err := r.Push(frag(0, 1000, packet.FragmentFirst, "aaa"), t0); err != nil {
		t.Fatalf("Push: %v", err)
	}
	r.Reset()
	if r.Pending() != 0 {
		t.Errorf("Pending = %d after Reset, want 0", r.Pending())
	}
}

// FuzzReassemble asserts the two properties the media plane depends on:
// arbitrary fragment sequences never panic, and reassembly state stays
// bounded no matter what a device sends.
func FuzzReassemble(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3}, uint8(4))
	f.Add([]byte{3, 3, 3, 3}, uint8(2))
	f.Add([]byte{}, uint8(1))

	f.Fuzz(func(t *testing.T, script []byte, channels uint8) {
		r := reasm.New(reasm.Config{MaxUnits: 2, MaxUnitBytes: 4096, MaxChannels: 4})
		if channels == 0 {
			channels = 1
		}

		for i, b := range script {
			p := packet.Packet{
				Sequence:       uint16(i),
				TerminalID:     testTerminal,
				LogicalChannel: b % channels,
				DataType:       packet.DataType(b % 5),
				Fragment:       packet.Fragment(b % 4),
				Timestamp:      uint64(b),
				Body:           bytes.Repeat([]byte{b}, int(b%64)),
			}
			u, _, _ := r.Push(p, t0.Add(time.Duration(i)*time.Millisecond)) //nolint:errcheck // bound-checking only
			if u != nil && len(u.Data) > 4096 {
				t.Fatalf("emitted unit of %d bytes, over the configured bound", len(u.Data))
			}
		}

		if got := r.Pending(); got > 2 {
			t.Fatalf("Pending = %d, over the configured MaxUnits of 2", got)
		}
		r.Expire(t0.Add(time.Hour))
		if got := r.Pending(); got != 0 {
			t.Fatalf("Pending = %d after expiring everything, want 0", got)
		}
	})
}
