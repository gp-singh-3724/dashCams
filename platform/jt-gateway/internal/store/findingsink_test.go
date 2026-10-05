package store

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

func newTestFindingSink(t *testing.T, db *fakeDB, cfg FindingSinkConfig) (*FindingSink, *clock.Fake) {
	t.Helper()
	st, clk := newTestStore(t, db)
	cfg.Store = st
	cfg.Clock = clk
	cfg.Logger = quietLogger()
	sink, err := NewFindingSink(cfg)
	if err != nil {
		t.Fatalf("NewFindingSink: %v", err)
	}
	return sink, clk
}

// unknownTLV is the finding a vendor's undocumented extra produces, which is
// the case this sink exists for.
func unknownTLV(id int) protocol.Finding {
	return protocol.Finding{
		Kind:   protocol.FindingKindUnknownTLV,
		Key:    "tlv:0x" + strconv.FormatInt(int64(id), 16),
		Detail: "4 bytes",
		Offset: -1,
	}
}

func TestFindingSinkCoalescesIntoOneRowWithACount(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestFindingSink(t, db, FindingSinkConfig{FlushInterval: time.Hour})
	ctx := testContext(t)

	// The same finding ten thousand times must not become ten thousand rows.
	for range 10000 {
		sink.Record(ctx, string(testIMEI), "sess-1", unknownTLV(0xE7))
	}
	if got := sink.Stats().Pending; got != 1 {
		t.Fatalf("pending = %d, want 1 coalesced entry", got)
	}
	if err := sink.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	batches := db.batchesMatching("INSERT INTO protocol_finding")
	if len(batches) != 1 || len(batches[0]) != 1 {
		t.Fatalf("wrote %v, want a single upsert", batches)
	}
	// tenant, imei, session, kind, key, detail, first_seen, last_seen, count
	if got := batches[0][0].Args[8]; got != int64(10000) {
		t.Errorf("count = %v, want 10000", got)
	}
	st := sink.Stats()
	if st.Recorded != 10000 || st.Coalesced != 9999 {
		t.Errorf("stats = %+v, want 10000 recorded and 9999 coalesced", st)
	}
}

func TestFindingSinkSeparatesKeysAndDevices(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestFindingSink(t, db, FindingSinkConfig{FlushInterval: time.Hour})
	ctx := testContext(t)

	sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE7))
	sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE8))
	sink.Record(ctx, "860999999999999", "s", unknownTLV(0xE7))
	// A pre-authentication finding has no identity at all, which is exactly
	// the kind worth keeping.
	sink.Record(ctx, "", "s", protocol.Finding{
		Kind: protocol.FindingKindChecksumMismatch,
		Key:  "frame",
	})
	// An empty key cannot be grouped and is refused rather than stored under
	// the empty string.
	sink.Record(ctx, string(testIMEI), "s", protocol.Finding{Kind: protocol.FindingKindQuirkObserved})

	if got := sink.Stats().Pending; got != 4 {
		t.Fatalf("pending = %d, want 4 distinct findings", got)
	}
	if err := sink.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if n := db.batchRowsMatching("INSERT INTO protocol_finding"); n != 4 {
		t.Errorf("wrote %d upserts, want 4", n)
	}
}

func TestFindingSinkFlushesOnInterval(t *testing.T) {
	db := newFakeDB()
	flushed := make(chan call, 8)
	db.BatchExecFn = func(_ int, c call) (pgconn.CommandTag, error) {
		flushed <- c
		return okTag(), nil
	}
	sink, clk := newTestFindingSink(t, db, FindingSinkConfig{
		FlushInterval: 5 * time.Second,
		// Far above what the test records, so only the timer can flush.
		FlushKeys: 1000,
	})
	ctx := testContext(t)
	sink.Start(ctx)
	waitClosed(t, sink.Ready(), "finding sink ready")

	sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE7))
	if n := db.batchRowsMatching("protocol_finding"); n != 0 {
		t.Fatalf("wrote %d rows before the interval elapsed", n)
	}

	clk.Advance(5 * time.Second)

	c := waitFor(t, flushed, "interval flush")
	if got := c.Args[4]; got != "tlv:0xe7" {
		t.Errorf("flushed key = %v", got)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestFindingSinkFlushesOnKeyCardinality(t *testing.T) {
	db := newFakeDB()
	flushed := make(chan call, 32)
	db.BatchExecFn = func(_ int, c call) (pgconn.CommandTag, error) {
		flushed <- c
		return okTag(), nil
	}
	sink, _ := newTestFindingSink(t, db, FindingSinkConfig{
		FlushInterval: time.Hour,
		FlushKeys:     3,
	})
	ctx := testContext(t)
	sink.Start(ctx)
	waitClosed(t, sink.Ready(), "finding sink ready")

	for i := range 3 {
		sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE0+i))
	}
	for range 3 {
		waitFor(t, flushed, "cardinality flush")
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestFindingSinkDropsBeyondKeyCap(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestFindingSink(t, db, FindingSinkConfig{
		FlushInterval: time.Hour,
		MaxKeys:       2,
		FlushKeys:     1000,
	})
	ctx := testContext(t)

	// A device emitting adversarial keys must not grow the map without bound.
	for i := range 10 {
		sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xA0+i))
	}
	st := sink.Stats()
	if st.Pending != 2 {
		t.Errorf("pending = %d, want the cap of 2", st.Pending)
	}
	if st.Dropped != 8 {
		t.Errorf("Dropped = %d, want 8", st.Dropped)
	}
	// Occurrences of an already-known key still count after the cap is hit:
	// the cap bounds cardinality, not throughput.
	sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xA0))
	if got := sink.Stats().Coalesced; got != 1 {
		t.Errorf("Coalesced = %d, want 1", got)
	}
}

func TestFindingSinkCloseFlushes(t *testing.T) {
	t.Run("never started", func(t *testing.T) {
		db := newFakeDB()
		sink, _ := newTestFindingSink(t, db, FindingSinkConfig{FlushInterval: time.Hour})
		ctx := testContext(t)
		sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE7))
		if err := sink.Close(ctx); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if n := db.batchRowsMatching("protocol_finding"); n != 1 {
			t.Errorf("wrote %d rows on close, want 1", n)
		}
	})

	t.Run("running", func(t *testing.T) {
		db := newFakeDB()
		sink, _ := newTestFindingSink(t, db, FindingSinkConfig{FlushInterval: time.Hour, FlushKeys: 1000})
		ctx := testContext(t)
		sink.Start(ctx)
		waitClosed(t, sink.Ready(), "finding sink ready")
		sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE7))
		if err := sink.Close(ctx); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if n := db.batchRowsMatching("protocol_finding"); n != 1 {
			t.Errorf("wrote %d rows on close, want 1", n)
		}
	})
}

func TestFindingSinkIgnoresRecordAfterClose(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestFindingSink(t, db, FindingSinkConfig{FlushInterval: time.Hour})
	ctx := testContext(t)
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE7))
	if got := sink.Stats().Recorded; got != 0 {
		t.Errorf("Recorded = %d after close, want 0", got)
	}
}

func TestFindingSinkCountsFlushErrors(t *testing.T) {
	db := newFakeDB()
	boom := errors.New("relation does not exist")
	db.BatchExecFn = func(int, call) (pgconn.CommandTag, error) { return pgconn.CommandTag{}, boom }

	sink, _ := newTestFindingSink(t, db, FindingSinkConfig{FlushInterval: time.Hour})
	ctx := testContext(t)
	sink.Record(ctx, string(testIMEI), "s", unknownTLV(0xE7))
	if err := sink.Flush(ctx); !errors.Is(err, boom) {
		t.Fatalf("Flush = %v, want the underlying failure", err)
	}
	if got := sink.Stats().FlushErrors; got != 1 {
		t.Errorf("FlushErrors = %d, want 1", got)
	}
}

func TestFindingKindNames(t *testing.T) {
	cases := map[protocol.FindingKind]string{
		protocol.FindingKindUnspecified:      "unspecified",
		protocol.FindingKindUnknownMessage:   "unknown_message",
		protocol.FindingKindUnknownTLV:       "unknown_tlv",
		protocol.FindingKindUnmappedAlarm:    "unmapped_alarm",
		protocol.FindingKindAmbiguousDialect: "ambiguous_dialect",
		protocol.FindingKindChecksumMismatch: "checksum_mismatch",
		protocol.FindingKindMalformedBody:    "malformed_body",
		protocol.FindingKindQuirkObserved:    "quirk_observed",
		protocol.FindingKind(200):            "unspecified",
	}
	for in, want := range cases {
		if got := FindingKindName(in); got != want {
			t.Errorf("FindingKindName(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestNewFindingSinkRejectsNilStore(t *testing.T) {
	if _, err := NewFindingSink(FindingSinkConfig{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("NewFindingSink(nil store) = %v, want ErrInvalidArgument", err)
	}
}
