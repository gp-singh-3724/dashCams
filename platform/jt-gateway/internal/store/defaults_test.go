package store

import (
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// TestAlarmSourceNamesCoverEverySource pins the labels written to the alarms
// table. The column has no CHECK constraint, so an out-of-range source is
// stored verbatim as "AlarmSource(200)" rather than collapsed to
// "unspecified": such a value can only come from a decoder bug, and burying it
// under the same label a legitimately-unknown origin uses would make that bug
// invisible in exactly the table an audit would look at.
func TestAlarmSourceNamesCoverEverySource(t *testing.T) {
	cases := map[canonical.AlarmSource]string{
		canonical.AlarmSourceUnspecified: LabelUnspecified,
		canonical.AlarmSourceStatusWord:  alarmSourceStatusWord,
		canonical.AlarmSourceExtendedTLV: "extended_tlv",
		canonical.AlarmSourcePassthrough: "passthrough",
		canonical.AlarmSourceSMS:         "sms",
		canonical.AlarmSourceDerived:     alarmSourceDerived,
		canonical.AlarmSource(200):       "AlarmSource(200)",
	}
	for in, want := range cases {
		if got := in.String(); got != want {
			t.Errorf("AlarmSource(%d).String() = %q, want %q", uint8(in), got, want)
		}
	}
}

func TestStoreDefaultsWhenUnconfigured(t *testing.T) {
	// A nil clock and logger must not be a nil dereference at the first write:
	// this is the shape a bring-up rig constructs the store in.
	st, err := New(Config{DB: newFakeDB()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if st.TenantID() != DefaultTenantID {
		t.Errorf("TenantID = %q", st.TenantID())
	}
	if err = st.UpsertDevice(testContext(t), Device{IMEI: testIMEI}); err != nil {
		t.Errorf("UpsertDevice with defaulted clock and logger: %v", err)
	}
}

func TestSinkDefaultsWhenUnconfigured(t *testing.T) {
	st, _ := newTestStore(t, newFakeDB())

	ev, err := NewEventSink(EventSinkConfig{Store: st})
	if err != nil {
		t.Fatalf("NewEventSink: %v", err)
	}
	if ev.batch != DefaultBatchSize || ev.interval != DefaultFlushInterval {
		t.Errorf("event sink defaults = %d, %v", ev.batch, ev.interval)
	}
	if cap(ev.queue) != DefaultQueueDepth || ev.shutdown != DefaultShutdownFlush {
		t.Errorf("event sink queue = %d, shutdown = %v", cap(ev.queue), ev.shutdown)
	}

	fs, err := NewFindingSink(FindingSinkConfig{Store: st})
	if err != nil {
		t.Fatalf("NewFindingSink: %v", err)
	}
	if fs.interval != DefaultFindingFlushInterval || fs.maxKeys != DefaultMaxFindingKeys {
		t.Errorf("finding sink defaults = %v, %d", fs.interval, fs.maxKeys)
	}
	if fs.trigger != DefaultFindingFlushKeys {
		t.Errorf("finding sink flush trigger = %d", fs.trigger)
	}
}

func TestEventSinkReportsDropBurstsOnce(t *testing.T) {
	db := newFakeDB()
	sink, _ := newTestSink(t, db, EventSinkConfig{QueueDepth: 1, BatchSize: 100})
	ctx := testContext(t)

	for i := range 4 {
		if err := sink.Publish(ctx, positionEvent(uint16(i))); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	if got := sink.Stats().Dropped; got != 3 {
		t.Fatalf("Dropped = %d, want 3", got)
	}
	// The final flush reports the burst, and reports it once. A line per
	// dropped event would take the log pipeline down alongside the database.
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if sink.reportedDrops != 3 {
		t.Errorf("reported %d drops, want 3", sink.reportedDrops)
	}
}

func TestCredentialLookupsReportMissing(t *testing.T) {
	creds := newTestCredentials(t, newCredentialFake())
	ctx := testContext(t)

	if _, err := creds.Credential(ctx, string(testIMEI)); err == nil {
		t.Error("Credential for an unenrolled device returned nil error")
	}
	if _, err := creds.Credential(ctx, "no-digits"); err == nil {
		t.Error("Credential accepted a digitless terminal id")
	}
	if _, err := creds.CredentialHistory(ctx, "no-digits", 10); err == nil {
		t.Error("CredentialHistory accepted a digitless terminal id")
	}
	if err := creds.Revoke(ctx, "no-digits", "x"); err == nil {
		t.Error("Revoke accepted a digitless terminal id")
	}
}

func TestGenesisHashShape(t *testing.T) {
	// The genesis must be a well-formed digest so a verifier cannot confuse
	// "chain starts here" with "field was left empty".
	if len(GenesisHash) != 64 {
		t.Errorf("GenesisHash is %d chars, want 64", len(GenesisHash))
	}
	rec := AuditRecord{TS: epoch, Actor: ActorGateway, Action: ActionCredentialRevoke}
	h, err := AuditHash(GenesisHash, rec)
	if err != nil {
		t.Fatalf("AuditHash: %v", err)
	}
	if len(h) != 64 || h == GenesisHash {
		t.Errorf("AuditHash produced %q", h)
	}
	// The timestamp is inside the digest, so backdating a row is detectable.
	rec.TS = epoch.Add(time.Second)
	later, err := AuditHash(GenesisHash, rec)
	if err != nil {
		t.Fatalf("AuditHash: %v", err)
	}
	if later == h {
		t.Error("the timestamp is not covered by the digest")
	}
}
