package handler_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/handler"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// reportedAt is the instant a location report claims. It is three seconds
// before the fake clock's now, so the clock skew on the emitted event is an
// exact number rather than whatever the wall clock produced.
var reportedAt = epoch.Add(-3 * time.Second)

// locationBody encodes a 0x0200 with the given alarm word and TLVs.
func locationBody(t *testing.T, alarm uint32, extras ...body.TLV) []byte {
	t.Helper()
	return encodeBody(t, &body.UpLocation{
		Alarm: alarm,
		// Bit 1 is the positioning fix; without it the console would draw the
		// device at its last known point and label it live.
		Status:       0x0002,
		LatitudeRaw:  22_547_000,
		LongitudeRaw: 114_085_000,
		AltitudeM:    30,
		SpeedRaw:     600,
		HeadingDeg:   90,
		Time:         reportedAt,
		Extras:       extras,
	})
}

// authenticate drives a session to an authenticated identity, which is the
// precondition for every event carrying a device id.
func (hn *harness) authenticate(t *testing.T) {
	t.Helper()

	const code = "C0DEC0DEC0DE"
	if err := hn.creds.Issue(t.Context(), testTerminal, code); err != nil {
		t.Fatalf("issue: %v", err)
	}
	hn.feed(t, frameOf(t, 0x0102, 1, authBody(t, code)))
	if !hn.sess.Authenticated() {
		t.Fatal("the harness failed to authenticate")
	}
	// Discard the authentication acknowledgement so a test asserts only on the
	// frames it provoked itself.
	nextOut(t, hn.sess)
	hn.events.reset()
}

// reset drops everything collected so far.
func (c *eventCollector) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evs = nil
}

// positionEvents returns the position events published.
func (c *eventCollector) positionEvents() []canonical.Event {
	var out []canonical.Event
	for _, ev := range c.all() {
		if ev.Kind == canonical.EventKindPosition {
			out = append(out, ev)
		}
	}
	return out
}

// TestLocationBecomesACanonicalEvent covers the message that carries essentially
// all routine traffic. Everything downstream — storage, alerting, the console's
// map — reads this event and never the frame, so a field wrong here is wrong
// everywhere and invisible in the raw capture.
func TestLocationBecomesACanonicalEvent(t *testing.T) {
	t.Parallel()

	prof := testProfile(t, nil)
	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = prof })
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 7, locationBody(t, 0)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one: %+v", len(evs), evs)
	}
	ev := evs[0]

	if ev.DeviceID != canonical.DeviceID(testIMEI) {
		t.Errorf("device id = %q, want %q", ev.DeviceID, testIMEI)
	}
	if ev.TenantID != "acme" {
		t.Errorf("tenant = %q, want the configured one", ev.TenantID)
	}
	// The profile stamp is what makes an archived event re-decodable when a
	// profile is later corrected.
	if ev.ProfileID != prof.ID {
		t.Errorf("profile id = %q, want %q", ev.ProfileID, prof.ID)
	}
	if ev.Sequence != 7 {
		t.Errorf("sequence = %d, want the frame's serial 7", ev.Sequence)
	}
	if !ev.ReceivedAt.Equal(epoch) {
		t.Errorf("received_at = %s, want the injected clock's %s", ev.ReceivedAt, epoch)
	}
	if !ev.OccurredAt.Equal(reportedAt) {
		t.Errorf("occurred_at = %s, want the device's %s", ev.OccurredAt, reportedAt)
	}
	// Skew is a first-class field because device clock drift is expected, not
	// exceptional: it is data about the device rather than an error.
	if ev.ClockSkew != -3*time.Second {
		t.Errorf("clock skew = %s, want -3s", ev.ClockSkew)
	}

	pos := ev.Position
	if pos == nil {
		t.Fatal("a position event carries no position")
	}
	if pos.Latitude != 22.547 || pos.Longitude != 114.085 {
		t.Errorf("coordinates = %f,%f, want 22.547,114.085", pos.Latitude, pos.Longitude)
	}
	if pos.SpeedKPH != 60 {
		t.Errorf("speed = %f, want 60 (the wire carries tenths)", pos.SpeedKPH)
	}
	if pos.AltitudeM != 30 || pos.HeadingDeg != 90 {
		t.Errorf("altitude/heading = %d/%d, want 30/90", pos.AltitudeM, pos.HeadingDeg)
	}
	if !pos.Fixed {
		t.Error("the fix flag was lost; an unfixed position would be drawn as live")
	}
	if got := hn.h.Stats().EventsPublished.Load(); got == 0 {
		t.Error("events_published did not move")
	}
}

// TestLocationWithoutAProfile pins that a device nobody has profiled yet still
// produces events. Discovery depends on it: an unrecognised device has to be
// observed before it can be described.
func TestLocationWithoutAProfile(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.authenticate(t)
	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0x0000_0009)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	if evs[0].ProfileID != "" {
		t.Errorf("profile id = %q, want empty with no profile bound", evs[0].ProfileID)
	}
	// No profile means no alarm mapping, and the alarm word is left
	// uninterpreted rather than guessed at.
	if len(evs[0].Alarms) != 0 {
		t.Errorf("alarms = %+v, want none without a profile to map them", evs[0].Alarms)
	}
}

// TestAlarmBitsAreMappedAndUnmappedOnesAreRecorded covers the difference between
// a device profile that knows an alarm and one that does not.
//
// An asserted bit with no mapping must never be discarded. Silently ignoring it
// is how a vendor's collision alarm goes unnoticed until someone asks why an
// incident produced no alert — and by then the frames are gone.
func TestAlarmBitsAreMappedAndUnmappedOnesAreRecorded(t *testing.T) {
	t.Parallel()

	prof := testProfile(t, nil) // bits 0 and 3 are bound; 5 is not
	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = prof })
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	const word = 1<<0 | 1<<3 | 1<<5
	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, word)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	alarms := evs[0].Alarms
	if len(alarms) != 3 {
		t.Fatalf("alarms = %+v, want one per asserted bit", alarms)
	}

	// Bit order, so the unmapped one is not quietly reordered to the end.
	wantKinds := []canonical.AlarmKind{
		canonical.AlarmKindSOS, canonical.AlarmKindOverspeed, canonical.AlarmKindUnknown,
	}
	for i, want := range wantKinds {
		if alarms[i].Kind != want {
			t.Errorf("alarm %d kind = %v, want %v", i, alarms[i].Kind, want)
		}
		// The raw bit travels with every alarm, mapped or not, so an event can
		// be re-interpreted against a corrected profile without the frame.
		if alarms[i].Raw.Word != word {
			t.Errorf("alarm %d raw word = 0x%08X, want 0x%08X", i, alarms[i].Raw.Word, word)
		}
		if !alarms[i].Active {
			t.Errorf("alarm %d is not marked active", i)
		}
		if alarms[i].Source != canonical.AlarmSourceStatusWord {
			t.Errorf("alarm %d source = %v, want the status word", i, alarms[i].Source)
		}
	}
	if alarms[0].Severity != canonical.SeverityCritical {
		t.Errorf("the SOS severity = %v, want critical", alarms[0].Severity)
	}
	if alarms[2].Raw.Bit != 5 {
		t.Errorf("the unmapped alarm reports bit %d, want 5", alarms[2].Raw.Bit)
	}

	got := hn.findings.only(t)
	if got.Kind != protocol.FindingKindUnmappedAlarm {
		t.Errorf("finding kind = %v, want an unmapped alarm", got.Kind)
	}
	if got.Key != "alarm_bit:5" {
		t.Errorf("finding key = %q, want alarm_bit:5", got.Key)
	}
	if !strings.Contains(got.Detail, "0x00000029") {
		t.Errorf("detail = %q, want the whole alarm word so the bit can be placed", got.Detail)
	}
}

// TestNoAlarmBitsProduceNoAlarms pins the common case. A location report with a
// clear alarm word must produce no alarms at all rather than a slice of
// inactive ones, which downstream alerting would have to filter.
func TestNoAlarmBitsProduceNoAlarms(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = testProfile(t, nil) })
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)
	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 || len(evs[0].Alarms) != 0 {
		t.Fatalf("alarms = %+v, want none", evs)
	}
	if got := hn.findings.snapshot(); len(got) != 0 {
		t.Errorf("a clear alarm word produced findings: %+v", got)
	}
}

// TestExtraTLVsAreSplitByTheProfile covers the open-ended tail of a location
// report, which is where every vendor extension lives.
//
// A TLV the profile does not describe is preserved and reported rather than
// dropped. That is what turns a vendor deviation into a profile correction in a
// week instead of a quarter.
func TestExtraTLVsAreSplitByTheProfile(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = testProfile(t, nil) })
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0,
		body.TLV{ID: 0x01, Value: []byte{0x00, 0x00, 0x01, 0x00}}, // described: mileage
		body.TLV{ID: 0xE7, Value: []byte{0xAB, 0xCD}},             // undescribed
	)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	pos := evs[0].Position

	// The profile declares 0x01 a u32, so the value arrives as the number the
	// bytes mean rather than as the bytes.
	if got := pos.Extras["mileage"]; got != "256" {
		t.Errorf("extras[mileage] = %q, want the TLV decoded as the declared u32", got)
	}
	// Consumers see the profile's name, never the raw identifier.
	if _, present := pos.Extras["0xE7"]; present {
		t.Errorf("an undescribed TLV leaked into the named extras: %v", pos.Extras)
	}
	if len(pos.Unknown) != 1 || pos.Unknown[0].ID != 0xE7 {
		t.Fatalf("unknown TLVs = %+v, want the undescribed 0xE7", pos.Unknown)
	}
	if string(pos.Unknown[0].Value) != "\xAB\xCD" {
		t.Errorf("the undescribed TLV's bytes = % X, want AB CD", pos.Unknown[0].Value)
	}

	got := hn.findings.only(t)
	if got.Kind != protocol.FindingKindUnknownTLV || got.Key != "tlv:0xE7" {
		t.Errorf("finding = %+v, want an unknown TLV for 0xE7", got)
	}
	if got.Detail != "2 bytes" {
		t.Errorf("detail = %q, want the item's length", got.Detail)
	}
}

// TestOnlyUndescribedTLVsLeaveTheExtrasMapNil pins that a report whose every TLV
// is unknown does not ship an empty map. The distinction matters downstream:
// an empty map and no map serialise differently, and consumers branch on it.
func TestOnlyUndescribedTLVsLeaveTheExtrasMapNil(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = testProfile(t, nil) })
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0, body.TLV{ID: 0xE7, Value: []byte{0x01}})))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	if evs[0].Position.Extras != nil {
		t.Errorf("extras = %v, want nil when nothing was described", evs[0].Position.Extras)
	}
	if len(evs[0].Position.Unknown) != 1 {
		t.Errorf("unknown = %+v, want the one undescribed item", evs[0].Position.Unknown)
	}
}

// TestDescribedTLVsDecodeUnderTheirDeclaredMeaning covers the promise the
// profile schema makes to consumers.
//
// A profile that declares a scaled u32 odometer and gets four hex bytes is
// worse than one that declares nothing: the schema is published, so a consumer
// reads "u32, scale 0.1, km" and believes it. Nothing about the hex looks
// wrong, which is why this went unnoticed.
func TestDescribedTLVsDecodeUnderTheirDeclaredMeaning(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) {
		c.Bootstrap = testProfile(t, func(p *profile.Profile) {
			p.Extras = map[uint8]profile.Extra{
				0x01: {Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1, Unit: "km"},
				0x02: {Name: "fuel", Type: profile.ExtraTypeU16, Scale: 0.1, Unit: "L"},
				0x30: {Name: "rssi", Type: profile.ExtraTypeU8},
				0xE4: {Name: "vendor_blob", Type: profile.ExtraTypeBytes},
			}
		})
	})
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0,
		body.TLV{ID: 0x01, Value: []byte{0x00, 0x00, 0x01, 0x00}}, // 256 tenth-km
		body.TLV{ID: 0x02, Value: []byte{0x00, 0x0C}},             // 12 tenth-litres
		body.TLV{ID: 0x30, Value: []byte{0x1F}},
		body.TLV{ID: 0xE4, Value: []byte{0xAB, 0xCD}},
	)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}

	want := map[string]string{
		// Scaled, and rendered without the float64 debris that 12 * 0.1
		// produces if the product is printed as it lands.
		"mileage": "25.6",
		"fuel":    "1.2",
		"rssi":    "31",
		// Opaque data stays hex, which is its only lossless rendering.
		"vendor_blob": "abcd",
	}
	for name, wantVal := range want {
		if got := evs[0].Position.Extras[name]; got != wantVal {
			t.Errorf("extras[%s] = %q, want %q", name, got, wantVal)
		}
	}
	if got := hn.findings.snapshot(); len(got) != 0 {
		t.Errorf("TLVs matching their declarations produced findings: %+v", got)
	}
}

// TestATLVContradictingItsDeclaredWidthIsAFinding covers the vendor deviation
// this decode path exists to make visible. A u32 arriving with three bytes is
// news, and the bytes must survive so that the news can be acted on.
func TestATLVContradictingItsDeclaredWidthIsAFinding(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) {
		c.Bootstrap = testProfile(t, func(p *profile.Profile) {
			p.Extras = map[uint8]profile.Extra{
				0x01: {Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1, Unit: "km"},
			}
		})
	})
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0,
		body.TLV{ID: 0x01, Value: []byte{0x00, 0x01, 0x00}},
	)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	pos := evs[0].Position

	// The observation is preserved under its profile name, hex-encoded, so
	// nothing about the frame is lost.
	if got := pos.Extras["mileage"]; got != "000100" {
		t.Errorf("extras[mileage] = %q, want the raw bytes as hex", got)
	}
	// It is not an unknown TLV: the profile does describe 0x01. Filing it
	// there would send a reviewer to add a mapping that already exists.
	if len(pos.Unknown) != 0 {
		t.Errorf("unknown = %+v, want the described-but-undecodable TLV kept out of it", pos.Unknown)
	}

	got := hn.findings.only(t)
	if got.Kind != protocol.FindingKindMalformedBody || got.Key != "tlv:0x01" {
		t.Errorf("finding = %+v, want a malformed body for 0x01", got)
	}
	for _, want := range []string{"mileage", "u32", "3", "preserved as hex"} {
		if !strings.Contains(got.Detail, want) {
			t.Errorf("detail %q does not mention %q", got.Detail, want)
		}
	}
	if got.Offset != -1 {
		t.Errorf("offset = %d, want -1: a TLV finding is not tied to a body byte", got.Offset)
	}
}

// TestATLVNamingAnUnregisteredDecoderIsAFinding covers the other half of the
// contract: a composite value this build cannot decode is a gap in the
// deployment, and it is reported rather than quietly rendered as hex.
func TestATLVNamingAnUnregisteredDecoderIsAFinding(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) {
		c.Bootstrap = testProfile(t, func(p *profile.Profile) {
			p.Extras = map[uint8]profile.Extra{
				0x01: {Name: "dms_status", Type: profile.ExtraTypeStruct, Decoder: "dms_v9"},
			}
		})
	})
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0,
		body.TLV{ID: 0x01, Value: []byte{0x02, 0x5A}},
	)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	if got := evs[0].Position.Extras["dms_status"]; got != "025a" {
		t.Errorf("extras[dms_status] = %q, want the raw bytes as hex", got)
	}

	got := hn.findings.only(t)
	// A decoder this binary lacks is our gap, not the device's, so it is
	// recorded the way an unresolved profile is rather than as a malformed
	// body that would go into a vendor conversation.
	if got.Kind != protocol.FindingKindQuirkObserved || got.Key != "tlv:0x01" {
		t.Errorf("finding = %+v, want a quirk observed for 0x01", got)
	}
	if !strings.Contains(got.Detail, "dms_v9") {
		t.Errorf("detail %q does not name the missing decoder", got.Detail)
	}
}

// TestAnOmittedScaleLeavesTheValueUnscaled is the regression this whole change
// turns on, asserted end to end.
//
// An omitted scale and a scale of zero are the same float64, so reading the
// declaration as a factor would multiply every odometer by zero — a fleet-wide
// data loss that looks entirely plausible in the console.
func TestAnOmittedScaleLeavesTheValueUnscaled(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) {
		c.Bootstrap = testProfile(t, func(p *profile.Profile) {
			p.Extras = map[uint8]profile.Extra{
				0x01: {Name: "mileage", Type: profile.ExtraTypeU32},
			}
		})
	})
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0200, 1, locationBody(t, 0,
		body.TLV{ID: 0x01, Value: []byte{0x00, 0x01, 0x86, 0xA0}}, // 100000
	)))

	evs := hn.events.positionEvents()
	if len(evs) != 1 {
		t.Fatalf("published %d position events, want one", len(evs))
	}
	if got := evs[0].Position.Extras["mileage"]; got != "100000" {
		t.Fatalf("extras[mileage] = %q, want the unscaled 100000", got)
	}
}

// --------------------------------------------------------------------------
// profile binding
// --------------------------------------------------------------------------

// newResolver builds a resolver over hand-made compiled profiles. The resolver
// hands back whatever compiled value it was given, so the match rules can be
// exercised without a full profile compilation standing between the test and
// what it is asserting.
func newResolver(t *testing.T, fallback *profile.Compiled, rules ...profile.Profile) *profile.Resolver {
	t.Helper()

	compiled := make([]*profile.Compiled, len(rules))
	for i, r := range rules {
		compiled[i] = &profile.Compiled{ID: r.ID, Version: r.Version}
	}
	res, err := profile.NewResolver(rules, compiled, fallback)
	if err != nil {
		t.Fatalf("build resolver: %v", err)
	}
	return res
}

// TestProfileBinding covers what a device is decoded as after it identifies
// itself.
//
// The unresolved and ambiguous paths are the reason this test exists. Staying on
// the permissive bootstrap profile means every vendor TLV and alarm bit decodes
// as unknown, which arrives at an operator as a flood of device deviations when
// the real cause is a platform misconfiguration. A finding here is what stops a
// packet-capture audit chasing a device fault that never existed.
func TestProfileBinding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		resolver     func(t *testing.T) *profile.Resolver
		manufacturer string
		// wantProfileID is the profile expected on the session, empty for none.
		wantProfileID string
		// wantDetailHas is a substring of the finding's reason, empty for no
		// finding.
		wantDetailHas string
	}{
		{
			name: "a profile matches",
			resolver: func(t *testing.T) *profile.Resolver {
				t.Helper()
				return newResolver(t, nil, profile.Profile{
					ID: "vendor/acme", Version: 2,
					Match: profile.Match{ManufacturerID: []string{"TESTMFG"}},
				})
			},
			manufacturer:  "TESTMFG",
			wantProfileID: "vendor/acme",
		},
		{
			name: "nothing matches and there is no fallback",
			resolver: func(t *testing.T) *profile.Resolver {
				t.Helper()
				return newResolver(t, nil, profile.Profile{
					ID:    "vendor/acme",
					Match: profile.Match{ManufacturerID: []string{"OTHERMFG"}},
				})
			},
			manufacturer:  "TESTMFG",
			wantDetailHas: "no profile matches",
		},
		{
			name: "two profiles match equally well",
			resolver: func(t *testing.T) *profile.Resolver {
				t.Helper()
				return newResolver(t, nil,
					profile.Profile{
						ID:    "vendor/acme-a",
						Match: profile.Match{ManufacturerID: []string{"TESTMFG"}},
					},
					profile.Profile{
						ID:    "vendor/acme-b",
						Match: profile.Match{ManufacturerID: []string{"TESTMFG"}},
					},
				)
			},
			manufacturer: "TESTMFG",
			// Ambiguity is refused rather than guessed at: binding a device to
			// an arbitrary one of two plausible profiles would misdecode every
			// frame it ever sends, and the misdecode would look like a fault in
			// the device.
			wantDetailHas: "ambiguous",
		},
		{
			name: "a fallback catches what nothing matched",
			resolver: func(t *testing.T) *profile.Resolver {
				t.Helper()
				return newResolver(t, &profile.Compiled{ID: "baseline/probe"}, profile.Profile{
					ID:    "vendor/acme",
					Match: profile.Match{ManufacturerID: []string{"OTHERMFG"}},
				})
			},
			manufacturer:  "TESTMFG",
			wantProfileID: "baseline/probe",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			boot := testProfile(t, func(p *profile.Profile) { p.ID = "baseline/bootstrap" })
			hn := newHarness(t, func(c *handler.Config) {
				c.Bootstrap = boot
				c.Resolver = tc.resolver(t)
			})
			hn.h.OnConnect(t.Context(), hn.sess)

			hn.feed(t, frameOf(t, 0x0100, 1, registrationBody(t, tc.manufacturer, "MODEL-A")))
			nextOut(t, hn.sess) // the registration response

			bound := hn.sess.Profile()
			if bound == nil {
				t.Fatal("no profile is bound at all, not even the bootstrap")
			}

			if tc.wantDetailHas == "" {
				if bound.ID != tc.wantProfileID {
					t.Errorf("bound profile = %q, want %q", bound.ID, tc.wantProfileID)
				}
				if got := hn.findings.snapshot(); len(got) != 0 {
					t.Errorf("a successful resolution produced findings: %+v", got)
				}
				return
			}

			// The session must stay on the bootstrap rather than lose its
			// profile entirely: an unprofiled session decodes nothing.
			if bound.ID != boot.ID {
				t.Errorf("bound profile = %q, want to stay on the bootstrap %q", bound.ID, boot.ID)
			}

			got := hn.findings.only(t)
			if got.Kind != protocol.FindingKindQuirkObserved {
				t.Errorf("finding kind = %v, want a quirk", got.Kind)
			}
			if got.Key != "profile:unresolved" {
				t.Errorf("finding key = %q, want profile:unresolved", got.Key)
			}
			if !strings.Contains(got.Detail, tc.wantDetailHas) {
				t.Errorf("detail = %q, want it to mention %q", got.Detail, tc.wantDetailHas)
			}
			// The reason has to name what was searched for, or the operator
			// cannot tell which profile should have existed.
			if !strings.Contains(got.Detail, tc.manufacturer) {
				t.Errorf("detail = %q, want it to name the manufacturer", got.Detail)
			}
			if !strings.Contains(got.Detail, "staying on bootstrap") {
				t.Errorf("detail = %q, want it to say what the session fell back to", got.Detail)
			}
		})
	}
}

// TestRegistrationWithoutAResolverKeepsTheBootstrap pins the bring-up rig: no
// resolver configured means every session decodes under the permissive profile,
// with no finding, because nothing was misconfigured.
func TestRegistrationWithoutAResolverKeepsTheBootstrap(t *testing.T) {
	t.Parallel()

	boot := testProfile(t, nil)
	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = boot })
	hn.h.OnConnect(t.Context(), hn.sess)

	hn.feed(t, frameOf(t, 0x0100, 1, registrationBody(t, "TESTMFG", "MODEL-A")))
	nextOut(t, hn.sess)

	if hn.sess.Profile() != boot {
		t.Errorf("profile = %v, want the bootstrap", hn.sess.Profile())
	}
	if got := hn.findings.snapshot(); len(got) != 0 {
		t.Errorf("an unconfigured resolver produced findings: %+v", got)
	}
}

// --------------------------------------------------------------------------
// command correlation
// --------------------------------------------------------------------------

// TestCorrelationOffersUplinkToTheCommandPath covers how a device's answer to a
// platform command is matched to the request that is waiting for it.
//
// The serial number a reply carries is not the one in its own header: a general
// response echoes the platform's serial in its body. Correlating on the wrong
// one leaves every command timing out while the device answered every time.
func TestCorrelationOffersUplinkToTheCommandPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// msgID and body are the uplink the device sends.
		msgID uint16
		body  func(t *testing.T) []byte
		// wantSerial is the serial the correlator must be offered.
		wantSerial uint16
	}{
		{
			name:  "a general response echoes the platform serial from its body",
			msgID: 0x0001,
			body: func(t *testing.T) []byte {
				t.Helper()
				return encodeBody(t, &body.UpGeneralResponse{
					ReplySerialNo: 0xBEEF, ReplyMsgID: 0x8103, Result: 0,
				})
			},
			wantSerial: 0xBEEF,
		},
		{
			name:  "a typed reply carries its own",
			msgID: 0x0104,
			body: func(t *testing.T) []byte {
				t.Helper()
				return encodeBody(t, &body.UpQueryParamsResponse{ReplySerialNo: 0xCAFE})
			},
			wantSerial: 0xCAFE,
		},
		{
			name:  "anything else correlates on the frame serial",
			msgID: 0x0200,
			body:  func(t *testing.T) []byte { t.Helper(); return locationBody(t, 0) },
			// The device's own header serial, which is what the profile's reply
			// table is for.
			wantSerial: 41,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			replies := &replyCollector{}
			hn := newHarness(t, func(c *handler.Config) { c.Replies = replies })
			hn.authenticate(t)

			hn.feed(t, frameOf(t, tc.msgID, 41, tc.body(t)))

			got := replies.snapshot()
			if len(got) != 1 {
				t.Fatalf("delivered %d replies, want one: %+v", len(got), got)
			}
			if got[0].msgID != tc.msgID {
				t.Errorf("msg id = 0x%04X, want 0x%04X", got[0].msgID, tc.msgID)
			}
			if got[0].replySerial != tc.wantSerial {
				t.Errorf("reply serial = 0x%04X, want 0x%04X", got[0].replySerial, tc.wantSerial)
			}
			if got[0].deviceID != canonical.DeviceID(testIMEI) {
				t.Errorf("device id = %q, want %q", got[0].deviceID, testIMEI)
			}
		})
	}
}

// TestUnauthenticatedSessionsCorrelateNothing pins that a session with no proven
// identity cannot resolve a pending command. Nothing can be outstanding for a
// device that has not said who it is, and offering the message anyway would let
// an unauthenticated socket complete another device's command.
func TestUnauthenticatedSessionsCorrelateNothing(t *testing.T) {
	t.Parallel()

	replies := &replyCollector{}
	hn := newHarness(t, func(c *handler.Config) { c.Replies = replies })

	hn.feed(t, frameOf(t, 0x0001, 1, encodeBody(t, &body.UpGeneralResponse{
		ReplySerialNo: 1, ReplyMsgID: 0x8103,
	})))

	if got := replies.snapshot(); len(got) != 0 {
		t.Errorf("an unauthenticated session correlated %+v", got)
	}
}

// TestCorrelationIsOptional pins that a gateway with no command path still
// decodes traffic. The handler must not depend on the dispatcher being wired in.
func TestCorrelationIsOptional(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.authenticate(t)
	hn.feed(t, frameOf(t, 0x0200, 2, locationBody(t, 0)))

	if got := len(hn.events.positionEvents()); got != 1 {
		t.Errorf("published %d position events with no correlator, want one", got)
	}
}

// --------------------------------------------------------------------------
// resilience
// --------------------------------------------------------------------------

// TestEventSinkFailureDoesNotKillTheConnection is the isolation property between
// the event bus and device ingest.
//
// The bus is the thing most likely to be briefly unavailable — a NATS restart, a
// full queue — and if that took device connections down with it, a routine
// broker deploy would drop an entire fleet's sockets and produce a reconnect
// storm on the way back up.
func TestEventSinkFailureDoesNotKillTheConnection(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.authenticate(t)
	// Authentication itself published a lifecycle event, so the counter is
	// baselined rather than assumed to start at zero.
	published := hn.h.Stats().EventsPublished.Load()
	hn.events.setFailure(errors.New("bus unavailable"))

	hn.feed(t, frameOf(t, 0x0200, 2, locationBody(t, 0)))

	// The device is still acknowledged, so it does not retransmit.
	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 0 {
		t.Errorf("result = %d, want success despite the sink failing", got.Result)
	}
	select {
	case <-hn.sess.Done():
		t.Error("the session was closed because the event sink failed")
	default:
	}
	// Not counted as published: the counter is what tells an operator whether
	// events are actually reaching the bus.
	if got := hn.h.Stats().EventsPublished.Load(); got != published {
		t.Errorf("events_published = %d, want it unchanged at %d when every publish failed", got, published)
	}
	// The frame was still decoded, so the loss is the event and nothing else.
	if got := hn.h.Stats().Locations.Load(); got != 1 {
		t.Errorf("locations = %d, want 1", got)
	}

	// Recovery: once the sink is healthy the next report goes through, so a
	// transient outage costs only the events during it.
	hn.events.setFailure(nil)
	hn.feed(t, frameOf(t, 0x0200, 3, locationBody(t, 0)))
	if got := len(hn.events.positionEvents()); got != 1 {
		t.Errorf("published %d events after recovery, want one", got)
	}
}

// setFailure makes every later publish fail, or succeed again when err is nil.
func (c *eventCollector) setFailure(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fail = err
}

// TestNoEventSinkIsSafe pins that a gateway with no bus wired in still decodes.
// That is the bring-up configuration and the one used by the packet inspector.
func TestNoEventSinkIsSafe(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) { c.Events = nil })
	hn.h.OnConnect(t.Context(), hn.sess)
	hn.feed(t, frameOf(t, 0x0002, 1, nil))

	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 0 {
		t.Errorf("result = %d, want success", got.Result)
	}
}

// TestASaturatedDeviceQueueClosesTheSession covers a device that has stopped
// draining its socket. Closing beats blocking: the alternative is the gateway's
// frame loop stalling on one unresponsive device, which spreads that device's
// problem across everything else the goroutine touches.
func TestASaturatedDeviceQueueClosesTheSession(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.sess = newSession(t, "s-slow", session.Config{OutboundQueue: 1})

	// Fill the one slot the session has, so the handler's response has nowhere
	// to go.
	if err := hn.sess.Send(session.Outbound{Description: "filler"}); err != nil {
		t.Fatalf("prefill: %v", err)
	}

	hn.feed(t, frameOf(t, 0x0002, 1, nil))

	select {
	case <-hn.sess.Done():
	default:
		t.Error("a session that cannot be written to was left open")
	}
}

// TestSendingToAClosedSessionIsNotAnError pins that a device disconnecting
// mid-frame is ordinary. The frame loop and the connection teardown race by
// nature, so losing that race must not surface as a handler failure.
func TestSendingToAClosedSessionIsNotAnError(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.sess.Close()

	if err := hn.h.OnFrame(t.Context(), hn.sess, frameOf(t, 0x0002, 1, nil)); err != nil {
		t.Errorf("OnFrame on a closed session = %v, want nil", err)
	}
}

// TestLogoutClosesTheSession covers message 0x0003. A device that says it is
// going away must have its session torn down, or the registry keeps advertising
// a socket that will never answer a command.
func TestLogoutClosesTheSession(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.authenticate(t)

	hn.feed(t, frameOf(t, 0x0003, 2, nil))

	select {
	case <-hn.sess.Done():
	default:
		t.Fatal("a logout left the session open")
	}
}

// TestStringEncodingComesFromTheProfile covers the text codec a session decodes
// under. Firmware that ships UTF-8 despite the specification is common enough
// that the profile carries the choice, and reading a name under the wrong codec
// produces mojibake that looks like a corrupt device rather than a wrong setting.
func TestStringEncodingComesFromTheProfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		prof *profile.Compiled
	}{
		{name: "no profile at all", prof: nil},
		{
			name: "the profile names utf8",
			prof: &profile.Compiled{
				ID: "vendor/utf8",
				Transport: profile.Transport{
					HeaderDialect: profile.DialectAuto,
					Strings:       profile.EncodingUTF8,
				},
			},
		},
		{
			// Compilation rejects an unknown encoding, so this can only arise
			// from a profile built by something other than the compiler. It must
			// fall back rather than take the connection down.
			name: "an encoding nothing implements",
			prof: &profile.Compiled{
				ID: "vendor/broken",
				Transport: profile.Transport{
					HeaderDialect: profile.DialectAuto,
					Strings:       profile.StringEncoding("klingon"),
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			hn := newHarness(t, nil)
			if tc.prof != nil {
				hn.sess.BindProfile(tc.prof)
			}

			// Registration exercises both directions: the body is decoded with
			// the session's decoder and the response encoded with its encoder.
			code := hn.registerAndReadCode(t, 1)
			if code == "" {
				t.Fatal("no credential was issued")
			}
			if got := hn.findings.snapshot(); len(got) != 0 {
				t.Errorf("decoding under %s produced findings: %+v", tc.name, got)
			}
		})
	}
}

// TestIssuedCredentialsAreUnguessable pins that the credential is random rather
// than derived from the IMEI. The IMEI is public and printed on the device, so a
// derived code would mean anyone who reads a label can impersonate the unit —
// and the code is unrotatable for the life of the device.
func TestIssuedCredentialsAreUnguessable(t *testing.T) {
	t.Parallel()

	seen := make(map[string]bool)
	for i := range 8 {
		hn := newHarness(t, nil)
		code := hn.registerAndReadCode(t, uint16(i))
		if seen[code] {
			t.Fatalf("the same credential %q was issued twice for the same IMEI", code)
		}
		if strings.Contains(code, testIMEI) {
			t.Fatalf("the credential %q contains the device's public identifier", code)
		}
		seen[code] = true
	}
}
