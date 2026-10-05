package bus

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// wireFindingUnknownTLV is the wire name of an unrecognised-TLV finding.
const wireFindingUnknownTLV = "unknown_tlv"

func testTime() time.Time {
	return time.Date(2026, 8, 19, 10, 30, 0, 0, time.UTC)
}

// fullEvent exercises every optional payload at once. Real events populate one
// at a time; the round trip has to hold for all of them.
//
// Every field of [canonical.Event], recursively, must be set to a non-zero
// value here, and [TestFullEventPopulatesEveryCanonicalField] enforces that.
// The fixture is what gives [TestEventRoundTrip] its teeth: a field left at its
// zero value round-trips through an envelope that ignores it entirely, so an
// incomplete fixture turns a DeepEqual over the whole event into a DeepEqual
// over whichever part of it somebody remembered.
func fullEvent() canonical.Event {
	now := testTime()
	return canonical.Event{
		TenantID:   testTenant,
		DeviceID:   canonical.DeviceID(testIMEI),
		Kind:       canonical.EventKindPosition,
		OccurredAt: now.Add(-2 * time.Second),
		ReceivedAt: now,
		ClockSkew:  -2 * time.Second,
		Sequence:   42,
		ProfileID:  "vendor-a-v1",
		Position: &canonical.Position{
			Latitude:       12.9716,
			Longitude:      77.5946,
			AltitudeM:      920,
			SpeedKPH:       48.5,
			HeadingDeg:     271,
			Fixed:          true,
			Constellations: canonical.ConstellationGPS | canonical.ConstellationGLONASS,
			Satellites:     11,
			OdometerKM:     18422.5,
			Extras:         map[string]string{"battery_mv": "0f00"},
			Unknown:        []canonical.RawTLV{{ID: 0xE7, Value: []byte{0xDE, 0xAD}}},
		},
		Status: &canonical.Status{
			IgnitionOn: true,
			Recording:  true,
			// Set even though a device with a cabin camera is a different
			// variant from the two-channel one below: the fixture is a
			// completeness vehicle, not a plausible device.
			PrivacyEnabled: true,
			//nolint:exhaustive // a two-channel device; the map is data, not a dispatch table
			Channels: map[canonical.ChannelRole]canonical.ChannelStatus{
				canonical.ChannelRoleFront: {Present: true, Recording: true},
				canonical.ChannelRoleRear:  {Present: true, SignalLost: true},
			},
		},
		Health: &canonical.Health{
			Storage:        &canonical.StorageHealth{TotalBytes: 128 << 30, FreeBytes: 4 << 30, Healthy: true, Present: true, LockedBytes: 2 << 30},
			Power:          &canonical.PowerHealth{MainVoltageMV: 12800, BackupVoltageMV: 3900, OnBackupPower: true},
			SignalStrength: -71,
		},
		Media: &canonical.MediaRef{
			Channel:    canonical.ChannelRoleCabin,
			Type:       canonical.MediaTypeVideo,
			StartedAt:  now.Add(-time.Minute),
			EndedAt:    now,
			SizeBytes:  1 << 20,
			Locked:     true,
			StorageKey: "clips/2026/08/19/abc.mp4",
		},
		Lifecycle: &canonical.Lifecycle{
			Transition: canonical.LifecycleAuthenticated,
			Reason:     "auth code accepted",
			RemoteAddr: "10.4.1.7:41234",
		},
		Alarms: []canonical.Alarm{
			{
				Kind:     canonical.AlarmKindUnknown,
				Severity: canonical.SeverityWarning,
				Source:   canonical.AlarmSourceStatusWord,
				Active:   true,
				// TLVID is set alongside a status-word source only so the
				// field is exercised; the two do not co-occur on a real device.
				Raw: canonical.RawAlarm{Word: 0x0000_0010, Bit: 4, TLVID: 0x64},
			},
		},
		Raw: canonical.RawRef{CaptureID: "cap-1", Offset: 4096, Length: 78},
	}
}

func TestEventRoundTrip(t *testing.T) {
	t.Parallel()

	want := fullEvent()
	payload, err := EncodeEvent(want)
	if err != nil {
		t.Fatalf("EncodeEvent: %v", err)
	}
	env, err := DecodeEvent(payload)
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	got, err := env.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip mismatch\n got: %+v\nwant: %+v", got, want)
	}
}

// TestEventWireShape pins the field names. They are a published contract read by
// other services, so a rename must break this test rather than a consumer.
func TestEventWireShape(t *testing.T) {
	t.Parallel()

	payload, err := EncodeEvent(fullEvent())
	if err != nil {
		t.Fatalf("EncodeEvent: %v", err)
	}
	var m map[string]any
	if uerr := json.Unmarshal(payload, &m); uerr != nil {
		t.Fatalf("unmarshal: %v", uerr)
	}

	for _, key := range []string{"v", "tenant_id", "device_id", "kind", "occurred_at", "received_at", "clock_skew_ms", "sequence", "profile_id", "position", "status", "health", "media", "lifecycle", "alarms", "raw"} {
		if _, ok := m[key]; !ok {
			t.Errorf("payload missing key %q", key)
		}
	}
	if m["kind"] != "position" {
		t.Errorf("kind = %v, want the enum name", m["kind"])
	}
	if m["clock_skew_ms"] != float64(-2000) {
		t.Errorf("clock_skew_ms = %v, want -2000", m["clock_skew_ms"])
	}

	pos, ok := m["position"].(map[string]any)
	if !ok {
		t.Fatalf("position is %T, want object", m["position"])
	}
	cons, ok := pos["constellations"].([]any)
	if !ok || len(cons) != 2 || cons[0] != "gps" || cons[1] != "glonass" {
		t.Errorf("constellations = %v, want [gps glonass]", pos["constellations"])
	}
	unknown, ok := pos["unknown"].([]any)
	if !ok || len(unknown) != 1 {
		t.Fatalf("unknown = %v, want one item", pos["unknown"])
	}
	tlv, ok := unknown[0].(map[string]any)
	if !ok {
		t.Fatalf("tlv is %T, want object", unknown[0])
	}
	if tlv["value_hex"] != "dead" {
		t.Errorf("value_hex = %v, want dead", tlv["value_hex"])
	}
}

func TestEventEmptyDeviceBecomesUnknownToken(t *testing.T) {
	t.Parallel()

	ev := canonical.Event{
		TenantID:  testTenant,
		Kind:      canonical.EventKindLifecycle,
		Lifecycle: &canonical.Lifecycle{Transition: canonical.LifecycleConnected},
	}
	payload, err := EncodeEvent(ev)
	if err != nil {
		t.Fatalf("EncodeEvent: %v", err)
	}
	env, err := DecodeEvent(payload)
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	if env.DeviceID != UnknownDeviceToken {
		t.Errorf("device_id = %q, want %q", env.DeviceID, UnknownDeviceToken)
	}
	back, err := env.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if back.DeviceID != "" {
		t.Errorf("DeviceID = %q, want empty", back.DeviceID)
	}
}

func TestDecodeEventRejections(t *testing.T) {
	t.Parallel()

	if _, err := DecodeEvent([]byte("{")); !errors.Is(err, ErrDecode) {
		t.Errorf("malformed json error = %v, want ErrDecode", err)
	}
	if _, err := DecodeEvent([]byte(`{"v":99}`)); !errors.Is(err, ErrDecode) {
		t.Errorf("version mismatch error = %v, want ErrDecode", err)
	}

	bad := []string{
		`{"v":1,"kind":"position","device_id":"123"}`,
		`{"v":1,"kind":"position","device_id":"860123456789012","position":{"constellations":["pulsar"]}}`,
		`{"v":1,"kind":"position","device_id":"860123456789012","position":{"unknown":[{"id":1,"value_hex":"zz"}]}}`,
		`{"v":1,"kind":"media","device_id":"860123456789012","media":{"type":"hologram"}}`,
		`{"v":1,"kind":"lifecycle","device_id":"860123456789012","lifecycle":{"transition":"teleported"}}`,
		`{"v":1,"kind":"alarm","device_id":"860123456789012","alarms":[{"source":"telepathy"}]}`,
	}
	for _, payload := range bad {
		env, err := DecodeEvent([]byte(payload))
		if err != nil {
			t.Fatalf("DecodeEvent(%s): %v", payload, err)
		}
		if _, cerr := env.Canonical(); !errors.Is(cerr, ErrDecode) {
			t.Errorf("Canonical(%s) error = %v, want ErrDecode", payload, cerr)
		}
	}
}

func TestFindingRoundTrip(t *testing.T) {
	t.Parallel()

	f := protocol.Finding{
		Kind:   protocol.FindingKindUnknownTLV,
		Key:    "tlv:0xE7",
		Detail: "2 bytes",
		Offset: -1,
	}
	env := NewFindingEnvelope(testTenant, testIMEI, "sess-1", testTime(), f)
	payload, err := EncodeFinding(env)
	if err != nil {
		t.Fatalf("EncodeFinding: %v", err)
	}
	got, err := DecodeFinding(payload)
	if err != nil {
		t.Fatalf("DecodeFinding: %v", err)
	}
	if got.Kind != wireFindingUnknownTLV || got.SessionID != "sess-1" || got.TenantID != testTenant {
		t.Errorf("finding envelope = %+v", got)
	}
	back, err := got.Finding()
	if err != nil {
		t.Fatalf("Finding: %v", err)
	}
	if !reflect.DeepEqual(back, f) {
		t.Errorf("round trip = %+v, want %+v", back, f)
	}

	if _, err := DecodeFinding([]byte("{")); !errors.Is(err, ErrDecode) {
		t.Errorf("malformed finding error = %v", err)
	}
	if _, err := DecodeFinding([]byte(`{"v":7}`)); !errors.Is(err, ErrDecode) {
		t.Errorf("finding version error = %v", err)
	}
	if _, err := (FindingEnvelope{Kind: "nope"}).Finding(); !errors.Is(err, ErrDecode) {
		t.Errorf("unknown finding kind error = %v", err)
	}
}

// fullCommand exercises every parameter object at once.
func fullCommand() canonical.Command {
	now := testTime()
	return canonical.Command{
		ID:        "cmd-1",
		TenantID:  testTenant,
		DeviceID:  canonical.DeviceID(testIMEI),
		Kind:      canonical.CommandKindStartLiveStream,
		IssuedAt:  now,
		IssuedBy:  "operator@example.test",
		Reason:    "incident review",
		Transport: canonical.TransportIP,
		Confirm:   &canonical.Confirmation{Token: "tok", IssuedAt: now, ExpiresAt: now.Add(time.Minute)},
		SetResolution: &canonical.SetResolutionParams{
			Channel: canonical.ChannelRoleFront, Resolution: canonical.Resolution1080p,
		},
		SetBitrate: &canonical.SetBitrateParams{
			Channel: canonical.ChannelRoleFront, Stream: canonical.StreamKindSub, Kbps: 512,
		},
		SetCodec: &canonical.SetCodecParams{
			Channel: canonical.ChannelRoleCabin, Codec: canonical.VideoCodecH265,
		},
		SetServer: &canonical.SetServerParams{
			PrimaryHost: "gw.example.test", PrimaryPort: 7008,
			SecondaryHost: "gw2.example.test", SecondaryPort: 7009,
		},
		LiveStream: &canonical.LiveStreamParams{
			Channel: canonical.ChannelRoleFront,
			Stream:  canonical.StreamKindSub,
			Media:   canonical.MediaSelectionVideoOnly,
		},
		Playback: &canonical.PlaybackParams{
			Channel: canonical.ChannelRoleRear,
			Stream:  canonical.StreamKindMain,
			From:    now.Add(-time.Hour),
			To:      now,
			Speed:   canonical.PlaybackSpeed4x,
		},
		MediaQuery: &canonical.MediaQueryParams{
			Channel: canonical.ChannelRoleFront, From: now.Add(-time.Hour), To: now,
			AlarmOnly: true, LockedOnly: true,
		},
		Snapshot:       &canonical.SnapshotParams{Channel: canonical.ChannelRoleFront, Count: 3},
		SnapshotConfig: &canonical.SnapshotConfigParams{Channel: canonical.ChannelRoleFront, Interval: 15 * time.Second, Enabled: true},
		CabinPrivacy:   &canonical.CabinPrivacyParams{Enabled: true},
		Upgrade:        &canonical.UpgradeParams{Version: "1.2.3", URL: "https://example.test/fw.bin", SHA256: "abc"},
	}
}

func TestCommandRoundTrip(t *testing.T) {
	t.Parallel()

	want := fullCommand()
	payload, err := EncodeCommand(NewCommandEnvelope(testNode, want))
	if err != nil {
		t.Fatalf("EncodeCommand: %v", err)
	}
	env, err := DecodeCommand(payload)
	if err != nil {
		t.Fatalf("DecodeCommand: %v", err)
	}
	if env.NodeID != testNode {
		t.Errorf("node_id = %q, want %q", env.NodeID, testNode)
	}
	got, err := env.Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip mismatch\n got: %+v\nwant: %+v", got, want)
	}
}

func TestDecodeCommandRejections(t *testing.T) {
	t.Parallel()

	if _, err := DecodeCommand([]byte("{")); !errors.Is(err, ErrDecode) {
		t.Errorf("malformed command error = %v", err)
	}
	if _, err := DecodeCommand([]byte(`{"v":42}`)); !errors.Is(err, ErrDecode) {
		t.Errorf("command version error = %v", err)
	}

	bad := []string{
		`{"v":1,"device_id":"nope","transport":"ip"}`,
		`{"v":1,"device_id":"860123456789012","transport":"carrier-pigeon"}`,
		`{"v":1,"device_id":"860123456789012","transport":"ip","params":{"set_bitrate":{"stream":"quantum"}}}`,
		`{"v":1,"device_id":"860123456789012","transport":"ip","params":{"live_stream":{"stream":"quantum"}}}`,
		`{"v":1,"device_id":"860123456789012","transport":"ip","params":{"live_stream":{"stream":"sub","media":"smell"}}}`,
		`{"v":1,"device_id":"860123456789012","transport":"ip","params":{"playback":{"stream":"quantum"}}}`,
		`{"v":1,"device_id":"860123456789012","transport":"ip","params":{"playback":{"stream":"sub","speed":"99x"}}}`,
	}
	for _, payload := range bad {
		env, err := DecodeCommand([]byte(payload))
		if err != nil {
			t.Fatalf("DecodeCommand(%s): %v", payload, err)
		}
		if _, cerr := env.Canonical(); !errors.Is(cerr, ErrDecode) {
			t.Errorf("Canonical(%s) error = %v, want ErrDecode", payload, cerr)
		}
	}
}

func TestAckRoundTrip(t *testing.T) {
	t.Parallel()

	cmd := fullCommand()
	ack := NewCommandAck(testNode, cmd.ID, cmd, canonical.CommandResultTimeout, "no reply", testTime())
	payload, err := EncodeAck(ack)
	if err != nil {
		t.Fatalf("EncodeAck: %v", err)
	}
	got, err := DecodeAck(payload)
	if err != nil {
		t.Fatalf("DecodeAck: %v", err)
	}
	if got.Result != "timeout" || got.NodeID != testNode || got.CommandID != cmd.ID {
		t.Errorf("ack = %+v", got)
	}
	res, err := got.CommandResult()
	if err != nil {
		t.Fatalf("CommandResult: %v", err)
	}
	if res != canonical.CommandResultTimeout {
		t.Errorf("result = %v, want timeout", res)
	}

	if _, err := DecodeAck([]byte("{")); !errors.Is(err, ErrDecode) {
		t.Errorf("malformed ack error = %v", err)
	}
	if _, err := DecodeAck([]byte(`{"v":3}`)); !errors.Is(err, ErrDecode) {
		t.Errorf("ack version error = %v", err)
	}
	if _, err := (CommandAck{Result: "nope"}).CommandResult(); !errors.Is(err, ErrDecode) {
		t.Errorf("unknown result error = %v", err)
	}
}

func TestEnumTextUnmappedValue(t *testing.T) {
	t.Parallel()

	if got := alarmSourceText.name(canonical.AlarmSource(200)); got != "unmapped(200)" {
		t.Errorf("name = %q, want unmapped(200)", got)
	}
	if _, err := alarmSourceText.parse("alarm source", "nope"); !errors.Is(err, ErrDecode) {
		t.Errorf("parse error = %v, want ErrDecode", err)
	}
}

func TestConstellationCodec(t *testing.T) {
	t.Parallel()

	if got := encodeConstellations(0); got != nil {
		t.Errorf("encodeConstellations(0) = %v, want nil", got)
	}
	all := canonical.ConstellationGPS | canonical.ConstellationBeiDou | canonical.ConstellationGLONASS | canonical.ConstellationGalileo
	names := encodeConstellations(all)
	got, err := decodeConstellations(names)
	if err != nil {
		t.Fatalf("decodeConstellations: %v", err)
	}
	if got != all {
		t.Errorf("round trip = %v, want %v", got, all)
	}
}

// ---------------------------------------------------------------------------
// Wire completeness.
//
// The envelope is a hand-written projection of canonical.Event, and nothing in
// the type system connects the two. A field added to the canonical event and
// forgotten here is simply absent from every payload the gateway publishes, and
// nothing downstream notices: WireVersion does not bump for a new field (see
// its documentation), so a consumer cannot even reject the payload — it just
// never learns the field exists.
//
// A fixture-driven round trip cannot catch that, because the fixture is written
// by the same person who forgot. These two assertions close the loop from both
// ends: the first says every canonical field has somewhere on the wire to land,
// the second says the fixture actually exercises it, and TestEventRoundTrip
// then proves the value survives in both directions.
//
// canonical lives in jt-protocol and is not editable from here, which is
// exactly why the assertion is reflective rather than a list.
// ---------------------------------------------------------------------------

// wireFieldAliases names the fields the envelope deliberately spells
// differently. Each one is a unit or an encoding made explicit on the wire,
// which is a contract decision rather than an oversight; anything not listed
// here has to match by name.
var wireFieldAliases = map[string]string{
	"ClockSkew":      "ClockSkewMS",       // duration rendered as integer milliseconds
	"SignalStrength": "SignalStrengthDBM", // dBm stated rather than implied
	"Value":          "ValueHex",          // raw TLV bytes rendered as hex for vendor conversations
}

// timeType is a leaf: time.Time's internals are not part of anybody's schema.
var timeType = reflect.TypeOf(time.Time{})

// payloadStruct unwraps pointers, slices, arrays and map values to the struct
// underneath, reporting false when there is no struct there to recurse into.
func payloadStruct(t reflect.Type) (reflect.Type, bool) {
	for {
		k := t.Kind()
		if k == reflect.Pointer || k == reflect.Slice || k == reflect.Array || k == reflect.Map {
			t = t.Elem()
			continue
		}
		if k == reflect.Struct && t != timeType {
			return t, true
		}
		return nil, false
	}
}

// TestEventEnvelopeCoversEveryCanonicalField walks canonical.Event's field set,
// recursing into every payload struct, and fails on any field the envelope has
// no home for.
func TestEventEnvelopeCoversEveryCanonicalField(t *testing.T) {
	t.Parallel()

	assertCovered(t, "canonical.Event",
		reflect.TypeOf(canonical.Event{}),
		reflect.TypeOf(EventEnvelope{}),
		map[[2]reflect.Type]bool{})
}

func assertCovered(t *testing.T, path string, canon, wire reflect.Type, seen map[[2]reflect.Type]bool) {
	t.Helper()

	pair := [2]reflect.Type{canon, wire}
	if seen[pair] {
		return
	}
	seen[pair] = true

	for i := range canon.NumField() {
		f := canon.Field(i)
		if !f.IsExported() {
			continue
		}
		want := f.Name
		if alias, ok := wireFieldAliases[want]; ok {
			want = alias
		}
		wf, ok := wire.FieldByName(want)
		if !ok {
			t.Errorf("%s.%s (%s) has no counterpart in %s.\n"+
				"A canonical field the envelope does not carry is dropped from every payload the "+
				"gateway publishes, and WireVersion does not bump for a new field, so no consumer "+
				"ever finds out. Wire it into NewEventEnvelope and Canonical, add it to fullEvent, "+
				"or record a deliberate rename in wireFieldAliases.",
				path, f.Name, f.Type, wire)
			continue
		}

		cs, cok := payloadStruct(f.Type)
		ws, wok := payloadStruct(wf.Type)
		switch {
		case cok && wok:
			assertCovered(t, path+"."+f.Name, cs, ws, seen)
		case cok:
			t.Errorf("%s.%s is the struct %s but %s.%s is %s: a payload flattened into a scalar "+
				"loses fields silently.", path, f.Name, cs, wire, wf.Name, wf.Type)
		}
	}
}

// TestFullEventPopulatesEveryCanonicalField keeps the fixture honest.
//
// TestEventRoundTrip compares whole events with reflect.DeepEqual, which only
// proves as much as the fixture populates: a field left at its zero value
// survives an envelope that ignores it completely. So every field, recursively,
// must carry a distinguishable value.
//
// Slice and map elements are unioned rather than checked individually, because
// a two-entry map of channel states is how the fixture covers three booleans
// without three entries.
func TestFullEventPopulatesEveryCanonicalField(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	nonZero := map[string]bool{}
	recordFields("canonical.Event", reflect.ValueOf(fullEvent()), seen, nonZero)

	missing := make([]string, 0, len(seen))
	for path := range seen {
		if !nonZero[path] {
			missing = append(missing, path)
		}
	}
	sort.Strings(missing)
	for _, path := range missing {
		t.Errorf("fullEvent leaves %s at its zero value, so TestEventRoundTrip proves nothing "+
			"about it — an envelope that dropped the field entirely would still round-trip.", path)
	}
}

func recordFields(path string, v reflect.Value, seen, nonZero map[string]bool) {
	k := v.Kind()
	switch {
	case k == reflect.Pointer || k == reflect.Interface:
		seen[path] = true
		if v.IsNil() {
			return
		}
		nonZero[path] = true
		recordFields(path, v.Elem(), seen, nonZero)
	case k == reflect.Slice || k == reflect.Array:
		seen[path] = true
		if v.Len() == 0 {
			return
		}
		nonZero[path] = true
		for i := range v.Len() {
			recordFields(path+"[]", v.Index(i), seen, nonZero)
		}
	case k == reflect.Map:
		seen[path] = true
		if v.Len() == 0 {
			return
		}
		nonZero[path] = true
		for _, key := range v.MapKeys() {
			recordFields(path+"[]", v.MapIndex(key), seen, nonZero)
		}
	case k == reflect.Struct && v.Type() != timeType:
		// The struct itself is never the leaf; only what it holds is.
		for i := range v.NumField() {
			if !v.Type().Field(i).IsExported() {
				continue
			}
			recordFields(path+"."+v.Type().Field(i).Name, v.Field(i), seen, nonZero)
		}
	default:
		seen[path] = true
		if !v.IsZero() {
			nonZero[path] = true
		}
	}
}
