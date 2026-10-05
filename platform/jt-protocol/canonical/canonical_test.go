package canonical_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// TestParseDeviceID pins the identity rule the requirement documents state
// plainly: a 15-digit IMEI is "the sole identifier in the ecosystem".
//
// Validation is structural only. Field devices are known to ship with invalid
// Luhn check digits, and rejecting them at the gateway would drop real traffic
// from real vehicles — so check-digit validity is reported separately rather
// than enforced.
func TestParseDeviceID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{name: "valid", in: "861234567890123"},
		{name: "all_zeros_is_structurally_valid", in: "000000000000000"},
		{name: "too_short", in: "86123456789012", wantErr: true},
		{name: "too_long", in: "8612345678901234", wantErr: true},
		{name: "empty", in: "", wantErr: true},
		{name: "letter", in: "86123456789012A", wantErr: true},
		{name: "leading_space", in: " 61234567890123", wantErr: true},
		{name: "unicode_digit", in: "８61234567890123", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := canonical.ParseDeviceID(tt.in)

			if tt.wantErr {
				if !errors.Is(err, canonical.ErrInvalidDeviceID) {
					t.Fatalf("err = %v, want ErrInvalidDeviceID", err)
				}
				if got != "" {
					t.Errorf("returned %q alongside an error", got)
				}
				if canonical.DeviceID(tt.in).Valid() {
					t.Error("Valid() = true for a rejected identifier")
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if got.String() != tt.in {
				t.Errorf("String() = %q, want %q", got, tt.in)
			}
			if !got.Valid() {
				t.Error("Valid() = false for an accepted identifier")
			}
		})
	}
}

// TestDeviceIDLuhn covers the check digit, which is reported but never
// enforced. A false result is worth filing as a device-quality finding; it is
// not grounds for refusing traffic.
func TestDeviceIDLuhn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   canonical.DeviceID
		want bool
	}{
		// 49015420323751 + check digit 8 is the canonical IMEI example.
		{name: "valid_check_digit", in: "490154203237518", want: true},
		{name: "invalid_check_digit", in: "490154203237511", want: false},
		{name: "not_an_imei_at_all", in: "abc", want: false},
		{name: "empty", in: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.in.LuhnValid(); got != tt.want {
				t.Errorf("LuhnValid() = %v, want %v", got, tt.want)
			}
		})
	}

	// The critical property: a bad check digit must not make the identifier
	// unusable, because real devices ship with them.
	bad := canonical.DeviceID("490154203237511")
	if !bad.Valid() {
		t.Error("a device with an invalid check digit was rejected structurally")
	}
}

func TestParseTenantID(t *testing.T) {
	t.Parallel()

	if _, err := canonical.ParseTenantID(""); !errors.Is(err, canonical.ErrInvalidTenantID) {
		t.Errorf("empty tenant: err = %v, want ErrInvalidTenantID", err)
	}
	if _, err := canonical.ParseTenantID(strings.Repeat("x", 65)); !errors.Is(err, canonical.ErrInvalidTenantID) {
		t.Errorf("over-long tenant: err = %v, want ErrInvalidTenantID", err)
	}
	got, err := canonical.ParseTenantID("acme-fleet")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if got.String() != "acme-fleet" {
		t.Errorf("String() = %q", got)
	}
}

// TestEnumNamesAndValidity walks every canonical enumeration.
//
// The zero value of each is deliberately invalid: a field that was never set
// must be distinguishable from one deliberately set to a real value, because
// "unspecified" silently behaving as a legitimate choice is how a missing
// mapping becomes wrong data.
func TestEnumNamesAndValidity(t *testing.T) {
	t.Parallel()

	t.Run("event_kind", func(t *testing.T) {
		t.Parallel()
		if canonical.EventKindUnspecified.Valid() {
			t.Error("the zero EventKind reports valid")
		}
		for _, k := range []canonical.EventKind{
			canonical.EventKindPosition, canonical.EventKindAlarm,
			canonical.EventKindStatus, canonical.EventKindMedia,
			canonical.EventKindHealth, canonical.EventKindTamper,
			canonical.EventKindLifecycle,
		} {
			if !k.Valid() {
				t.Errorf("EventKind(%d).Valid() = false", k)
			}
			if k.String() == "" {
				t.Errorf("EventKind(%d).String() is empty", k)
			}
		}
		if got := canonical.EventKind(200).String(); !strings.Contains(got, "200") {
			t.Errorf("an undefined EventKind rendered %q; it must name its value", got)
		}
	})

	t.Run("alarm_kind", func(t *testing.T) {
		t.Parallel()
		if canonical.AlarmKindUnspecified.Valid() {
			t.Error("the zero AlarmKind reports valid")
		}
		for _, k := range []canonical.AlarmKind{
			canonical.AlarmKindSOS, canonical.AlarmKindCollision,
			canonical.AlarmKindLensCovered, canonical.AlarmKindDMSFatigue,
			canonical.AlarmKindStorageRemoved, canonical.AlarmKindUnknown,
		} {
			if !k.Valid() {
				t.Errorf("AlarmKind(%d).Valid() = false", k)
			}
		}
		if got := canonical.AlarmKind(9999).String(); !strings.Contains(got, "9999") {
			t.Errorf("an undefined AlarmKind rendered %q", got)
		}
	})

	t.Run("command_kind", func(t *testing.T) {
		t.Parallel()
		if canonical.CommandKindUnspecified.Valid() {
			t.Error("the zero CommandKind reports valid")
		}
		for _, k := range []canonical.CommandKind{
			canonical.CommandKindReboot, canonical.CommandKindFormatStorage,
			canonical.CommandKindWake, canonical.CommandKindStartLiveStream,
		} {
			if !k.Valid() || k.String() == "" {
				t.Errorf("CommandKind(%d) is not usable", k)
			}
		}
		if got := canonical.CommandKind(9999).String(); !strings.Contains(got, "9999") {
			t.Errorf("an undefined CommandKind rendered %q", got)
		}
	})

	t.Run("roles_variants_and_the_rest", func(t *testing.T) {
		t.Parallel()
		if canonical.ChannelRoleUnspecified.Valid() || canonical.VariantUnspecified.Valid() {
			t.Error("a zero role or variant reports valid")
		}
		for _, r := range []canonical.ChannelRole{
			canonical.ChannelRoleFront, canonical.ChannelRoleRear, canonical.ChannelRoleCabin,
		} {
			if !r.Valid() || r.String() == "" {
				t.Errorf("ChannelRole(%d) is not usable", r)
			}
		}
		for _, v := range []canonical.Variant{
			canonical.VariantFront, canonical.VariantFrontRear, canonical.VariantFrontCabin,
		} {
			if !v.Valid() || v.String() == "" {
				t.Errorf("Variant(%d) is not usable", v)
			}
		}
		// Undefined values must render diagnosably rather than empty.
		for _, s := range []string{
			canonical.ChannelRole(9).String(), canonical.Variant(9).String(),
			canonical.Severity(9).String(), canonical.Resolution(9).String(),
			canonical.VideoCodec(9).String(), canonical.CommandResult(9).String(),
		} {
			if s == "" {
				t.Error("an undefined enum rendered empty")
			}
		}
	})
}

// TestDestructiveAndIdempotent pins the single most consequential predicate in
// the command path.
//
// A dispatch timeout means the REPLY was lost, not the command. Retrying a
// reboot, a format, a firmware upgrade or a server-endpoint change on a lost
// acknowledgement is how a fleet gets bricked, so those four must never be
// retryable and must always demand confirmation.
func TestDestructiveAndIdempotent(t *testing.T) {
	t.Parallel()

	destructive := []canonical.CommandKind{
		canonical.CommandKindFormatStorage,
		canonical.CommandKindReboot,
		canonical.CommandKindSetServerEndpoint,
		canonical.CommandKindUpgradeFirmware,
	}
	for _, k := range destructive {
		if !k.Destructive() {
			t.Errorf("%s is not marked destructive", k)
		}
		if k.Idempotent() {
			t.Errorf("%s is retryable; a lost ACK would resend it", k)
		}
	}

	safe := []canonical.CommandKind{
		canonical.CommandKindQueryDeviceInfo,
		canonical.CommandKindStartLiveStream,
		canonical.CommandKindSetBitrate,
		canonical.CommandKindWake,
	}
	for _, k := range safe {
		if k.Destructive() {
			t.Errorf("%s is marked destructive", k)
		}
		if !k.Idempotent() {
			t.Errorf("%s is not retryable, which needlessly fails on a lost ACK", k)
		}
	}

	// SetServerEndpoint deserves its own note: a wrong address is
	// unrecoverable over the data link, because the device then connects to
	// nothing and only an out-of-band SMS can reach it.
	if !canonical.CommandKindSetServerEndpoint.Destructive() {
		t.Error("changing the server endpoint must require confirmation")
	}
}

func TestConfirmationExpiry(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)
	c := &canonical.Confirmation{
		Token:     "t",
		IssuedAt:  base,
		ExpiresAt: base.Add(time.Minute),
	}

	if c.Expired(base) {
		t.Error("a fresh confirmation reports expired")
	}
	if !c.Expired(base.Add(time.Minute)) {
		t.Error("a confirmation is not expired at exactly its expiry instant")
	}
	if !c.Expired(base.Add(2 * time.Minute)) {
		t.Error("a stale confirmation reports valid")
	}
	// A nil confirmation is expired, so a missing token can never be mistaken
	// for a valid one.
	var nilConf *canonical.Confirmation
	if !nilConf.Expired(base) {
		t.Error("a nil confirmation reports valid")
	}
}

func TestConstellations(t *testing.T) {
	t.Parallel()

	c := canonical.ConstellationGPS | canonical.ConstellationBeiDou
	if !c.Has(canonical.ConstellationGPS) || !c.Has(canonical.ConstellationBeiDou) {
		t.Error("Has() missed a set constellation")
	}
	if c.Has(canonical.ConstellationGalileo) {
		t.Error("Has() reported an unset constellation")
	}
	if !c.Has(canonical.ConstellationGPS | canonical.ConstellationBeiDou) {
		t.Error("Has() requires ALL bits in the argument")
	}
	if c.Has(canonical.ConstellationGPS | canonical.ConstellationGalileo) {
		t.Error("Has() returned true when only some requested bits were set")
	}
	if canonical.Constellations(0).Has(canonical.ConstellationGPS) {
		t.Error("an empty set reported a constellation")
	}
}

func TestRawRefZero(t *testing.T) {
	t.Parallel()

	if !(canonical.RawRef{}).Zero() {
		t.Error("the zero RawRef does not report Zero")
	}
	if (canonical.RawRef{CaptureID: "c", Offset: 1, Length: 2}).Zero() {
		t.Error("a populated RawRef reports Zero")
	}
}

// TestTextMarshalling pins the property that makes device profiles reviewable:
// enumerations are named in YAML, not numbered.
//
// `code: collision` survives a renumbering and reads correctly in a pull
// request; `code: 2` does neither. Unmarshalling is strict — an unrecognised
// name is an error, never a silent zero value — because a profile naming an
// alarm that does not exist is a typo that must surface when the profile loads
// rather than a rule that quietly never fires.
func TestTextMarshalling(t *testing.T) {
	t.Parallel()

	t.Run("round_trip", func(t *testing.T) {
		t.Parallel()

		type doc struct {
			Alarm    canonical.AlarmKind   `json:"alarm"`
			Command  canonical.CommandKind `json:"command"`
			Severity canonical.Severity    `json:"severity"`
			Role     canonical.ChannelRole `json:"role"`
			Variant  canonical.Variant     `json:"variant"`
			Res      canonical.Resolution  `json:"res"`
			Codec    canonical.VideoCodec  `json:"codec"`
			Event    canonical.EventKind   `json:"event"`
		}
		in := doc{
			Alarm:    canonical.AlarmKindCollision,
			Command:  canonical.CommandKindFormatStorage,
			Severity: canonical.SeverityCritical,
			Role:     canonical.ChannelRoleCabin,
			Variant:  canonical.VariantFrontCabin,
			Res:      canonical.Resolution1080p,
			Codec:    canonical.VideoCodecH265,
			Event:    canonical.EventKindPosition,
		}

		b, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		// Names, not numbers — that is the whole point.
		for _, want := range []string{
			"collision", "format_storage", "critical", "cabin",
			"front_cabin", "1080p", "h265", "position",
		} {
			if !strings.Contains(string(b), want) {
				t.Errorf("encoded form does not name %q: %s", want, b)
			}
		}

		var out doc
		if err = json.Unmarshal(b, &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out != in {
			t.Errorf("round trip: got %+v, want %+v", out, in)
		}
	})

	t.Run("unknown_names_are_rejected", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			doc  string
			into any
		}{
			{name: "alarm", doc: `"no_such_alarm"`, into: new(canonical.AlarmKind)},
			{name: "command", doc: `"no_such_command"`, into: new(canonical.CommandKind)},
			{name: "severity", doc: `"catastrophic"`, into: new(canonical.Severity)},
			{name: "role", doc: `"boot"`, into: new(canonical.ChannelRole)},
			{name: "variant", doc: `"front_side"`, into: new(canonical.Variant)},
			{name: "resolution", doc: `"4k"`, into: new(canonical.Resolution)},
			{name: "codec", doc: `"av1"`, into: new(canonical.VideoCodec)},
			{name: "event", doc: `"telepathy"`, into: new(canonical.EventKind)},
		}
		for _, tt := range cases {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				err := json.Unmarshal([]byte(tt.doc), tt.into)
				if err == nil {
					t.Fatalf("%s accepted an unknown name; it would bind to the zero value and never fire", tt.name)
				}
				if !strings.Contains(err.Error(), strings.Trim(tt.doc, `"`)) {
					t.Errorf("error does not name the offending value: %v", err)
				}
			})
		}
	})
}

// TestEnumStringersAreTotal checks the two enums that only recently gained a
// String method. Both had duplicate mapping switches in downstream packages
// before this; the point of the test is that the table here stays the single
// place those labels are defined, and that an out-of-range value renders
// diagnosably rather than silently as "unspecified".
func TestEnumStringersAreTotal(t *testing.T) {
	t.Parallel()

	sources := map[canonical.AlarmSource]string{
		canonical.AlarmSourceUnspecified: "unspecified",
		canonical.AlarmSourceStatusWord:  "status_word",
		canonical.AlarmSourceExtendedTLV: "extended_tlv",
		canonical.AlarmSourcePassthrough: "passthrough",
		canonical.AlarmSourceSMS:         "sms",
		canonical.AlarmSourceDerived:     "derived",
		canonical.AlarmSource(200):       "AlarmSource(200)",
	}
	for in, want := range sources {
		if got := in.String(); got != want {
			t.Errorf("AlarmSource(%d).String() = %q, want %q", uint8(in), got, want)
		}
	}

	transitions := map[canonical.LifecycleTransition]string{
		canonical.LifecycleUnspecified:   "unspecified",
		canonical.LifecycleConnected:     "connected",
		canonical.LifecycleRegistered:    "registered",
		canonical.LifecycleAuthenticated: "authenticated",
		canonical.LifecycleAuthRejected:  "auth_rejected",
		canonical.LifecycleDisconnected:  "disconnected",
		canonical.LifecycleLoggedOut:     "logged_out",
		canonical.LifecycleTransition(9): "LifecycleTransition(9)",
	}
	for in, want := range transitions {
		if got := in.String(); got != want {
			t.Errorf("LifecycleTransition(%d).String() = %q, want %q", uint8(in), got, want)
		}
	}
}
