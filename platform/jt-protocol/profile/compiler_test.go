package profile_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// liveStreamBinding is the one data-link message binding validProfile carries.
// Built rather than written as a literal so the exhaustive linter does not
// demand every canonical command appear in it.
func liveStreamBinding() map[canonical.CommandKind]uint16 {
	m := make(map[canonical.CommandKind]uint16, 1)
	m[canonical.CommandKindStartLiveStream] = 0x9101
	return m
}

// validProfile returns a profile that passes every validation rule, so a test
// can break exactly one thing and attribute the failure to it.
func validProfile() profile.Profile {
	cmds := make(map[canonical.CommandKind]profile.SMSCommand, len(profile.SMSCommandSet()))
	for _, k := range profile.SMSCommandSet() {
		cmds[k] = profile.SMSCommand{Cmd: "CMD", Args: []string{"arg"}}
	}

	return profile.Profile{
		APIVersion: profile.SchemaVersion,
		ID:         "test/valid",
		Version:    2,
		Status:     profile.StatusPublished,
		Variant:    canonical.VariantFrontCabin,
		Match: profile.Match{
			IMEIPrefix:      []string{"8611"},
			ManufacturerID:  []string{"ACME"},
			TerminalModel:   []string{"DC-FC*"},
			FirmwarePattern: `^1\.`,
		},
		Transport: profile.Transport{
			HeaderDialect:   profile.Dialect2019,
			TerminalIDWidth: 10,
			Timezone:        "UTC",
			MaxBodyLen:      1023,
			Subpackage: profile.Subpackage{
				Key: profile.SubpackageKeyMsgIDTotal, TTL: 30 * time.Second,
				Retransmit: true, MaxGroups: 4, MaxBytes: 65536,
			},
			Strings:           profile.EncodingGBK,
			HeartbeatInterval: 30 * time.Second,
			AuthRequired:      true,
		},
		Media: profile.Media{
			Network:         "tcp",
			Port:            1078,
			TerminalIDWidth: profile.MediaIDWidth10,
			PayloadTypes:    map[uint8]string{98: "h264", 99: "h265"},
			MaxBodyBytes:    950,
			Channels: []profile.Channel{
				{
					ID: 1, Role: canonical.ChannelRoleFront, Streams: []string{"main", "sub"},
					Audio: true, MaxResolution: canonical.Resolution1080p,
				},
				{
					ID: 2, Role: canonical.ChannelRoleCabin, Streams: []string{"main"},
					Audio: true, PrivacyCapable: true, MaxResolution: canonical.Resolution720p,
				},
			},
		},
		Messages: profile.Messages{
			Replies:  map[uint16][]uint16{0x9101: {0x0001}, 0x9205: {0x1205}},
			Commands: liveStreamBinding(),
			Vendor:   map[uint16]profile.VendorMessage{0xA000: {Name: "dms_event", Decoder: "raw"}},
		},
		Alarms: profile.Alarms{
			StatusWord: map[int]profile.AlarmBinding{
				0:  {Code: canonical.AlarmKindSOS, Severity: canonical.SeverityCritical},
				31: {Code: canonical.AlarmKindCollision, Severity: canonical.SeverityCritical},
			},
			Extended: []profile.ExtendedAlarm{
				{Source: "tlv:0xE4", Bit: 2, Code: canonical.AlarmKindDMSFatigue, Severity: canonical.SeverityWarning},
			},
		},
		Extras: map[uint8]profile.Extra{
			0x01: {Name: "mileage", Type: "u32", Scale: 0.1, Unit: "km"},
		},
		Capabilities: profile.Capabilities{
			Channels:            2,
			CabinPrivacy:        true,
			DMSStatus:           true,
			SnapshotTrigger:     true,
			Codecs:              []canonical.VideoCodec{canonical.VideoCodecH264, canonical.VideoCodecH265},
			BitrateMinKbps:      64,
			BitrateMaxKbps:      8192,
			SnapshotIntervalMin: 5 * time.Second,
			SnapshotIntervalMax: 30 * time.Second,
		},
		SMS: profile.SMS{
			Provider: "smpp",
			Syntax: profile.SMSSyntax{
				Template: "*{password}#{cmd}#{args}#", ArgSeparator: ",",
				ResponsePattern: "^(?P<cmd>[A-Z]+):(?P<result>OK|FAIL)$", RequiresPassword: true,
			},
			Commands:  cmds,
			RateLimit: 10,
		},
		Quirks: []profile.Quirk{
			{ID: "q-heartbeat-drift", Description: "heartbeat drifts", Evidence: "captures/q1.pcap", ObservedFirst: "2026-01-01"},
		},
		UnknownPolicy: profile.UnknownPolicyRecord,
	}
}

// TestCompileAcceptsAValidProfile is the control for every rejection test
// below: if this ever fails, the rejections prove nothing.
func TestCompileAcceptsAValidProfile(t *testing.T) {
	t.Parallel()

	c, err := profile.Compile(validProfile())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if c.ID != "test/valid" || c.Version != 2 {
		t.Errorf("compiled = %s v%d, want test/valid v2", c.ID, c.Version)
	}
	if c.Timezone == nil {
		t.Fatal("compiled profile has no timezone")
	}
	if c.Variant != canonical.VariantFrontCabin {
		t.Errorf("Variant = %v, want front_cabin", c.Variant)
	}
}

// TestValidationRules walks every rule in the failing direction. Each one exists
// because the failure it prevents is silent: a profile that compiles with a
// wrong binding misdecodes real device traffic and looks like a device fault.
func TestValidationRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		corrupt func(*profile.Profile)
		wantMsg string
	}{
		{
			name:    "empty_id",
			corrupt: func(p *profile.Profile) { p.ID = "" },
			wantMsg: "id is empty",
		},
		{
			// Version is stamped onto every event and archived frame, so a
			// published profile without one makes history un-re-decodable.
			name:    "published_without_a_version",
			corrupt: func(p *profile.Profile) { p.Version = 0 },
			wantMsg: "version",
		},
		{
			name:    "published_without_a_variant",
			corrupt: func(p *profile.Profile) { p.Variant = canonical.VariantUnspecified },
			wantMsg: "variant",
		},
		{
			// The body-length field is ten bits wide.
			name:    "body_length_above_the_ten_bit_field",
			corrupt: func(p *profile.Profile) { p.Transport.MaxBodyLen = 1024 },
			wantMsg: "maxBodyLen",
		},
		{
			name:    "media_body_above_the_standard_cap",
			corrupt: func(p *profile.Profile) { p.Media.MaxBodyBytes = 951 },
			wantMsg: "maxBodyBytes",
		},
		{
			name:    "unknown_header_dialect",
			corrupt: func(p *profile.Profile) { p.Transport.HeaderDialect = "v2025" },
			wantMsg: "headerDialect",
		},
		{
			name:    "empty_header_dialect",
			corrupt: func(p *profile.Profile) { p.Transport.HeaderDialect = "" },
			wantMsg: "headerDialect",
		},
		{
			name:    "unknown_string_encoding",
			corrupt: func(p *profile.Profile) { p.Transport.Strings = "ebcdic" },
			wantMsg: "strings",
		},
		{
			// The protocol carries no timezone, so the profile must supply one.
			// Guessing shifts every trip and every alarm by hours.
			name:    "empty_timezone",
			corrupt: func(p *profile.Profile) { p.Transport.Timezone = "" },
			wantMsg: "bcdTimezone",
		},
		{
			// "Local" is whatever TZ the host carries, so the same archived
			// frame would decode up to twelve hours apart on a laptop, a CI
			// runner and a production pod, and re-decoding history under a
			// corrected profile would stop being reproducible.
			name:    "host_dependent_timezone",
			corrupt: func(p *profile.Profile) { p.Transport.Timezone = "Local" },
			wantMsg: "bcdTimezone",
		},
		{
			// An unsigned reading multiplied by a negative factor counts
			// backwards fleet-wide and looks like a device fault.
			name: "negative_extra_scale",
			corrupt: func(p *profile.Profile) {
				p.Extras = map[uint8]profile.Extra{
					0x01: {Name: "mileage", Type: profile.ExtraTypeU32, Scale: -0.1, Unit: "km"},
				}
			},
			wantMsg: "negative factor",
		},
		{
			// HasPrefix(imei, "") is true for every device, so one empty entry
			// captures the whole fleet at specificity zero.
			name: "empty_imei_prefix",
			corrupt: func(p *profile.Profile) {
				p.Match.IMEIPrefix = []string{""}
			},
			wantMsg: "match.imeiPrefix[0]",
		},
		{
			name:    "unknown_media_terminal_id_width",
			corrupt: func(p *profile.Profile) { p.Media.TerminalIDWidth = "8" },
			wantMsg: "media.terminalIdWidth",
		},
		{
			name:    "channel_count_disagrees_with_the_channel_list",
			corrupt: func(p *profile.Profile) { p.Capabilities.Channels = 3 },
			wantMsg: "capabilities.channels",
		},
		{
			name: "channel_with_an_undefined_role",
			corrupt: func(p *profile.Profile) {
				p.Media.Channels[1].Role = canonical.ChannelRoleUnspecified
			},
			wantMsg: "not a defined camera role",
		},
		{
			// Two channels claiming the same role means every consumer asking
			// for "the front camera" gets an arbitrary one of them.
			name: "duplicate_role",
			corrupt: func(p *profile.Profile) {
				p.Media.Channels[1].Role = canonical.ChannelRoleFront
				p.Media.Channels[1].PrivacyCapable = true
			},
			wantMsg: "claimed by more than one channel",
		},
		{
			name: "duplicate_logical_channel_number",
			corrupt: func(p *profile.Profile) {
				p.Media.Channels[1].ID = 1
			},
			wantMsg: "declared more than once",
		},
		{
			// The privacy toggle is a shipped mitigation for driver and union
			// resistance, so claiming it without a channel able to honour it is
			// a compliance failure, not a typo.
			name: "cabin_privacy_with_no_capable_channel",
			corrupt: func(p *profile.Profile) {
				p.Media.Channels[1].PrivacyCapable = false
			},
			wantMsg: "no channel is privacyCapable",
		},
		{
			name: "alarm_bit_above_the_word",
			corrupt: func(p *profile.Profile) {
				p.Alarms.StatusWord[32] = profile.AlarmBinding{Code: canonical.AlarmKindSOS}
			},
			wantMsg: "outside the 32-bit alarm word",
		},
		{
			name: "negative_alarm_bit",
			corrupt: func(p *profile.Profile) {
				p.Alarms.StatusWord[-1] = profile.AlarmBinding{Code: canonical.AlarmKindSOS}
			},
			wantMsg: "outside the 32-bit alarm word",
		},
		{
			// An unmapped alarm bit must become a finding; a bit mapped to the
			// zero value would fire an alarm nobody can act on.
			name: "alarm_bit_mapped_to_no_alarm_kind",
			corrupt: func(p *profile.Profile) {
				p.Alarms.StatusWord[3] = profile.AlarmBinding{Code: canonical.AlarmKindUnspecified}
			},
			wantMsg: "not a defined alarm kind",
		},
		{
			name: "extended_alarm_without_a_source",
			corrupt: func(p *profile.Profile) {
				p.Alarms.Extended[0].Source = ""
			},
			wantMsg: "no source",
		},
		{
			name: "extended_alarm_mapped_to_no_alarm_kind",
			corrupt: func(p *profile.Profile) {
				p.Alarms.Extended[0].Code = canonical.AlarmKindUnspecified
			},
			wantMsg: "not a defined alarm kind",
		},
		{
			name: "sms_command_unmentioned",
			corrupt: func(p *profile.Profile) {
				delete(p.SMS.Commands, canonical.CommandKindFormatStorage)
			},
			wantMsg: "format_storage",
		},
		{
			name: "sms_command_unsupported_without_a_reason",
			corrupt: func(p *profile.Profile) {
				p.SMS.Commands[canonical.CommandKindWake] = profile.SMSCommand{Unsupported: true}
			},
			wantMsg: "declared unsupported with no reason",
		},
		{
			name: "sms_command_bound_to_an_empty_token",
			corrupt: func(p *profile.Profile) {
				p.SMS.Commands[canonical.CommandKindReboot] = profile.SMSCommand{}
			},
			wantMsg: "empty vendor token",
		},
		{
			// Anyone who learns a device's number could otherwise format its
			// storage and destroy evidence.
			name: "unauthenticated_sms_channel",
			corrupt: func(p *profile.Profile) {
				p.SMS.Syntax.RequiresPassword = false
			},
			wantMsg: "requiresPassword",
		},
		{
			name: "quirk_without_an_id",
			corrupt: func(p *profile.Profile) {
				p.Quirks[0].ID = ""
			},
			wantMsg: "quirk has no id",
		},
		{
			// A quirk without a capture is folklore, and folklore accumulates.
			name: "quirk_without_evidence",
			corrupt: func(p *profile.Profile) {
				p.Quirks[0].Evidence = ""
			},
			wantMsg: "cites no evidence",
		},
		{
			name: "unknown_unknown_policy",
			corrupt: func(p *profile.Profile) {
				p.UnknownPolicy = "drop"
			},
			wantMsg: "unknownPolicy",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := validProfile()
			tt.corrupt(&p)

			c, err := profile.Compile(p)
			if !errors.Is(err, profile.ErrInvalidProfile) {
				t.Fatalf("err = %v, want ErrInvalidProfile", err)
			}
			if c != nil {
				t.Error("Compile returned a usable profile alongside an error")
			}
			if !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("error does not mention %q:\n%s", tt.wantMsg, err)
			}
		})
	}
}

// TestValidationAccepts pins the passing direction of the rules that have a
// legitimate permissive case. Over-strict validation is its own failure: it
// blocks the baseline and the bootstrap profile from loading at all.
func TestValidationAccepts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		adjust func(*profile.Profile)
		why    string
	}{
		{
			// A baseline describes a protocol edition rather than a device, so
			// it legitimately names no variant and carries no version.
			name: "unpublished_profile_without_a_variant_or_version",
			adjust: func(p *profile.Profile) {
				p.Status = profile.StatusCandidate
				p.Version = 0
				p.Variant = canonical.VariantUnspecified
			},
			why: "a baseline is a template, not something a device binds to",
		},
		{
			name:   "draft_status",
			adjust: func(p *profile.Profile) { p.Status = profile.StatusDraft; p.Version = 0 },
			why:    "a draft is still authorable",
		},
		{
			name:   "auto_header_dialect",
			adjust: func(p *profile.Profile) { p.Transport.HeaderDialect = profile.DialectAuto },
			why:    "firmware mislabels its own edition often enough that auto must be allowed",
		},
		{
			name:   "utf8_strings",
			adjust: func(p *profile.Profile) { p.Transport.Strings = profile.EncodingUTF8 },
			why:    "some vendor firmware ships UTF-8 despite the specification",
		},
		{
			name:   "media_width_six",
			adjust: func(p *profile.Profile) { p.Media.TerminalIDWidth = profile.MediaIDWidth6 },
			why:    "JT/T 1078-2016 specifies BCD[6]",
		},
		{
			name:   "media_width_probe",
			adjust: func(p *profile.Profile) { p.Media.TerminalIDWidth = profile.MediaIDWidthProbe },
			why:    "the width is genuinely unresolved and must be measurable",
		},
		{
			name:   "media_width_unset",
			adjust: func(p *profile.Profile) { p.Media.TerminalIDWidth = "" },
			why:    "an unset width is reported as a gap rather than rejected",
		},
		{
			name:   "unknown_policy_unset",
			adjust: func(p *profile.Profile) { p.UnknownPolicy = "" },
			why:    "the default policy still records rather than drops",
		},
		{
			name:   "unknown_policy_record_and_alert",
			adjust: func(p *profile.Profile) { p.UnknownPolicy = profile.UnknownPolicyRecordAndAlert },
			why:    "the bootstrap profile alerts on anything unexplained",
		},
		{
			name:   "body_length_exactly_at_the_field_maximum",
			adjust: func(p *profile.Profile) { p.Transport.MaxBodyLen = 1023 },
			why:    "1023 is representable in ten bits",
		},
		{
			name:   "media_body_exactly_at_the_cap",
			adjust: func(p *profile.Profile) { p.Media.MaxBodyBytes = 950 },
			why:    "950 is the standard maximum, not one above it",
		},
		{
			name: "no_sms_provider_means_no_password_requirement",
			adjust: func(p *profile.Profile) {
				p.SMS.Provider = ""
				p.SMS.Syntax.RequiresPassword = false
			},
			why: "a profile with no SMS integration has no SMS channel to authenticate",
		},
		{
			name: "all_sms_commands_declared_unsupported_with_reasons",
			adjust: func(p *profile.Profile) {
				for _, k := range profile.SMSCommandSet() {
					p.SMS.Commands[k] = profile.SMSCommand{Unsupported: true, Reason: "vendor has not supplied the dictionary"}
				}
			},
			why: "an honest declaration of ignorance is what the gap report is built from",
		},
		{
			name: "no_channels_at_all",
			adjust: func(p *profile.Profile) {
				p.Media.Channels = nil
				p.Capabilities.Channels = 0
				p.Capabilities.CabinPrivacy = false
			},
			why: "the bootstrap profile knows nothing about the device's cameras yet",
		},
		{
			name:   "alarm_bit_zero_and_thirty_one_are_in_range",
			adjust: func(p *profile.Profile) {},
			why:    "the alarm word is exactly 32 bits wide",
		},
		{
			name: "no_quirks",
			adjust: func(p *profile.Profile) {
				p.Quirks = nil
			},
			why: "a device with no observed deviations is the happy case",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := validProfile()
			tt.adjust(&p)
			if _, err := profile.Compile(p); err != nil {
				t.Errorf("Compile rejected a legitimate profile (%s): %v", tt.why, err)
			}
		})
	}
}

// TestCompileRejectsAnUnloadableTimezone pins the one check that cannot be done
// on the document alone. A timezone the runtime cannot load would leave every
// decoded timestamp silently in UTC while the profile claims otherwise.
func TestCompileRejectsAnUnloadableTimezone(t *testing.T) {
	t.Parallel()

	p := validProfile()
	p.Transport.Timezone = "Mars/Olympus_Mons"

	c, err := profile.Compile(p)
	if !errors.Is(err, profile.ErrUnknownTimezone) {
		t.Fatalf("err = %v, want ErrUnknownTimezone", err)
	}
	if !errors.Is(err, profile.ErrInvalidProfile) {
		t.Errorf("err = %v, want it to also wrap ErrInvalidProfile", err)
	}
	if c != nil {
		t.Error("Compile returned a usable profile alongside an error")
	}
}

// TestValidationReportsEveryProblemAtOnce pins the joined error. A profile
// author fixing one problem per run against a device that is only on the bench
// for an afternoon is how a vendor investigation stalls.
func TestValidationReportsEveryProblemAtOnce(t *testing.T) {
	t.Parallel()

	p := validProfile()
	p.ID = ""
	p.Transport.HeaderDialect = "nonsense"
	p.Transport.Strings = "ebcdic"
	p.Transport.MaxBodyLen = 5000
	p.Media.MaxBodyBytes = 4096
	p.Capabilities.Channels = 9
	p.Quirks[0].Evidence = ""

	_, err := profile.Compile(p)
	if err == nil {
		t.Fatal("Compile accepted a profile broken on seven axes")
	}
	msg := err.Error()
	for _, want := range []string{
		"id is empty", "headerDialect", "strings", "maxBodyLen",
		"maxBodyBytes", "capabilities.channels", "cites no evidence",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("joined error omits %q:\n%s", want, msg)
		}
	}
}

// TestUnboundCommandSentinelIsNotWrapped pins a KNOWN DEFECT rather than hiding
// it. validate's add() renders its arguments through fmt.Sprintf, which does
// not understand %w, so the one call site that passes ErrUnboundCommand
// produces the literal text "%!w(*errors.errorString=...)" and never wraps the
// sentinel. A caller classifying with errors.Is(err, ErrUnboundCommand) — the
// documented way to tell "the vendor has not told us" from "the profile is
// malformed" — silently gets false, and the operator sees a mangled message.
//
// When compiler.go stops routing %w through Sprintf, this test will fail and
// TestUnboundCommandWrapsItsSentinel pins the fix for a real defect: the
// validator built its messages through fmt.Sprintf, which renders %w
// literally, so ErrUnboundCommand was never actually wrapped.
//
// That mattered beyond cosmetics. The sentinel exists so a caller can tell
// "the vendor has not told us this binding" apart from "the profile is
// malformed" — the first is expected and generates the vendor gap report, the
// second is a bug. With the sentinel unwrapped, errors.Is could not
// distinguish them and the operator saw a mangled %!w(...) string.
func TestUnboundCommandWrapsItsSentinel(t *testing.T) {
	t.Parallel()

	p := validProfile()
	delete(p.SMS.Commands, canonical.CommandKindQueryDMSStatus)

	_, err := profile.Compile(p)
	if err == nil {
		t.Fatal("an unmentioned SMS command was accepted")
	}
	if !errors.Is(err, profile.ErrUnboundCommand) {
		t.Errorf("errors.Is(err, ErrUnboundCommand) = false; the sentinel is not wrapped:\n%s", err)
	}
	// It must still be recognisable as a profile problem overall.
	if !errors.Is(err, profile.ErrInvalidProfile) {
		t.Errorf("errors.Is(err, ErrInvalidProfile) = false:\n%s", err)
	}
	if strings.Contains(err.Error(), "%!w(") {
		t.Errorf("the message still contains a literal verb:\n%s", err)
	}
	// The command name reaches the operator, which is what makes the error
	// actionable rather than merely correct.
	if !strings.Contains(err.Error(), "query_dms_status") {
		t.Errorf("error does not name the unbound command:\n%s", err)
	}
}

// TestSMSCommandSetIsACopy pins that callers cannot corrupt the canonical list.
// It is the definition of exhaustiveness for the gap report, which is a
// commercial artefact: shortening it would understate what the vendor owes.
func TestSMSCommandSetIsACopy(t *testing.T) {
	t.Parallel()

	first := profile.SMSCommandSet()
	if len(first) != 11 {
		t.Fatalf("SMSCommandSet has %d commands, want the documented 11", len(first))
	}
	for i := range first {
		first[i] = canonical.CommandKindUnspecified
	}

	second := profile.SMSCommandSet()
	for i, k := range second {
		if k == canonical.CommandKindUnspecified {
			t.Fatalf("SMSCommandSet()[%d] was corrupted by a previous caller", i)
		}
	}

	// Every entry must be a real command, and there must be no duplicates.
	seen := make(map[canonical.CommandKind]bool, len(second))
	for _, k := range second {
		if !k.Valid() {
			t.Errorf("SMSCommandSet contains the undefined command %v", k)
		}
		if seen[k] {
			t.Errorf("SMSCommandSet lists %v twice", k)
		}
		seen[k] = true
	}
}

// TestExtendedKey pins the key form for alarms carried outside the fixed
// bitfield. It exists in exactly one place so a decoder and the profile can
// never disagree about it; if they did, an extended alarm would simply never
// resolve and a driver-monitoring event would vanish.
func TestExtendedKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		source string
		bit    int
		want   string
	}{
		{source: "tlv:0xE4", bit: 2, want: "tlv:0xE4:2"},
		{source: "tlv:0xE4", bit: 0, want: "tlv:0xE4:0"},
		{source: "passthrough:dms", bit: 15, want: "passthrough:dms:15"},
		{source: "", bit: 1, want: ":1"},
		{source: "x", bit: -1, want: "x:-1"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			if got := profile.ExtendedKey(tt.source, tt.bit); got != tt.want {
				t.Errorf("ExtendedKey(%q, %d) = %q, want %q", tt.source, tt.bit, got, tt.want)
			}
		})
	}

	// The compiled lookup must agree with the exported key builder.
	c, err := profile.Compile(validProfile())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	b, ok := c.AlarmForExtended(profile.ExtendedKey("tlv:0xE4", 2))
	if !ok {
		t.Fatal("the extended alarm the profile declares does not resolve under ExtendedKey")
	}
	if b.Code != canonical.AlarmKindDMSFatigue {
		t.Errorf("extended alarm = %v, want dms_fatigue", b.Code)
	}
}

// TestCompiledAccessors pins the lookup tables the decode path uses. They are
// built once at load precisely so nothing allocates or parses per frame, and a
// missing entry must be a clean miss the caller records as a finding rather
// than a plausible-looking default.
func TestCompiledAccessors(t *testing.T) {
	t.Parallel()

	c, err := profile.Compile(validProfile())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	t.Run("channels", func(t *testing.T) {
		t.Parallel()
		ch, ok := c.ChannelByID(2)
		if !ok || ch.Role != canonical.ChannelRoleCabin || !ch.PrivacyCapable {
			t.Errorf("ChannelByID(2) = %+v, %v; want the privacy-capable cabin channel", ch, ok)
		}
		if _, ok = c.ChannelByID(9); ok {
			t.Error("ChannelByID(9) resolved a channel the profile does not describe")
		}

		ch, ok = c.ChannelByRole(canonical.ChannelRoleFront)
		if !ok || ch.ID != 1 {
			t.Errorf("ChannelByRole(front) = %+v, %v; want channel 1", ch, ok)
		}
		if _, ok = c.ChannelByRole(canonical.ChannelRoleRear); ok {
			t.Error("ChannelByRole(rear) resolved on a variant with no rear camera")
		}

		if got := c.RoleForChannel(1); got != canonical.ChannelRoleFront {
			t.Errorf("RoleForChannel(1) = %v, want front", got)
		}
		// An undescribed channel must be unspecified, which the caller records
		// as a finding. Guessing "front" would mislabel footage.
		if got := c.RoleForChannel(7); got != canonical.ChannelRoleUnspecified {
			t.Errorf("RoleForChannel(7) = %v, want unspecified", got)
		}
	})

	t.Run("alarms_and_extras", func(t *testing.T) {
		t.Parallel()
		b, ok := c.AlarmForBit(0)
		if !ok || b.Code != canonical.AlarmKindSOS || b.Severity != canonical.SeverityCritical {
			t.Errorf("AlarmForBit(0) = %+v, %v; want sos/critical", b, ok)
		}
		if _, ok = c.AlarmForBit(5); ok {
			t.Error("AlarmForBit(5) resolved an unmapped bit; it must become a finding instead")
		}
		if _, ok = c.AlarmForExtended("tlv:0xFF:0"); ok {
			t.Error("AlarmForExtended resolved a key the profile does not declare")
		}

		e, ok := c.Extra(0x01)
		if !ok || e.Name != "mileage" || e.Scale != 0.1 {
			t.Errorf("Extra(0x01) = %+v, %v; want mileage scaled by 0.1", e, ok)
		}
		if _, ok = c.Extra(0xE0); ok {
			t.Error("Extra(0xE0) resolved a vendor TLV the profile does not declare")
		}
	})

	t.Run("messages", func(t *testing.T) {
		t.Parallel()
		if got := c.RepliesFor(0x9101); len(got) != 1 || got[0] != 0x0001 {
			t.Errorf("RepliesFor(0x9101) = %#v, want [0x0001]", got)
		}
		if got := c.RepliesFor(0x8888); got != nil {
			t.Errorf("RepliesFor(0x8888) = %#v, want nil for an uncorrelated message", got)
		}

		id, ok := c.MessageIDFor(canonical.CommandKindStartLiveStream)
		if !ok || id != 0x9101 {
			t.Errorf("MessageIDFor(start_live_stream) = %#04x, %v; want 0x9101", id, ok)
		}
		// A command with no data-link form must report false so the dispatcher
		// falls back to SMS rather than waiting for a reply that never comes.
		if _, ok = c.MessageIDFor(canonical.CommandKindFormatStorage); ok {
			t.Error("MessageIDFor(format_storage) resolved an unbound command")
		}
	})

	t.Run("sms", func(t *testing.T) {
		t.Parallel()
		s, ok := c.SMSFor(canonical.CommandKindReboot)
		if !ok || s.Cmd != "CMD" {
			t.Errorf("SMSFor(reboot) = %+v, %v; want the bound vendor token", s, ok)
		}
		if _, ok = c.SMSFor(canonical.CommandKindUpgradeFirmware); ok {
			t.Error("SMSFor(upgrade_firmware) resolved a command outside the SMS set")
		}

		sms := c.SMS()
		if sms.Provider != "smpp" || sms.RateLimit != 10 || !sms.Syntax.RequiresPassword {
			t.Errorf("SMS() = %+v, want the authored grammar and limits", sms)
		}
	})

	t.Run("policy_and_support", func(t *testing.T) {
		t.Parallel()
		if got := c.UnknownPolicy(); got != profile.UnknownPolicyRecord {
			t.Errorf("UnknownPolicy = %q, want record", got)
		}
		// Supported over the data link.
		if !c.Supports(canonical.CommandKindStartLiveStream) {
			t.Error("Supports(start_live_stream) = false despite a message binding")
		}
		// Supported over SMS only.
		if !c.Supports(canonical.CommandKindFormatStorage) {
			t.Error("Supports(format_storage) = false despite a bound SMS form")
		}
		// Not supported by either transport: the API layer must say so up
		// front rather than let an operator watch a request time out.
		if c.Supports(canonical.CommandKindUpgradeFirmware) {
			t.Error("Supports(upgrade_firmware) = true with no binding of either kind")
		}
	})
}

// TestSupportsHonoursAnUnsupportedDeclaration pins the case that matters most
// for the operator experience: Front+Cabin genuinely documents no wake command,
// so the API must refuse the request instead of dispatching it into silence.
func TestSupportsHonoursAnUnsupportedDeclaration(t *testing.T) {
	t.Parallel()

	p := validProfile()
	p.SMS.Commands[canonical.CommandKindWake] = profile.SMSCommand{
		Unsupported: true, Reason: "variant documents no sleep mode",
	}
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if c.Supports(canonical.CommandKindWake) {
		t.Error("Supports(wake) = true for a command explicitly declared unsupported")
	}
	s, ok := c.SMSFor(canonical.CommandKindWake)
	if !ok || !s.Unsupported || s.Reason == "" {
		t.Errorf("SMSFor(wake) = %+v, %v; the declaration and its reason must survive compilation", s, ok)
	}
}

// TestGapReport pins the report that becomes a transfer-agreement annexure.
// Because compilation refuses a profile that leaves a command unmentioned, the
// report is exhaustive rather than best-effort — which is exactly what makes it
// usable commercially.
func TestGapReport(t *testing.T) {
	t.Parallel()

	t.Run("a_fully_bound_profile_has_no_gaps", func(t *testing.T) {
		t.Parallel()
		c, err := profile.Compile(validProfile())
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if gaps := c.GapReport(); len(gaps) != 0 {
			t.Errorf("GapReport = %+v, want none", gaps)
		}
	})

	t.Run("every_unbound_area_is_reported", func(t *testing.T) {
		t.Parallel()
		p := validProfile()
		p.Transport.HeaderDialect = profile.DialectAuto
		p.Media.TerminalIDWidth = profile.MediaIDWidthProbe
		p.Alarms.StatusWord = nil
		for _, k := range profile.SMSCommandSet() {
			p.SMS.Commands[k] = profile.SMSCommand{Unsupported: true, Reason: "vendor has not supplied the dictionary"}
		}
		p.Messages.Commands = nil

		c, err := profile.Compile(p)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}

		areas := make(map[string]string)
		commands := make(map[canonical.CommandKind]string)
		for _, g := range c.GapReport() {
			if g.Area != "" {
				areas[g.Area] = g.Reason
				continue
			}
			commands[g.Command] = g.Reason
		}

		for _, want := range []string{"media.terminalIdWidth", "transport.headerDialect", "alarms.statusWord"} {
			reason, ok := areas[want]
			if !ok {
				t.Errorf("%s is unresolved but absent from the gap report", want)
				continue
			}
			if reason == "" {
				t.Errorf("gap for %s carries no reason", want)
			}
		}
		if len(commands) != 11 {
			t.Errorf("gap report names %d commands, want all 11", len(commands))
		}
		for _, k := range profile.SMSCommandSet() {
			if commands[k] == "" {
				t.Errorf("gap for %s carries no reason from the author", k)
			}
		}
	})

	t.Run("an_unset_media_width_is_as_much_a_gap_as_probe", func(t *testing.T) {
		t.Parallel()
		// The wrong media width desynchronises the parser on the first packet,
		// so "nobody said" and "we will measure it" are both unresolved.
		p := validProfile()
		p.Media.TerminalIDWidth = ""
		c, err := profile.Compile(p)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		var found bool
		for _, g := range c.GapReport() {
			if g.Area == "media.terminalIdWidth" {
				found = true
			}
		}
		if !found {
			t.Error("an unset media terminal-id width is not reported as a gap")
		}
	})

	t.Run("a_data_link_binding_answers_an_sms_gap", func(t *testing.T) {
		t.Parallel()
		// A command carried over IP is not a gap even when the vendor has never
		// supplied an SMS form for it.
		p := validProfile()
		for _, k := range profile.SMSCommandSet() {
			p.SMS.Commands[k] = profile.SMSCommand{Unsupported: true, Reason: "no SMS dictionary"}
		}
		p.Messages.Commands = make(map[canonical.CommandKind]uint16, 1)
		p.Messages.Commands[canonical.CommandKindReboot] = 0x8105
		c, err := profile.Compile(p)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		for _, g := range c.GapReport() {
			if g.Command == canonical.CommandKindReboot {
				t.Error("reboot reported as a gap despite a data-link binding")
			}
		}
	})
}
