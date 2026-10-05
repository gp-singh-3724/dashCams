package profile_test

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// memSource resolves extends references from memory. The real source is a
// directory or an embedded filesystem; keeping the interface in the test means
// the package under test never touches the filesystem, which is what lets it be
// fuzzed and reused by the simulator.
type memSource struct {
	docs     map[string]string
	openErr  error
	closeErr error
}

// Open implements [profile.Source].
func (m memSource) Open(name string) (io.ReadCloser, error) {
	if m.openErr != nil {
		return nil, m.openErr
	}
	doc, ok := m.docs[name]
	if !ok {
		return nil, fmt.Errorf("memSource: no document named %q", name)
	}
	return stringCloser{Reader: strings.NewReader(doc), err: m.closeErr}, nil
}

// stringCloser turns a reader into a ReadCloser with a configurable Close
// error, so the loader's handling of a failing close can be exercised.
type stringCloser struct {
	io.Reader
	err error
}

// Close implements [io.Closer].
func (s stringCloser) Close() error { return s.err }

// errSourceUnavailable stands in for an unreachable profile store.
var errSourceUnavailable = errors.New("test: profile store unavailable")

// mustLoad parses a document that the test asserts is well-formed.
func mustLoad(t *testing.T, doc string) profile.Profile {
	t.Helper()
	p, err := profile.Load(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return p
}

// The parent document sets every mergeable field, so a child can be checked
// field by field for whether it overrode or inherited.
const parentDoc = `
apiVersion: profile.dashcams.in/v1
id: test/parent
version: 1
status: candidate
variant: front
match:
  imeiPrefix: ["8611", "8612"]
  manufacturerID: ["ACME"]
  terminalModel: ["DC-P*"]
  firmwarePattern: "^1\\."
transport:
  headerDialect: v2013
  terminalIdWidth: 6
  bcdTimezone: UTC
  maxBodyLen: 512
  subpackage: { key: msgid_total, ttl: 30s, retransmit: true, maxGroups: 2, maxBytes: 1024 }
  strings: gbk
  heartbeatInterval: 30s
  authRequired: true
media:
  network: tcp
  port: 1078
  terminalIdWidth: "6"
  payloadTypes: { 98: h264, 6: g711a }
  maxBodyBytes: 900
  channels:
    - { id: 1, role: front, streams: [main], audio: true, maxResolution: 1080p }
messages:
  replies: { 0x8103: [0x0001] }
  commands: { reboot: 0x8105 }
  vendor: { 0xA000: { name: parent-vendor, decoder: raw } }
alarms:
  statusWord:
    0: { code: sos, severity: critical }
    1: { code: overspeed, severity: warning }
  extended:
    - { source: "tlv:0xE4", bit: 1, code: dms_fatigue, severity: warning }
extras:
  0x01: { name: mileage, type: u32, scale: 0.1, unit: km }
capabilities:
  channels: 1
  wakeCommand: true
  sosInput: true
  codecs: [h264]
  bitrateMinKbps: 64
  bitrateMaxKbps: 4096
  snapshotIntervalMin: 5s
  snapshotIntervalMax: 30s
sms:
  provider: smpp
  rateLimit: 10
  syntax: { template: "*{password}#{cmd}#", argSep: ",", responseMatch: "^OK", requiresPassword: true }
  commands:
    reboot:              { cmd: RESET }
    set_resolution:      { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    set_server_endpoint: { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    set_codec:           { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    wake:                { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    set_bitrate:         { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    query_device_info:   { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    format_storage:      { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    set_cabin_privacy:   { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    capture_snapshot:    { unsupported: true, reason: vendor has not supplied the SMS dictionary }
    query_dms_status:    { unsupported: true, reason: vendor has not supplied the SMS dictionary }
quirks:
  - { id: parent-quirk, description: inherited deviation, evidence: captures/parent.pcap, observedFirst: "2026-01-01" }
unknownPolicy: record
`

// The child overrides a deliberately partial subset. Everything it leaves out
// must be inherited unchanged; everything it sets must win.
const childDoc = `
apiVersion: profile.dashcams.in/v1
id: test/child
version: 3
extends: test/parent
status: published
variant: front_cabin
match:
  imeiPrefix: ["86119"]
  firmwarePattern: "^2\\."
transport:
  headerDialect: v2019
  terminalIdWidth: 10
  maxBodyLen: 1023
  subpackage: { ttl: 60s, maxBytes: 2048 }
media:
  port: 7078
  terminalIdWidth: probe
  payloadTypes: { 99: h265 }
  channels:
    - { id: 5, role: cabin, streams: [sub], privacyCapable: true, maxResolution: 720p }
messages:
  replies: { 0x9101: [0x0001] }
  commands: { wake: 0x8105 }
  vendor: { 0xA001: { name: child-vendor, decoder: dms } }
alarms:
  statusWord:
    1: { code: collision, severity: critical }
    2: { code: rollover, severity: critical }
  extended:
    - { source: "tlv:0xE5", bit: 0, code: dms_smoking, severity: info }
extras:
  0x02: { name: fuel, type: u16, scale: 0.1, unit: L }
capabilities:
  channels: 1
  cabinPrivacy: true
  dmsStatus: true
  codecs: [h265]
  bitrateMaxKbps: 8192
sms:
  rateLimit: 20
  syntax: { argSep: ";" }
  commands:
    wake: { cmd: WAKE }
quirks:
  - { id: child-quirk, description: observed deviation, evidence: captures/child.pcap, observedFirst: "2026-06-01" }
unknownPolicy: record_and_alert
`

// TestLoadRejectsMalformedDocuments pins that a document that does not parse is
// refused outright. A half-parsed profile is worse than none: it would bind a
// device with some bindings silently at their zero values.
func TestLoadRejectsMalformedDocuments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		doc     string
		wantErr error
	}{
		{name: "not_yaml_at_all", doc: "id: [unterminated\n", wantErr: profile.ErrMalformedDocument},
		{name: "tab_indentation", doc: "id: x\n\tversion: 1\n", wantErr: profile.ErrMalformedDocument},
		{name: "empty_document", doc: "", wantErr: profile.ErrMalformedDocument},
		{name: "scalar_not_a_mapping", doc: "just a string\n", wantErr: profile.ErrMalformedDocument},
		// An unrecognised key is a typo, not a future feature: silently
		// ignoring it would let a misspelled binding look configured.
		{name: "unknown_top_level_field", doc: "id: x\nnosuchfield: 1\n", wantErr: profile.ErrMalformedDocument},
		{name: "unknown_nested_field", doc: "id: x\ntransport: { bcdTimezome: UTC }\n", wantErr: profile.ErrMalformedDocument},
		{name: "wrong_scalar_type", doc: "id: x\nversion: not-a-number\n", wantErr: profile.ErrMalformedDocument},
		{name: "unknown_api_version", doc: "apiVersion: profile.dashcams.in/v2\nid: x\n", wantErr: profile.ErrUnknownSchema},
		{name: "empty_api_version_string", doc: "apiVersion: \"\"\nid: x\n", wantErr: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := profile.Load(strings.NewReader(tt.doc))
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Load: %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if p.ID != "" {
				t.Errorf("a failed Load returned the partial profile %q; nothing must escape a rejected document", p.ID)
			}
		})
	}
}

// TestLoadAcceptsTheDeclaredSchema pins that the one apiVersion this package
// understands is accepted, and that omitting it is tolerated for the
// hand-written fragments the tests and the simulator use.
func TestLoadAcceptsTheDeclaredSchema(t *testing.T) {
	t.Parallel()

	p := mustLoad(t, "apiVersion: "+profile.SchemaVersion+"\nid: test/x\nversion: 2\n")
	if p.ID != "test/x" || p.Version != 2 {
		t.Errorf("Load = %+v, want id test/x version 2", p)
	}
	if p.APIVersion != profile.SchemaVersion {
		t.Errorf("APIVersion = %q, want %q", p.APIVersion, profile.SchemaVersion)
	}
}

// TestResolveMergeRules is the heart of the inheritance model. Each assertion
// is a rule a vendor profile author relies on; getting one backwards would
// change how a device's bytes are interpreted without changing the document
// anybody reads.
func TestResolveMergeRules(t *testing.T) {
	t.Parallel()

	src := memSource{docs: map[string]string{"test/parent": parentDoc}}
	got, err := profile.Resolve(mustLoad(t, childDoc), src)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	t.Run("identity_comes_from_the_authored_document", func(t *testing.T) {
		t.Parallel()
		// Identity is stamped onto every event and archived frame. Inheriting
		// it from an ancestor would attribute a device's history to the wrong
		// profile version and make re-decoding impossible.
		if got.ID != "test/child" {
			t.Errorf("ID = %q, want test/child", got.ID)
		}
		if got.Version != 3 {
			t.Errorf("Version = %d, want 3", got.Version)
		}
		if got.Status != profile.StatusPublished {
			t.Errorf("Status = %q, want published", got.Status)
		}
		if got.Extends != "test/parent" {
			t.Errorf("Extends = %q, want test/parent", got.Extends)
		}
	})

	t.Run("scalars_override_only_when_non_zero", func(t *testing.T) {
		t.Parallel()
		checks := []struct {
			name      string
			got, want any
		}{
			{name: "headerDialect overridden", got: got.Transport.HeaderDialect, want: profile.Dialect2019},
			{name: "terminalIdWidth overridden", got: got.Transport.TerminalIDWidth, want: 10},
			{name: "maxBodyLen overridden", got: got.Transport.MaxBodyLen, want: 1023},
			// The child says nothing about these, so the parent's values stand.
			{name: "timezone inherited", got: got.Transport.Timezone, want: "UTC"},
			{name: "strings inherited", got: got.Transport.Strings, want: profile.EncodingGBK},
			{name: "heartbeat inherited", got: got.Transport.HeartbeatInterval, want: 30 * time.Second},
			{name: "network inherited", got: got.Media.Network, want: "tcp"},
			{name: "maxBodyBytes inherited", got: got.Media.MaxBodyBytes, want: 900},
			{name: "port overridden", got: got.Media.Port, want: uint16(7078)},
			{name: "media width overridden", got: got.Media.TerminalIDWidth, want: profile.MediaIDWidthProbe},
			{name: "subpackage key inherited", got: got.Transport.Subpackage.Key, want: profile.SubpackageKeyMsgIDTotal},
			{name: "subpackage ttl overridden", got: got.Transport.Subpackage.TTL, want: 60 * time.Second},
			{name: "subpackage maxGroups inherited", got: got.Transport.Subpackage.MaxGroups, want: 2},
			{name: "subpackage maxBytes overridden", got: got.Transport.Subpackage.MaxBytes, want: 2048},
			{name: "variant overridden", got: got.Variant, want: canonical.VariantFrontCabin},
			{name: "unknownPolicy overridden", got: got.UnknownPolicy, want: profile.UnknownPolicyRecordAndAlert},
			{name: "sms provider inherited", got: got.SMS.Provider, want: "smpp"},
			{name: "sms rateLimit overridden", got: got.SMS.RateLimit, want: 20},
			{name: "sms template inherited", got: got.SMS.Syntax.Template, want: "*{password}#{cmd}#"},
			{name: "sms argSep overridden", got: got.SMS.Syntax.ArgSeparator, want: ";"},
			{name: "sms responseMatch inherited", got: got.SMS.Syntax.ResponsePattern, want: "^OK"},
			{name: "firmwarePattern overridden", got: got.Match.FirmwarePattern, want: `^2\.`},
			{name: "bitrateMin inherited", got: got.Capabilities.BitrateMinKbps, want: uint32(64)},
			{name: "bitrateMax overridden", got: got.Capabilities.BitrateMaxKbps, want: uint32(8192)},
			{name: "snapshotMin inherited", got: got.Capabilities.SnapshotIntervalMin, want: 5 * time.Second},
			{name: "snapshotMax inherited", got: got.Capabilities.SnapshotIntervalMax, want: 30 * time.Second},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
			}
		}
	})

	t.Run("booleans_only_ever_turn_on", func(t *testing.T) {
		t.Parallel()
		// A capability a parent declares cannot be silently switched off by a
		// child, so "off" is never a default nobody noticed.
		if !got.Transport.AuthRequired {
			t.Error("authRequired was turned off by inheritance")
		}
		if !got.Transport.Subpackage.Retransmit {
			t.Error("subpackage.retransmit was turned off by inheritance")
		}
		if !got.SMS.Syntax.RequiresPassword {
			t.Error("sms requiresPassword was turned off by inheritance; an unauthenticated SMS channel is a security finding")
		}
		if !got.Capabilities.WakeCommand || !got.Capabilities.SOSInput {
			t.Error("an inherited capability was cleared by a child that did not mention it")
		}
		if !got.Capabilities.CabinPrivacy || !got.Capabilities.DMSStatus {
			t.Error("a capability the child declares was not turned on")
		}
		if got.Capabilities.SecondaryServer || got.Capabilities.SnapshotTrigger || got.Capabilities.StorageHealthUnsolicited {
			t.Error("a capability neither profile declares was turned on")
		}
	})

	t.Run("maps_merge_key_by_key", func(t *testing.T) {
		t.Parallel()
		if len(got.Alarms.StatusWord) != 3 {
			t.Errorf("statusWord has %d bits, want 3 (0 inherited, 1 overridden, 2 added)", len(got.Alarms.StatusWord))
		}
		if b := got.Alarms.StatusWord[0]; b.Code != canonical.AlarmKindSOS {
			t.Errorf("bit 0 = %v, want the inherited sos", b.Code)
		}
		if b := got.Alarms.StatusWord[1]; b.Code != canonical.AlarmKindCollision {
			t.Errorf("bit 1 = %v, want the child's collision", b.Code)
		}
		if b := got.Alarms.StatusWord[2]; b.Code != canonical.AlarmKindRollover {
			t.Errorf("bit 2 = %v, want the child's rollover", b.Code)
		}

		if len(got.Extras) != 2 {
			t.Errorf("extras has %d entries, want 2", len(got.Extras))
		}
		if len(got.Media.PayloadTypes) != 3 {
			t.Errorf("payloadTypes has %d entries, want 3", len(got.Media.PayloadTypes))
		}
		if len(got.Messages.Replies) != 2 {
			t.Errorf("replies has %d entries, want 2", len(got.Messages.Replies))
		}
		if len(got.Messages.Commands) != 2 {
			t.Errorf("commands has %d entries, want 2", len(got.Messages.Commands))
		}
		if len(got.Messages.Vendor) != 2 {
			t.Errorf("vendor messages has %d entries, want 2", len(got.Messages.Vendor))
		}
		// All eleven canonical SMS commands must survive the merge: the
		// child binds one and inherits the rest, and a command that fell out
		// of the map would silently vanish from the vendor gap report.
		if len(got.SMS.Commands) != 11 {
			t.Errorf("sms commands has %d entries, want all 11", len(got.SMS.Commands))
		}
		if s := got.SMS.Commands[canonical.CommandKindWake]; s.Cmd != "WAKE" || s.Unsupported {
			t.Errorf("wake = %+v, want the child's bound WAKE", s)
		}
		if s := got.SMS.Commands[canonical.CommandKindReboot]; s.Cmd != "RESET" {
			t.Errorf("reboot = %+v, want the inherited RESET", s)
		}
		if s := got.SMS.Commands[canonical.CommandKindFormatStorage]; !s.Unsupported || s.Reason == "" {
			t.Errorf("format_storage = %+v, want the inherited unsupported declaration with a reason", s)
		}
	})

	t.Run("slices_replace_wholesale", func(t *testing.T) {
		t.Parallel()
		// A vendor listing channels is describing that device completely, not
		// adding to a baseline's list. Concatenating would give a one-camera
		// device two channels and a role collision.
		if len(got.Media.Channels) != 1 || got.Media.Channels[0].ID != 5 {
			t.Errorf("channels = %+v, want only the child's channel 5", got.Media.Channels)
		}
		if len(got.Capabilities.Codecs) != 1 || got.Capabilities.Codecs[0].String() != "h265" {
			t.Errorf("codecs = %v, want only the child's h265", got.Capabilities.Codecs)
		}
		if len(got.Alarms.Extended) != 1 || got.Alarms.Extended[0].Source != "tlv:0xE5" {
			t.Errorf("extended alarms = %+v, want only the child's", got.Alarms.Extended)
		}
		if len(got.Match.IMEIPrefix) != 1 || got.Match.IMEIPrefix[0] != "86119" {
			t.Errorf("imeiPrefix = %v, want only the child's", got.Match.IMEIPrefix)
		}
		// The child declares no manufacturer or model rules, so the parent's
		// survive rather than being cleared.
		if len(got.Match.ManufacturerID) != 1 || got.Match.ManufacturerID[0] != "ACME" {
			t.Errorf("manufacturerID = %v, want the inherited ACME", got.Match.ManufacturerID)
		}
		if len(got.Match.TerminalModel) != 1 || got.Match.TerminalModel[0] != "DC-P*" {
			t.Errorf("terminalModel = %v, want the inherited DC-P*", got.Match.TerminalModel)
		}
	})

	t.Run("quirks_accumulate", func(t *testing.T) {
		t.Parallel()
		// An inherited deviation does not stop being true because a descendant
		// observed additional ones.
		if len(got.Quirks) != 2 {
			t.Fatalf("quirks = %+v, want both the parent's and the child's", got.Quirks)
		}
		if got.Quirks[0].ID != "parent-quirk" || got.Quirks[1].ID != "child-quirk" {
			t.Errorf("quirks = %v/%v, want parent-quirk then child-quirk", got.Quirks[0].ID, got.Quirks[1].ID)
		}
	})
}

// TestResolveDoesNotMutateTheAncestor pins that resolving one child cannot
// leak into the next. Profiles are resolved once per document at start-up, and
// a shared backing array would make the result depend on load order.
func TestResolveDoesNotMutateTheAncestor(t *testing.T) {
	t.Parallel()

	src := memSource{docs: map[string]string{"test/parent": parentDoc}}
	first, err := profile.Resolve(mustLoad(t, childDoc), src)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	first.Quirks[0].ID = "mutated"
	first.Alarms.StatusWord[0] = profile.AlarmBinding{Code: canonical.AlarmKindUnknown}

	second, err := profile.Resolve(mustLoad(t, childDoc), src)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if second.Quirks[0].ID != "parent-quirk" {
		t.Errorf("second resolve saw the first's mutation: %q", second.Quirks[0].ID)
	}
	if second.Alarms.StatusWord[0].Code != canonical.AlarmKindSOS {
		t.Errorf("second resolve saw the first's mutation: %v", second.Alarms.StatusWord[0].Code)
	}
}

// TestResolveChain pins a three-deep chain, which is the documented shape:
// baseline to vendor to firmware revision. A value set only at the root must
// survive two folds.
func TestResolveChain(t *testing.T) {
	t.Parallel()

	src := memSource{docs: map[string]string{
		"test/parent": parentDoc,
		"test/child":  childDoc,
	}}
	grandchild := mustLoad(t, `
id: test/grandchild
version: 1
extends: test/child
transport: { bcdTimezone: Asia/Kolkata }
`)

	got, err := profile.Resolve(grandchild, src)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.ID != "test/grandchild" {
		t.Errorf("ID = %q, want test/grandchild", got.ID)
	}
	if got.Transport.Timezone != "Asia/Kolkata" {
		t.Errorf("timezone = %q, want the grandchild's Asia/Kolkata", got.Transport.Timezone)
	}
	if got.Transport.HeaderDialect != profile.Dialect2019 {
		t.Errorf("headerDialect = %q, want v2019 from the middle profile", got.Transport.HeaderDialect)
	}
	if got.Media.Network != "tcp" {
		t.Errorf("network = %q, want tcp from the root", got.Media.Network)
	}
	if len(got.Quirks) != 2 {
		t.Errorf("quirks = %+v, want both ancestors' quirks", got.Quirks)
	}
	// A grandchild that names no variant inherits the one below it.
	if got.Variant != canonical.VariantFrontCabin {
		t.Errorf("variant = %v, want front_cabin inherited", got.Variant)
	}
}

// TestResolveNoExtendsIsIdentity pins that a root profile resolves to itself
// without consulting the source at all, so the baseline can be compiled with no
// store configured.
func TestResolveNoExtendsIsIdentity(t *testing.T) {
	t.Parallel()

	p := mustLoad(t, parentDoc)
	got, err := profile.Resolve(p, memSource{openErr: errSourceUnavailable})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.ID != p.ID || got.Transport.Timezone != p.Transport.Timezone {
		t.Errorf("Resolve of a root profile changed it: %+v", got)
	}
}

// TestResolveFailures pins every way an inheritance chain is refused. Each is a
// case where continuing would produce a profile whose bindings nobody authored.
func TestResolveFailures(t *testing.T) {
	t.Parallel()

	deep := map[string]string{}
	for i := range 12 {
		deep[fmt.Sprintf("test/p%d", i)] = fmt.Sprintf("id: test/p%d\nextends: test/p%d\n", i, i+1)
	}

	tests := []struct {
		name    string
		doc     string
		src     profile.Source
		wantErr error
	}{
		{
			name:    "parent_absent_from_the_source",
			doc:     "id: test/x\nextends: test/nowhere\n",
			src:     memSource{docs: map[string]string{}},
			wantErr: profile.ErrMissingParent,
		},
		{
			name:    "source_unavailable",
			doc:     "id: test/x\nextends: test/parent\n",
			src:     memSource{openErr: errSourceUnavailable},
			wantErr: profile.ErrMissingParent,
		},
		{
			name:    "parent_document_is_malformed",
			doc:     "id: test/x\nextends: test/broken\n",
			src:     memSource{docs: map[string]string{"test/broken": "id: [oops\n"}},
			wantErr: profile.ErrMalformedDocument,
		},
		{
			// A profile that extends itself is the simplest loop, and the one a
			// copy-paste actually produces.
			name:    "self_reference",
			doc:     "id: test/loop\nextends: test/loop\n",
			src:     memSource{docs: map[string]string{"test/loop": "id: test/loop\nextends: test/loop\n"}},
			wantErr: profile.ErrCyclicInheritance,
		},
		{
			name: "two_profile_cycle",
			doc:  "id: test/a\nextends: test/b\n",
			src: memSource{docs: map[string]string{
				"test/b": "id: test/b\nextends: test/a\n",
				"test/a": "id: test/a\nextends: test/b\n",
			}},
			wantErr: profile.ErrCyclicInheritance,
		},
		{
			// Deeper than baseline to vendor to firmware revision is a mistake,
			// and an unbounded walk is a denial-of-service vector on a store
			// anyone can write to.
			name:    "chain_deeper_than_the_limit",
			doc:     "id: test/root\nextends: test/p0\n",
			src:     memSource{docs: deep},
			wantErr: profile.ErrCyclicInheritance,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := profile.Resolve(mustLoad(t, tt.doc), tt.src)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got.ID != "" {
				t.Errorf("a failed Resolve returned the profile %q; nothing must escape", got.ID)
			}
		})
	}
}

// TestResolveReportsACloseFailure pins that a source whose Close fails is an
// error rather than a silently half-read document. A truncated parent would
// merge missing bindings as zero values.
func TestResolveReportsACloseFailure(t *testing.T) {
	t.Parallel()

	src := memSource{
		docs:     map[string]string{"test/parent": parentDoc},
		closeErr: errSourceUnavailable,
	}
	_, err := profile.Resolve(mustLoad(t, "id: test/x\nextends: test/parent\n"), src)
	if !errors.Is(err, errSourceUnavailable) {
		t.Fatalf("err = %v, want the close failure", err)
	}
}

// TestLoadAndCompile pins the usual entry point end to end, including the three
// stages it can fail at. Compilation is the only place a profile is checked, so
// nothing downstream defends against a malformed one.
func TestLoadAndCompile(t *testing.T) {
	t.Parallel()

	src := memSource{docs: map[string]string{"test/parent": parentDoc}}

	t.Run("resolves_and_compiles", func(t *testing.T) {
		t.Parallel()
		c, err := profile.LoadAndCompile(strings.NewReader(childDoc), src)
		if err != nil {
			t.Fatalf("LoadAndCompile: %v", err)
		}
		if c.ID != "test/child" || c.Version != 3 {
			t.Errorf("compiled = %s v%d, want test/child v3", c.ID, c.Version)
		}
		if c.Timezone == nil || c.Timezone.String() != "UTC" {
			t.Errorf("timezone = %v, want the inherited UTC", c.Timezone)
		}
		if _, ok := c.ChannelByRole(canonical.ChannelRoleCabin); !ok {
			t.Error("the child's cabin channel did not survive compilation")
		}
	})

	t.Run("nil_source_skips_inheritance", func(t *testing.T) {
		t.Parallel()
		// A root profile compiles with no store at all, which is how the
		// simulator and the conformance harness load a single document.
		c, err := profile.LoadAndCompile(strings.NewReader(parentDoc), nil)
		if err != nil {
			t.Fatalf("LoadAndCompile: %v", err)
		}
		if c.ID != "test/parent" {
			t.Errorf("compiled ID = %q, want test/parent", c.ID)
		}
	})

	t.Run("a_child_with_a_nil_source_is_not_silently_resolved", func(t *testing.T) {
		t.Parallel()
		// With no source the extends reference cannot be followed, so the
		// document is compiled alone and must fail its own validation rather
		// than pretend the parent's bindings are present.
		_, err := profile.LoadAndCompile(strings.NewReader(childDoc), nil)
		if !errors.Is(err, profile.ErrInvalidProfile) {
			t.Fatalf("err = %v, want ErrInvalidProfile", err)
		}
	})

	t.Run("load_failure_propagates", func(t *testing.T) {
		t.Parallel()
		if _, err := profile.LoadAndCompile(strings.NewReader("id: [oops\n"), src); !errors.Is(err, profile.ErrMalformedDocument) {
			t.Errorf("err = %v, want ErrMalformedDocument", err)
		}
	})

	t.Run("resolve_failure_propagates", func(t *testing.T) {
		t.Parallel()
		_, err := profile.LoadAndCompile(strings.NewReader("id: test/x\nextends: test/nowhere\n"), src)
		if !errors.Is(err, profile.ErrMissingParent) {
			t.Errorf("err = %v, want ErrMissingParent", err)
		}
	})

	t.Run("validation_failure_propagates", func(t *testing.T) {
		t.Parallel()
		_, err := profile.LoadAndCompile(strings.NewReader("id: test/empty\n"), nil)
		if !errors.Is(err, profile.ErrInvalidProfile) {
			t.Errorf("err = %v, want ErrInvalidProfile", err)
		}
	})
}

// FuzzLoad asserts the invariant the profile store depends on: arbitrary YAML
// must never panic the loader, only be rejected. Profile documents are edited
// by hand under time pressure during a vendor investigation, so malformed input
// is the normal case rather than an attack.
func FuzzLoad(f *testing.F) {
	f.Add(parentDoc)
	f.Add(childDoc)
	f.Add("id: x\n")
	f.Add("")
	f.Add("apiVersion: profile.dashcams.in/v1\nid: y\nversion: -1\n")
	f.Add("alarms: {statusWord: {0: {code: sos}}}\n")
	f.Add("transport: {bcdTimezone: \"\\x00\"}\n")

	f.Fuzz(func(t *testing.T, doc string) {
		p, err := profile.Load(strings.NewReader(doc))
		if err != nil {
			if p.ID != "" {
				t.Fatalf("rejected document leaked the profile %q", p.ID)
			}
			return
		}
		// A loaded profile must survive resolution against an empty store and
		// compilation without panicking, whatever it contains.
		if p.Extends != "" {
			if _, rerr := profile.Resolve(p, memSource{docs: map[string]string{}}); rerr == nil {
				t.Fatal("Resolve found a parent in an empty store")
			}
			return
		}
		if _, cerr := profile.Compile(p); cerr == nil && p.ID == "" {
			t.Fatal("a profile with no id compiled successfully")
		}
	})
}

// TestResolveOverAnEmptyParent pins the complementary half of the merge rules:
// a parent that declares nothing must let every one of the child's values
// through untouched. Together with TestResolveMergeRules this covers both
// directions of every field — the case where the child overrides and the case
// where it is the only source of a value.
//
// The hazard is asymmetric merging: a field that folds correctly when the
// parent set it, but is dropped when only the child does, would silently revert
// a vendor binding to the protocol default.
func TestResolveOverAnEmptyParent(t *testing.T) {
	t.Parallel()

	// The full document, re-rooted onto a parent that declares nothing.
	child := strings.Replace(parentDoc, "id: test/parent", "id: test/full\nextends: test/minimal", 1)
	src := memSource{docs: map[string]string{"test/minimal": "id: test/minimal\n"}}

	got, err := profile.Resolve(mustLoad(t, child), src)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	checks := []struct {
		name      string
		got, want any
	}{
		{name: "apiVersion", got: got.APIVersion, want: profile.SchemaVersion},
		{name: "variant", got: got.Variant, want: canonical.VariantFront},
		{name: "unknownPolicy", got: got.UnknownPolicy, want: profile.UnknownPolicyRecord},
		{name: "headerDialect", got: got.Transport.HeaderDialect, want: profile.Dialect2013},
		{name: "terminalIdWidth", got: got.Transport.TerminalIDWidth, want: 6},
		{name: "timezone", got: got.Transport.Timezone, want: "UTC"},
		{name: "maxBodyLen", got: got.Transport.MaxBodyLen, want: 512},
		{name: "strings", got: got.Transport.Strings, want: profile.EncodingGBK},
		{name: "heartbeatInterval", got: got.Transport.HeartbeatInterval, want: 30 * time.Second},
		{name: "subpackage key", got: got.Transport.Subpackage.Key, want: profile.SubpackageKeyMsgIDTotal},
		{name: "subpackage ttl", got: got.Transport.Subpackage.TTL, want: 30 * time.Second},
		{name: "subpackage maxGroups", got: got.Transport.Subpackage.MaxGroups, want: 2},
		{name: "subpackage maxBytes", got: got.Transport.Subpackage.MaxBytes, want: 1024},
		{name: "media network", got: got.Media.Network, want: "tcp"},
		{name: "media port", got: got.Media.Port, want: uint16(1078)},
		{name: "media width", got: got.Media.TerminalIDWidth, want: profile.MediaIDWidth6},
		{name: "media maxBodyBytes", got: got.Media.MaxBodyBytes, want: 900},
		{name: "capabilities channels", got: got.Capabilities.Channels, want: 1},
		{name: "bitrateMin", got: got.Capabilities.BitrateMinKbps, want: uint32(64)},
		{name: "bitrateMax", got: got.Capabilities.BitrateMaxKbps, want: uint32(4096)},
		{name: "snapshotMin", got: got.Capabilities.SnapshotIntervalMin, want: 5 * time.Second},
		{name: "snapshotMax", got: got.Capabilities.SnapshotIntervalMax, want: 30 * time.Second},
		{name: "sms provider", got: got.SMS.Provider, want: "smpp"},
		{name: "sms rateLimit", got: got.SMS.RateLimit, want: 10},
		{name: "sms template", got: got.SMS.Syntax.Template, want: "*{password}#{cmd}#"},
		{name: "sms argSep", got: got.SMS.Syntax.ArgSeparator, want: ","},
		{name: "sms responseMatch", got: got.SMS.Syntax.ResponsePattern, want: "^OK"},
		{name: "firmwarePattern", got: got.Match.FirmwarePattern, want: `^1\.`},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}

	// Booleans the child alone declares must turn on.
	if !got.Transport.AuthRequired || !got.Transport.Subpackage.Retransmit || !got.SMS.Syntax.RequiresPassword {
		t.Error("a boolean set only by the child was lost in the merge")
	}
	if !got.Capabilities.WakeCommand || !got.Capabilities.SOSInput {
		t.Error("a capability set only by the child was lost in the merge")
	}
	// And ones nobody declares must stay off.
	if got.Capabilities.CabinPrivacy || got.Capabilities.SecondaryServer || got.Capabilities.DMSStatus {
		t.Error("a capability neither profile declares was turned on")
	}

	// Slices and maps supplied only by the child must survive intact.
	if len(got.Match.ManufacturerID) != 1 || len(got.Match.TerminalModel) != 1 || len(got.Match.IMEIPrefix) != 2 {
		t.Errorf("match slices lost entries: %+v", got.Match)
	}
	if len(got.Media.Channels) != 1 || len(got.Capabilities.Codecs) != 1 || len(got.Alarms.Extended) != 1 {
		t.Error("a slice supplied only by the child was lost in the merge")
	}
	if len(got.Alarms.StatusWord) != 2 || len(got.Extras) != 1 || len(got.Media.PayloadTypes) != 2 {
		t.Error("a map supplied only by the child was lost in the merge")
	}
	if len(got.Quirks) != 1 || got.Quirks[0].ID != "parent-quirk" {
		t.Errorf("quirks = %+v, want the child's single quirk", got.Quirks)
	}
}

// TestResolveWithNoMergeableContent pins the degenerate fold: two documents
// that declare nothing must produce a profile that declares nothing, rather
// than empty maps and slices that later read as "explicitly none".
func TestResolveWithNoMergeableContent(t *testing.T) {
	t.Parallel()

	src := memSource{docs: map[string]string{"test/empty-parent": "id: test/empty-parent\n"}}
	got, err := profile.Resolve(mustLoad(t, "id: test/empty-child\nextends: test/empty-parent\n"), src)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.Media.Channels != nil || got.Capabilities.Codecs != nil || got.Alarms.Extended != nil {
		t.Error("merging two empty documents produced non-nil slices")
	}
	if got.Messages.Replies != nil || got.Extras != nil || got.SMS.Commands != nil {
		t.Error("merging two empty documents produced non-nil maps")
	}
	if len(got.Quirks) != 0 {
		t.Errorf("quirks = %+v, want none", got.Quirks)
	}
}
