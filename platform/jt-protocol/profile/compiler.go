package profile

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// Compilation and validation errors.
var (
	// ErrInvalidProfile wraps every validation failure. Callers test for it
	// with errors.Is; the joined error carries the full list, because a
	// profile author wants every problem at once rather than one per run.
	ErrInvalidProfile = errors.New("profile: invalid")

	// ErrUnknownTimezone indicates a timezone name the runtime cannot load.
	ErrUnknownTimezone = errors.New("profile: unknown timezone")

	// ErrUnboundCommand indicates a canonical SMS command that is neither
	// bound to a vendor form nor explicitly declared unsupported with a
	// reason. Leaving one unmentioned is how a gap goes unnoticed.
	ErrUnboundCommand = errors.New("profile: command neither bound nor declared unsupported")
)

// smsCommandSet is the merged, deduplicated set of SMS commands across the
// three requirement documents: eight common to all variants, plus three that
// only the Front+Cabin variant lists.
//
// Every profile must account for all eleven, either by binding one or by
// declaring it unsupported with a reason. That rule is what makes
// [Compiled.GapReport] exhaustive rather than best-effort, and the gap report
// is a commercial artefact as much as a technical one: it is the precise list
// of what the vendor never documented.
var smsCommandSet = []canonical.CommandKind{
	canonical.CommandKindSetResolution,
	canonical.CommandKindSetServerEndpoint,
	canonical.CommandKindSetCodec,
	canonical.CommandKindWake,
	canonical.CommandKindSetBitrate,
	canonical.CommandKindReboot,
	canonical.CommandKindQueryDeviceInfo,
	canonical.CommandKindFormatStorage,
	canonical.CommandKindSetCabinPrivacy,
	canonical.CommandKindCaptureSnapshot,
	canonical.CommandKindQueryDMSStatus,
}

// SMSCommandSet returns the eleven canonical SMS commands a profile must
// account for. The returned slice is a copy.
func SMSCommandSet() []canonical.CommandKind {
	out := make([]canonical.CommandKind, len(smsCommandSet))
	copy(out, smsCommandSet)
	return out
}

// Compile validates p and returns its immutable runtime form.
//
// All validation failures are reported together via [errors.Join], each
// wrapping [ErrInvalidProfile]. Compilation is the only place a profile is
// checked, so nothing downstream needs to defend against a malformed one.
func Compile(p Profile) (*Compiled, error) {
	if errs := validate(p); errs != nil {
		return nil, errs
	}

	// An unstated zone compiles to UTC rather than to a vendor default, and
	// validation has already refused an unstated zone on a published profile.
	// UTC is the honest fallback for the draft, candidate and bootstrap
	// profiles that may leave it unstated: an unconverted timestamp is
	// obviously unconverted, whereas a wrongly-converted one is plausibly
	// correct and therefore far harder to notice.
	loc := time.UTC
	if p.Transport.Timezone != "" {
		var err error
		if loc, err = time.LoadLocation(p.Transport.Timezone); err != nil {
			return nil, fmt.Errorf("%w: %w: %q", ErrInvalidProfile, ErrUnknownTimezone, p.Transport.Timezone)
		}
	}

	c := &Compiled{
		ID:              p.ID,
		Version:         p.Version,
		Variant:         p.Variant,
		Timezone:        loc,
		Transport:       p.Transport,
		Media:           p.Media,
		Capabilities:    p.Capabilities,
		channelByID:     make(map[uint8]Channel, len(p.Media.Channels)),
		channelByRole:   make(map[canonical.ChannelRole]Channel, len(p.Media.Channels)),
		alarmByBit:      make(map[int]AlarmBinding, len(p.Alarms.StatusWord)),
		alarmByExtended: make(map[string]AlarmBinding, len(p.Alarms.Extended)),
		extras:          make(map[uint8]Extra, len(p.Extras)),
		repliesFor:      make(map[uint16][]uint16, len(p.Messages.Replies)),
		msgIDForCommand: make(map[canonical.CommandKind]uint16, len(p.Messages.Commands)),
		smsForCommand:   make(map[canonical.CommandKind]SMSCommand, len(p.SMS.Commands)),
		sms:             p.SMS,
		unknownPolicy:   p.UnknownPolicy,
	}

	for _, ch := range p.Media.Channels {
		c.channelByID[ch.ID] = ch
		c.channelByRole[ch.Role] = ch
	}
	for bit, b := range p.Alarms.StatusWord {
		c.alarmByBit[bit] = b
	}
	for _, e := range p.Alarms.Extended {
		c.alarmByExtended[extendedKey(e.Source, e.Bit)] = AlarmBinding{Code: e.Code, Severity: e.Severity}
	}
	for id, e := range p.Extras {
		c.extras[id] = e
	}
	for out, in := range p.Messages.Replies {
		c.repliesFor[out] = append([]uint16(nil), in...)
	}
	for k, id := range p.Messages.Commands {
		c.msgIDForCommand[k] = id
	}
	for k, s := range p.SMS.Commands {
		c.smsForCommand[k] = s
	}

	return c, nil
}

// ExtendedKey builds the lookup key for an alarm carried outside the fixed
// bitfield, for example ("tlv:0xE4", 2). Decoders use it so that the key form
// exists in exactly one place.
func ExtendedKey(source string, bit int) string { return extendedKey(source, bit) }

func extendedKey(source string, bit int) string {
	return source + ":" + strconv.Itoa(bit)
}

// validate returns every problem with p, joined, or nil.
func validate(p Profile) error {
	var errs []error
	// add records a plain validation message. It deliberately does NOT accept
	// a wrapped sentinel: fmt.Sprintf renders %w literally, so a caller
	// passing one would produce a mangled string and an error that errors.Is
	// could never match. Use addWrapped for that.
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("%w: %s", ErrInvalidProfile, fmt.Sprintf(format, args...)))
	}
	// addWrapped records a message carrying a second sentinel, so that a
	// caller can tell "the vendor has not told us" apart from "the profile is
	// malformed" — which is the entire purpose of those sentinels.
	addWrapped := func(sentinel error, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%w: %w: %s",
			ErrInvalidProfile, sentinel, fmt.Sprintf(format, args...)))
	}

	if p.ID == "" {
		add("id is empty")
	}
	if p.Status == StatusPublished && p.Version < 1 {
		add("published profile %q has version %d, want at least 1", p.ID, p.Version)
	}
	// A baseline profile describes a protocol edition rather than a device, so
	// it legitimately names no variant. Only a published profile — one that a
	// real device will actually bind to — must declare which variant it is.
	if p.Status == StatusPublished && !p.Variant.Valid() {
		add("published profile %q declares variant %q, which is not a defined device variant", p.ID, p.Variant)
	}

	// The body-length field is ten bits wide, and a media packet body is
	// capped by the standard at 950 bytes. Declaring more than either would
	// produce frames no conforming device can accept.
	if p.Transport.MaxBodyLen > maxBodyLen {
		add("transport.maxBodyLen %d exceeds the ten-bit field maximum %d", p.Transport.MaxBodyLen, maxBodyLen)
	}
	if p.Media.MaxBodyBytes > maxMediaBodyBytes {
		add("media.maxBodyBytes %d exceeds the standard maximum %d", p.Media.MaxBodyBytes, maxMediaBodyBytes)
	}

	switch p.Transport.HeaderDialect {
	case DialectAuto, Dialect2013, Dialect2019:
	default:
		add("transport.headerDialect %q is not auto, v2013 or v2019", p.Transport.HeaderDialect)
	}
	switch p.Transport.Strings {
	case EncodingGBK, EncodingUTF8:
	default:
		add("transport.strings %q is not gbk or utf8", p.Transport.Strings)
	}
	validateTimezone(p, add)

	switch p.Media.TerminalIDWidth {
	case MediaIDWidth6, MediaIDWidth10, MediaIDWidthProbe, "":
	default:
		add("media.terminalIdWidth %q is not 6, 10 or probe", p.Media.TerminalIDWidth)
	}

	validateMatch(p, add)
	validateChannels(p, add)
	validateAlarms(p, add)
	validateExtras(p, add)
	validateSMS(p, add, addWrapped)

	for _, q := range p.Quirks {
		if q.ID == "" {
			add("a quirk has no id")
		}
		// A quirk without evidence is folklore. Requiring a capture keeps the
		// profile a record of observed behaviour rather than of assumptions.
		if q.Evidence == "" {
			add("quirk %q cites no evidence capture", q.ID)
		}
	}

	switch p.UnknownPolicy {
	case UnknownPolicyRecord, UnknownPolicyRecordAndAlert, "":
	default:
		add("unknownPolicy %q is not record or record_and_alert", p.UnknownPolicy)
	}

	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

// validateMatch refuses a match rule that captures more than its author meant.
//
// An empty string in any of the match lists is the dangerous case, and
// imeiPrefix is the worst of them: strings.HasPrefix(imei, "") is true for
// every device alive, so `imeiPrefix: [""]` binds the ENTIRE fleet to one
// vendor's profile at specificity zero. That directly contradicts the resolver
// invariant that a profile declaring nothing matches nothing, and it fails in
// the silent direction — every device decodes, just under somebody else's
// bindings. An empty entry is always a YAML mistake (a stray "-", a blank
// quoted string), never a rule, so it is refused rather than ignored.
func validateMatch(p Profile, add func(string, ...any)) {
	lists := []struct {
		field string
		items []string
	}{
		{field: "match.imeiPrefix", items: p.Match.IMEIPrefix},
		{field: "match.manufacturerID", items: p.Match.ManufacturerID},
		{field: "match.terminalModel", items: p.Match.TerminalModel},
	}
	for _, l := range lists {
		for i, s := range l.items {
			if s == "" {
				add("%s[%d] is empty, which matches every device rather than none", l.field, i)
			}
		}
	}
}

// localTimezone is the one timezone name whose meaning is not the same on
// every host.
const localTimezone = "Local"

// validateTimezone enforces the two rules that keep a decoded timestamp
// meaning the same thing everywhere.
//
// The zone is REQUIRED on a published profile and only on a published profile.
// The protocol carries no timezone, so the zone is a measurement of one
// vendor's firmware in one fleet and never a standard: the baseline that
// encodes the standards deliberately supplies none, which means any profile a
// real device binds to has to state its own. Inheriting the zone from a
// baseline is exactly the failure this rule prevents — a vendor profile that
// says nothing would decode Indian timestamps at Beijing time, plausibly, and
// nobody would notice for months. A draft or candidate profile is not bound to
// traffic, so it may legitimately leave the zone unstated; [Compile] then reads
// it as UTC, which renders an unconverted timestamp obviously unconverted.
//
// "Local" is refused outright. It resolves to whatever TZ the host happens to
// carry, so the same archived frame would decode differently on a developer's
// laptop, a CI runner and a production pod — up to a twelve-hour spread — and
// re-decoding history under a corrected profile would stop being reproducible.
// Every other zone name means the same thing on every machine.
func validateTimezone(p Profile, add func(string, ...any)) {
	if p.Transport.Timezone == localTimezone {
		add("transport.bcdTimezone is %q, which resolves to whatever zone the host is configured for; "+
			"name the zone explicitly so a frame decodes identically everywhere", localTimezone)
		return
	}
	if p.Transport.Timezone == "" && p.Status == StatusPublished {
		add("published profile %q states no transport.bcdTimezone; the protocol carries no timezone "+
			"and the baseline supplies none, so a profile bound to real traffic must state its own", p.ID)
	}
}

func validateChannels(p Profile, add func(string, ...any)) {
	if p.Capabilities.Channels != len(p.Media.Channels) {
		add("capabilities.channels is %d but media.channels lists %d",
			p.Capabilities.Channels, len(p.Media.Channels))
	}

	seenRole := make(map[canonical.ChannelRole]bool, len(p.Media.Channels))
	seenID := make(map[uint8]bool, len(p.Media.Channels))
	for _, ch := range p.Media.Channels {
		if !ch.Role.Valid() {
			add("channel %d has role %q, which is not a defined camera role", ch.ID, ch.Role)
		}
		if seenRole[ch.Role] {
			add("role %q is claimed by more than one channel", ch.Role)
		}
		if seenID[ch.ID] {
			add("logical channel %d is declared more than once", ch.ID)
		}
		seenRole[ch.Role] = true
		seenID[ch.ID] = true
	}

	// The cabin privacy toggle is required by the program plan's driver and
	// union resistance mitigation, so a profile claiming it must actually have
	// a channel able to honour it.
	if p.Capabilities.CabinPrivacy {
		var privacyCapable bool
		for _, ch := range p.Media.Channels {
			if ch.PrivacyCapable {
				privacyCapable = true
				break
			}
		}
		if !privacyCapable {
			add("capabilities.cabinPrivacy is set but no channel is privacyCapable")
		}
	}
}

func validateAlarms(p Profile, add func(string, ...any)) {
	for bit, b := range p.Alarms.StatusWord {
		if bit < 0 || bit > 31 {
			add("alarms.statusWord bit %d is outside the 32-bit alarm word", bit)
		}
		if !b.Code.Valid() {
			add("alarms.statusWord bit %d maps to %q, which is not a defined alarm kind", bit, b.Code)
		}
	}
	for _, e := range p.Alarms.Extended {
		if e.Source == "" {
			add("an extended alarm has no source")
		}
		if !e.Code.Valid() {
			add("extended alarm %s:%d maps to %q, which is not a defined alarm kind", e.Source, e.Bit, e.Code)
		}
	}
}

func validateSMS(p Profile, add func(string, ...any), addWrapped func(error, string, ...any)) {
	for _, k := range smsCommandSet {
		s, ok := p.SMS.Commands[k]
		switch {
		case !ok:
			addWrapped(ErrUnboundCommand, "%s", k)
		case s.Unsupported && s.Reason == "":
			add("command %s is declared unsupported with no reason", k)
		case !s.Unsupported && s.Cmd == "":
			add("command %s is bound with an empty vendor token", k)
		}
	}

	// An unauthenticated SMS channel means anyone who learns a device's number
	// can format its storage and destroy evidence. That is a security finding,
	// so it must be a deliberate, recorded choice rather than an omission.
	if p.SMS.Provider != "" && !p.SMS.Syntax.RequiresPassword {
		add("sms.syntax.requiresPassword is false: an unauthenticated SMS channel allows anyone knowing the MSISDN to issue destructive commands")
	}
}

// Protocol maxima, fixed by the standards rather than by any vendor.
const (
	// maxBodyLen is the largest value the ten-bit body-length field can hold.
	maxBodyLen = 1023
	// maxMediaBodyBytes is the JT/T 1078 media packet body cap.
	maxMediaBodyBytes = 950
)
