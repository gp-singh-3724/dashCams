package bus

import (
	"errors"
	"fmt"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// Wire encoding errors.
var (
	// ErrEncode indicates a value that cannot be represented on the wire.
	ErrEncode = errors.New("bus: encode")
	// ErrDecode indicates a payload that is not a valid message of the
	// expected type.
	ErrDecode = errors.New("bus: decode")
)

// nameUnspecified is the rendered form of every enum's zero value, matching the
// spelling [canonical] already uses so the two never disagree on the wire.
const nameUnspecified = "unspecified"

// enumText renders and parses an enumeration as a stable name.
//
// Names, not numbers. The wire format is read by the persister, the console and
// eventually by a vendor being asked why their device asserted something, and
// "alarm_source": 2 is not a sentence anyone can have that conversation with.
// Names also survive a renumbering of the canonical constants, which numbers do
// not.
//
// [canonical] already implements this for the enums a device profile names in
// YAML; this covers the rest.
type enumText[T ~uint8] struct {
	names  []string
	byName map[string]T
}

// newEnumText builds a codec from an indexed name table. Gaps in the table are
// values with no name and are rejected on parse.
func newEnumText[T ~uint8](names []string) *enumText[T] {
	byName := make(map[string]T, len(names))
	for i, n := range names {
		if n != "" {
			byName[n] = T(i)
		}
	}
	return &enumText[T]{names: names, byName: byName}
}

// name renders v, falling back to a numeric form for a value outside the table
// so that an unmapped enum is visible in the payload rather than silently
// becoming the zero value.
func (e *enumText[T]) name(v T) string {
	if int(v) >= len(e.names) || e.names[v] == "" {
		return fmt.Sprintf("unmapped(%d)", uint8(v))
	}
	return e.names[v]
}

// parse resolves a name, rejecting anything unrecognised. Strictness matters
// here for the same reason it does in [canonical]: a silent zero value turns a
// typo into a rule that quietly never fires.
func (e *enumText[T]) parse(what, s string) (T, error) {
	v, ok := e.byName[s]
	if !ok {
		var zero T
		return zero, fmt.Errorf("%w: unknown %s %q", ErrDecode, what, s)
	}
	return v, nil
}

// Name tables for the canonical enumerations that do not carry their own text
// marshalling. Indexed by the constant, so adding a constant without a name
// yields "unmapped(n)" on the wire rather than a wrong name.
var (
	alarmSourceText = newEnumText[canonical.AlarmSource]([]string{
		canonical.AlarmSourceUnspecified: nameUnspecified,
		canonical.AlarmSourceStatusWord:  "status_word",
		canonical.AlarmSourceExtendedTLV: "extended_tlv",
		canonical.AlarmSourcePassthrough: "passthrough",
		canonical.AlarmSourceSMS:         "sms",
		canonical.AlarmSourceDerived:     "derived",
	})

	lifecycleText = newEnumText[canonical.LifecycleTransition]([]string{
		canonical.LifecycleUnspecified:   nameUnspecified,
		canonical.LifecycleConnected:     "connected",
		canonical.LifecycleRegistered:    "registered",
		canonical.LifecycleAuthenticated: "authenticated",
		canonical.LifecycleAuthRejected:  "auth_rejected",
		canonical.LifecycleDisconnected:  "disconnected",
		canonical.LifecycleLoggedOut:     "logged_out",
	})

	mediaTypeText = newEnumText[canonical.MediaType]([]string{
		canonical.MediaTypeUnspecified: nameUnspecified,
		canonical.MediaTypeVideo:       "video",
		canonical.MediaTypeAudio:       "audio",
		canonical.MediaTypeImage:       "image",
	})

	transportText = newEnumText[canonical.Transport]([]string{
		canonical.TransportUnspecified: nameUnspecified,
		canonical.TransportIP:          "ip",
		canonical.TransportSMS:         "sms",
	})

	streamKindText = newEnumText[canonical.StreamKind]([]string{
		canonical.StreamKindUnspecified: nameUnspecified,
		canonical.StreamKindMain:        "main",
		canonical.StreamKindSub:         "sub",
	})

	mediaSelectionText = newEnumText[canonical.MediaSelection]([]string{
		canonical.MediaSelectionUnspecified: nameUnspecified,
		canonical.MediaSelectionAudioVideo:  "audio_video",
		canonical.MediaSelectionVideoOnly:   "video_only",
		canonical.MediaSelectionAudioOnly:   "audio_only",
		canonical.MediaSelectionIntercom:    "intercom",
	})

	playbackSpeedText = newEnumText[canonical.PlaybackSpeed]([]string{
		canonical.PlaybackSpeedNormal: "1x",
		canonical.PlaybackSpeed2x:     "2x",
		canonical.PlaybackSpeed4x:     "4x",
		canonical.PlaybackSpeed8x:     "8x",
		canonical.PlaybackSpeed16x:    "16x",
	})

	commandResultText = newEnumText[canonical.CommandResult]([]string{
		canonical.CommandResultUnspecified: nameUnspecified,
		canonical.CommandResultSuccess:     "success",
		canonical.CommandResultFailure:     "failure",
		canonical.CommandResultUnsupported: "unsupported",
		canonical.CommandResultBusy:        "busy",
		canonical.CommandResultTimeout:     "timeout",
	})

	findingKindText = newEnumText[protocol.FindingKind]([]string{
		protocol.FindingKindUnspecified:      nameUnspecified,
		protocol.FindingKindUnknownMessage:   "unknown_message",
		protocol.FindingKindUnknownTLV:       "unknown_tlv",
		protocol.FindingKindUnmappedAlarm:    "unmapped_alarm",
		protocol.FindingKindAmbiguousDialect: "ambiguous_dialect",
		protocol.FindingKindChecksumMismatch: "checksum_mismatch",
		protocol.FindingKindMalformedBody:    "malformed_body",
		protocol.FindingKindQuirkObserved:    "quirk_observed",
	})
)

// constellationNames pairs each GNSS bit with its wire name. A bitmask is
// rendered as a list of names rather than an integer, for the same reason as
// every other enum here.
var constellationNames = []struct {
	bit  canonical.Constellations
	name string
}{
	{canonical.ConstellationGPS, "gps"},
	{canonical.ConstellationBeiDou, "beidou"},
	{canonical.ConstellationGLONASS, "glonass"},
	{canonical.ConstellationGalileo, "galileo"},
}

// encodeConstellations renders a GNSS bitmask as names.
func encodeConstellations(c canonical.Constellations) []string {
	if c == 0 {
		return nil
	}
	out := make([]string, 0, len(constellationNames))
	for _, cn := range constellationNames {
		if c&cn.bit != 0 {
			out = append(out, cn.name)
		}
	}
	return out
}

// decodeConstellations rebuilds a GNSS bitmask from names.
func decodeConstellations(names []string) (canonical.Constellations, error) {
	var out canonical.Constellations
	for _, n := range names {
		found := false
		for _, cn := range constellationNames {
			if cn.name == n {
				out |= cn.bit
				found = true
				break
			}
		}
		if !found {
			return 0, fmt.Errorf("%w: unknown constellation %q", ErrDecode, n)
		}
	}
	return out, nil
}
