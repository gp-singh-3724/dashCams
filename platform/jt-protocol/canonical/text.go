package canonical

import "fmt"

// Text marshalling for the canonical enumerations.
//
// Device profiles are authored as YAML and must name these values rather than
// number them: `code: collision` is reviewable in a pull request and survives
// a renumbering, `code: 2` is neither. Implementing the standard library's
// [encoding.TextMarshaler] and [encoding.TextUnmarshaler] gets that for free in
// YAML, JSON, and anything else, without this package taking a dependency on a
// serialisation library — which is what keeps it pure enough to fuzz.
//
// Unmarshalling is strict: an unrecognised name is an error, never a silent
// zero value. A profile naming an alarm that does not exist is a typo that must
// surface when the profile loads, not a rule that quietly never fires.

// reverse builds a name-to-value lookup from a value-to-name map.
func reverse[T comparable](names map[T]string) map[string]T {
	out := make(map[string]T, len(names))
	for v, n := range names {
		out[n] = v
	}
	return out
}

// reverseSlice builds a name-to-value lookup from an indexed name table.
func reverseSlice[T ~uint8](names []string) map[string]T {
	out := make(map[string]T, len(names))
	for i, n := range names {
		if n != "" {
			out[n] = T(i)
		}
	}
	return out
}

var (
	alarmKindByName   = reverse(alarmKindNames)
	commandKindByName = reverse(commandKindNames)
	severityByName    = reverseSlice[Severity](severityNames[:])
	channelRoleByName = reverseSlice[ChannelRole](channelRoleNames[:])
	variantByName     = reverseSlice[Variant](variantNames[:])
	resolutionByName  = reverseSlice[Resolution](resolutionNames[:])
	videoCodecByName  = reverseSlice[VideoCodec](videoCodecNames[:])
	eventKindByName   = reverseSlice[EventKind](eventKindNames[:])
)

// MarshalText implements [encoding.TextMarshaler].
func (k AlarmKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (k *AlarmKind) UnmarshalText(b []byte) error {
	v, ok := alarmKindByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown alarm kind %q", b)
	}
	*k = v
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (k CommandKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (k *CommandKind) UnmarshalText(b []byte) error {
	v, ok := commandKindByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown command kind %q", b)
	}
	*k = v
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (s *Severity) UnmarshalText(b []byte) error {
	v, ok := severityByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown severity %q", b)
	}
	*s = v
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (r ChannelRole) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (r *ChannelRole) UnmarshalText(b []byte) error {
	v, ok := channelRoleByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown channel role %q", b)
	}
	*r = v
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (v Variant) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (v *Variant) UnmarshalText(b []byte) error {
	got, ok := variantByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown variant %q", b)
	}
	*v = got
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (r Resolution) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (r *Resolution) UnmarshalText(b []byte) error {
	v, ok := resolutionByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown resolution %q", b)
	}
	*r = v
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (c VideoCodec) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (c *VideoCodec) UnmarshalText(b []byte) error {
	v, ok := videoCodecByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown video codec %q", b)
	}
	*c = v
	return nil
}

// MarshalText implements [encoding.TextMarshaler].
func (k EventKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (k *EventKind) UnmarshalText(b []byte) error {
	v, ok := eventKindByName[string(b)]
	if !ok {
		return fmt.Errorf("canonical: unknown event kind %q", b)
	}
	*k = v
	return nil
}
