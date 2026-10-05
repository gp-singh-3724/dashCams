package profile

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// Compiled is the immutable runtime form of a [Profile].
//
// Compilation resolves the inheritance chain, parses the timezone, builds
// reverse lookup tables, and validates every cross-reference. It happens once,
// at load, so that the decode path performs only map reads and never allocates
// or parses configuration. A Compiled is safe for concurrent use by any number
// of sessions and must never be mutated after construction.
type Compiled struct {
	// ID and Version identify the source profile. Both are stamped onto every
	// event and archived frame, so that history can be re-decoded under a
	// corrected profile later.
	ID      string
	Version int
	Variant canonical.Variant

	// Timezone is the parsed form of Transport.Timezone.
	Timezone *time.Location

	Transport    Transport
	Media        Media
	Capabilities Capabilities

	// channelByID and channelByRole are the two directions the decoders need:
	// wire number to role when decoding, role to wire number when encoding.
	channelByID   map[uint8]Channel
	channelByRole map[canonical.ChannelRole]Channel

	// alarmByBit maps a location-report alarm bit to its canonical binding.
	alarmByBit map[int]AlarmBinding
	// alarmByExtended maps "source:bit" to its canonical binding.
	alarmByExtended map[string]AlarmBinding

	// extras maps a TLV identifier to its declared meaning.
	extras map[uint8]Extra

	// repliesFor maps an outbound message identifier to the inbound
	// identifiers that answer it.
	repliesFor map[uint16][]uint16
	// msgIDForCommand maps a canonical command to its over-IP message
	// identifier.
	msgIDForCommand map[canonical.CommandKind]uint16
	// smsForCommand maps a canonical command to its SMS form.
	smsForCommand map[canonical.CommandKind]SMSCommand

	// sms carries the grammar and rate limit.
	sms SMS

	// unknownPolicy governs undescribed behaviour.
	unknownPolicy UnknownPolicy
}

// ChannelByID returns the channel binding for a logical channel number.
func (c *Compiled) ChannelByID(id uint8) (Channel, bool) {
	ch, ok := c.channelByID[id]
	return ch, ok
}

// ChannelByRole returns the channel binding for a camera role.
func (c *Compiled) ChannelByRole(r canonical.ChannelRole) (Channel, bool) {
	ch, ok := c.channelByRole[r]
	return ch, ok
}

// RoleForChannel resolves a logical channel number to a camera role. It returns
// [canonical.ChannelRoleUnspecified] when the profile does not describe the
// channel, which the caller must record as a finding rather than ignore.
func (c *Compiled) RoleForChannel(id uint8) canonical.ChannelRole {
	if ch, ok := c.channelByID[id]; ok {
		return ch.Role
	}
	return canonical.ChannelRoleUnspecified
}

// AlarmForBit resolves a location-report alarm bit position.
func (c *Compiled) AlarmForBit(bit int) (AlarmBinding, bool) {
	b, ok := c.alarmByBit[bit]
	return b, ok
}

// AlarmForExtended resolves an alarm carried in a TLV or pass-through body.
// The key is "source:bit", for example "tlv:0xE4:2".
func (c *Compiled) AlarmForExtended(key string) (AlarmBinding, bool) {
	b, ok := c.alarmByExtended[key]
	return b, ok
}

// Extra resolves a location-report TLV identifier to its declared meaning.
func (c *Compiled) Extra(id uint8) (Extra, bool) {
	e, ok := c.extras[id]
	return e, ok
}

// RepliesFor returns the inbound message identifiers that answer an outbound
// one. The dispatcher correlates on this rather than on hardcoded pairs.
// The returned slice is a copy. Handing out the internal one would let any
// caller mutate start-up state that every session shares and that this type
// documents as immutable.
func (c *Compiled) RepliesFor(msgID uint16) []uint16 {
	src := c.repliesFor[msgID]
	if len(src) == 0 {
		return nil
	}
	out := make([]uint16, len(src))
	copy(out, src)
	return out
}

// MessageIDFor returns the over-IP message identifier carrying a canonical
// command. A false result means the command has no data-link form on this
// device and must be delivered by SMS.
func (c *Compiled) MessageIDFor(k canonical.CommandKind) (uint16, bool) {
	id, ok := c.msgIDForCommand[k]
	return id, ok
}

// SMSFor returns the SMS form of a canonical command.
func (c *Compiled) SMSFor(k canonical.CommandKind) (SMSCommand, bool) {
	s, ok := c.smsForCommand[k]
	return s, ok
}

// SMS returns the SMS grammar and limits.
func (c *Compiled) SMS() SMS { return c.sms }

// UnknownPolicy returns the policy for undescribed device behaviour.
func (c *Compiled) UnknownPolicy() UnknownPolicy { return c.unknownPolicy }

// Supports reports whether the device implements a canonical command at all,
// by either transport.
//
// This is the single check the API layer performs before accepting a command,
// so that an operator is told "this variant has no wake command" rather than
// watching a request time out. Front+Cabin genuinely has no documented wake
// command, and Front+Rear is the only variant with a secondary server address.
func (c *Compiled) Supports(k canonical.CommandKind) bool {
	if _, ok := c.msgIDForCommand[k]; ok {
		return true
	}
	s, ok := c.smsForCommand[k]
	return ok && !s.Unsupported
}
