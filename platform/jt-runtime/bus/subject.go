package bus

import (
	"errors"
	"fmt"
	"strings"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// Subject roots. Every subject in the platform begins with one of these, so a
// NATS authorisation policy can be written against three prefixes rather than
// against a list that grows with every feature.
const (
	// SubjectRootEvent prefixes canonical device events.
	SubjectRootEvent = "evt"
	// SubjectRootFinding prefixes protocol findings.
	SubjectRootFinding = "find"
	// SubjectRootCommand prefixes platform-to-device commands and their
	// acknowledgements.
	SubjectRootCommand = "cmd"
)

// Command subject segments.
const (
	// segNode addresses a command at the gateway node holding the session.
	segNode = "node"
	// segAck carries the outcome of a dispatched command.
	segAck = "ack"
)

// Wildcard subjects for stream configuration and catch-all subscriptions.
//
// These are the only place a wildcard is written down. Nothing else in the
// platform may build one, because a wildcard assembled from an untrusted
// component is a subscription that silently sees other tenants' traffic.
const (
	// SubjectAllEvents matches every event of every tenant.
	SubjectAllEvents = SubjectRootEvent + ".>"
	// SubjectAllFindings matches every finding of every tenant.
	SubjectAllFindings = SubjectRootFinding + ".>"
	// SubjectAllNodeCommands matches commands addressed to any node.
	SubjectAllNodeCommands = SubjectRootCommand + "." + segNode + ".>"
	// SubjectAllCommandAcks matches acknowledgements from any device.
	SubjectAllCommandAcks = SubjectRootCommand + "." + segAck + ".>"
)

// JetStream stream names. Uppercase by NATS convention.
const (
	// StreamEvents persists SubjectAllEvents.
	StreamEvents = "EVENTS"
	// StreamFindings persists SubjectAllFindings.
	StreamFindings = "FINDINGS"
	// StreamCommandAcks persists SubjectAllCommandAcks.
	StreamCommandAcks = "CMD_ACKS"
)

// EventTopic is the trailing token of an event subject.
//
// It is deliberately coarse. A consumer subscribes to the traffic class it
// cares about — the alarm processor wants alarms and nothing else, and must not
// have to receive every position report to find them — while remaining stable
// as new [canonical.EventKind] values are added.
type EventTopic string

// Event topics.
const (
	// EventTopicLocation carries position reports. This is the high-volume
	// subject: one message per device per reporting interval.
	EventTopicLocation EventTopic = "location"
	// EventTopicAlarm carries alarms and tamper events. Tamper shares this
	// subject rather than having its own because both drive alerting; they are
	// distinguished by the event's kind field.
	EventTopicAlarm EventTopic = "alarm"
	// EventTopicHealth carries device self-reported condition, operating status
	// and media announcements — everything that describes what the device is
	// doing rather than where it is or what went wrong.
	EventTopicHealth EventTopic = "health"
	// EventTopicLifecycle carries session transitions: connected, registered,
	// authenticated, rejected, disconnected.
	EventTopicLifecycle EventTopic = "lifecycle"
	// EventTopicMedia carries media-plane stream lifecycle: a stream starting,
	// changing shape, or ending, and which media node holds it.
	//
	// It is a distinct topic rather than a payload on health because everything
	// on the other topics is a [EventEnvelope] that [DecodeEvent] understands.
	// A differently shaped payload among them would make the persister and the
	// alarm processor fail on messages they never asked for. Consumers that
	// want stream lifecycle subscribe to this topic deliberately.
	EventTopicMedia EventTopic = "media"
)

// UnknownDeviceToken stands in for a device whose IMEI is not yet known.
//
// A session publishes lifecycle events from the moment the socket opens, which
// is before registration and long before authentication, so its device
// identifier is empty. Those events are the most valuable ones the platform has
// when a device is failing to authenticate at all, so they are routed to a
// reserved token rather than dropped. It is not a valid IMEI and cannot collide
// with one.
const UnknownDeviceToken = "unknown"

// maxTokenLen bounds a single subject token. NATS itself permits far longer,
// but a bound that is smaller than any legitimate tenant slug, IMEI or node
// name turns an unbounded identifier — anything reaching the gateway from a
// device — into a rejected publish rather than an unbounded subject.
const maxTokenLen = 64

// Subject construction errors.
var (
	// ErrInvalidSubject indicates a subject component that is empty, too long,
	// or contains a character that is not permitted in a token.
	//
	// This is a security control, not tidiness. A component containing a dot
	// splits into extra tokens and shifts every token after it; a component
	// containing "*" or ">" widens a subscription. Either one silently crosses
	// a tenant boundary, so the check is at construction and there is no way to
	// build a subject that bypasses it.
	ErrInvalidSubject = errors.New("bus: invalid subject component")
	// ErrUnroutableEvent indicates an event whose kind has no event topic,
	// which means the event is unspecified or the kind is not yet mapped.
	ErrUnroutableEvent = errors.New("bus: event has no routable topic")
)

// validToken reports whether b is permitted inside a subject token.
//
// The set is deliberately narrow: unreserved URL characters minus the dot.
// Tenant slugs, IMEIs and node names all fit; a fully-qualified hostname does
// not, which is intentional — see [NodeCommandSubject].
func validToken(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	case b == '-', b == '_':
		return true
	default:
		return false
	}
}

// ValidateToken checks that s is usable as a single subject token.
//
// what names the component in the returned error, so a rejected publish says
// which field was wrong rather than only that something was.
func ValidateToken(what, s string) error {
	if s == "" {
		return fmt.Errorf("%w: %s is empty", ErrInvalidSubject, what)
	}
	if len(s) > maxTokenLen {
		return fmt.Errorf("%w: %s is %d bytes, limit %d", ErrInvalidSubject, what, len(s), maxTokenLen)
	}
	for i := range len(s) {
		if !validToken(s[i]) {
			return fmt.Errorf("%w: %s contains %q at index %d", ErrInvalidSubject, what, s[i], i)
		}
	}
	return nil
}

// validateDevice checks the device token of a subject.
//
// It accepts a 15-digit IMEI or [UnknownDeviceToken] and nothing else. The
// requirement documents make the IMEI the sole identifier in the ecosystem, so
// a subject token that is not one means the caller has reached for a SIM, an
// ICCID or a vendor terminal id, and the resulting subject would be
// unjoinable with everything else the platform stores.
func validateDevice(s string) error {
	if s == UnknownDeviceToken {
		return nil
	}
	if err := ValidateToken("device id", s); err != nil {
		return err
	}
	if _, err := canonical.ParseDeviceID(s); err != nil {
		return fmt.Errorf("%w: device id: %w", ErrInvalidSubject, err)
	}
	return nil
}

// validateTenant checks the tenant token of a subject.
func validateTenant(s string) error {
	return ValidateToken("tenant id", s)
}

// EventSubject returns the subject for one event.
//
//	evt.<tenant>.<imei>.<topic>
//
// Both identifiers are validated; see [ErrInvalidSubject] for why that is not
// optional.
func EventSubject(tenant, device string, topic EventTopic) (string, error) {
	if err := validateTenant(tenant); err != nil {
		return "", err
	}
	if err := validateDevice(device); err != nil {
		return "", err
	}
	if err := ValidateToken("event topic", string(topic)); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootEvent, tenant, device, string(topic)}, "."), nil
}

// TenantEventSubject returns the wildcard subject for one topic across a
// tenant's whole fleet.
//
//	evt.<tenant>.*.<topic>
//
// This is the subject a fan-out consumer subscribes to. The single-token
// wildcard sits where the device goes and nowhere else, so the tenant boundary
// is still enforced by the subject.
func TenantEventSubject(tenant string, topic EventTopic) (string, error) {
	if err := validateTenant(tenant); err != nil {
		return "", err
	}
	if err := ValidateToken("event topic", string(topic)); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootEvent, tenant, "*", string(topic)}, "."), nil
}

// DeviceEventSubject returns the wildcard subject for every topic of one
// device.
//
//	evt.<tenant>.<imei>.*
func DeviceEventSubject(tenant, device string) (string, error) {
	if err := validateTenant(tenant); err != nil {
		return "", err
	}
	if err := validateDevice(device); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootEvent, tenant, device, "*"}, "."), nil
}

// FindingSubject returns the subject for protocol findings from one device.
//
//	find.<tenant>.<imei>
func FindingSubject(tenant, device string) (string, error) {
	if err := validateTenant(tenant); err != nil {
		return "", err
	}
	if err := validateDevice(device); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootFinding, tenant, device}, "."), nil
}

// NodeCommandSubject returns the subject a gateway node listens on for the
// commands addressed to the sessions it holds.
//
//	cmd.node.<nodeID>
//
// The node identifier must be a flat token: use the pod or instance name, never
// a fully-qualified hostname. A dot in a node name would split into extra
// subject tokens and quietly address a different node — or, with the wrong
// suffix, every node at once, which for a destructive command means executing
// it on the whole cluster.
func NodeCommandSubject(nodeID string) (string, error) {
	if err := ValidateToken("node id", nodeID); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootCommand, segNode, nodeID}, "."), nil
}

// CommandAckSubject returns the subject carrying command outcomes for a device.
//
//	cmd.ack.<imei>
//
// Acknowledgements are keyed by device rather than by node because the issuer
// of a command does not know, and must not care, which node ends up executing
// it — that is the whole point of the node-addressed routing above.
func CommandAckSubject(device string) (string, error) {
	if err := validateDevice(device); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootCommand, segAck, device}, "."), nil
}

// TopicForEventKind maps a canonical event kind onto its subject topic.
//
// The switch is exhaustive by lint policy, so a new event kind fails the build
// here rather than being published to a subject nobody subscribes to.
func TopicForEventKind(k canonical.EventKind) (EventTopic, error) {
	switch k {
	case canonical.EventKindPosition:
		return EventTopicLocation, nil
	case canonical.EventKindAlarm, canonical.EventKindTamper:
		return EventTopicAlarm, nil
	case canonical.EventKindHealth, canonical.EventKindStatus, canonical.EventKindMedia:
		// Status and Media share the health subject: all three describe device
		// condition rather than position or incident, and the platform has no
		// consumer that wants one without the others. See the Subjects section
		// of the package doc for what changes if one appears.
		return EventTopicHealth, nil
	case canonical.EventKindLifecycle:
		return EventTopicLifecycle, nil
	case canonical.EventKindUnspecified:
		return "", fmt.Errorf("%w: kind is unspecified", ErrUnroutableEvent)
	default:
		return "", fmt.Errorf("%w: %s", ErrUnroutableEvent, k)
	}
}

// DeviceToken returns the subject token for a device identifier, substituting
// [UnknownDeviceToken] for an unidentified session.
func DeviceToken(id canonical.DeviceID) string {
	if id == "" {
		return UnknownDeviceToken
	}
	return string(id)
}

// SubjectMatches reports whether subject is delivered to a subscription on
// pattern, applying NATS wildcard rules: "*" matches exactly one token and ">"
// matches one or more trailing tokens.
//
// The NATS server owns this logic in production; it is implemented here so that
// [MemoryBus] routes identically and a test proving a command does not reach
// the wrong node proves something about the real deployment.
func SubjectMatches(pattern, subject string) bool {
	if pattern == subject {
		return true
	}
	pt := strings.Split(pattern, ".")
	st := strings.Split(subject, ".")
	for i, p := range pt {
		if p == ">" {
			// ">" must be the final token and needs at least one token to eat.
			return i == len(pt)-1 && len(st) > i
		}
		if i >= len(st) {
			return false
		}
		if p != "*" && p != st[i] {
			return false
		}
	}
	return len(pt) == len(st)
}
