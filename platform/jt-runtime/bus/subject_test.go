package bus

import (
	"errors"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

const (
	testTenant = "acme"
	testIMEI   = "860123456789012"
	testIMEI2  = "860123456789013"
	testNode   = "gw-1"
)

func TestSubjectBuilders(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		got  func() (string, error)
		want string
	}{
		{"event", func() (string, error) { return EventSubject(testTenant, testIMEI, EventTopicLocation) },
			"evt.acme.860123456789012.location"},
		{"event alarm", func() (string, error) { return EventSubject(testTenant, testIMEI, EventTopicAlarm) },
			"evt.acme.860123456789012.alarm"},
		{"event health", func() (string, error) { return EventSubject(testTenant, testIMEI, EventTopicHealth) },
			"evt.acme.860123456789012.health"},
		{"event lifecycle unknown device", func() (string, error) {
			return EventSubject(testTenant, UnknownDeviceToken, EventTopicLifecycle)
		}, "evt.acme.unknown.lifecycle"},
		{"tenant events", func() (string, error) { return TenantEventSubject(testTenant, EventTopicAlarm) },
			"evt.acme.*.alarm"},
		{"device events", func() (string, error) { return DeviceEventSubject(testTenant, testIMEI) },
			"evt.acme.860123456789012.*"},
		{"finding", func() (string, error) { return FindingSubject(testTenant, testIMEI) },
			"find.acme.860123456789012"},
		{"tenant findings", func() (string, error) { return TenantFindingSubject(testTenant) },
			"find.acme.*"},
		{"node command", func() (string, error) { return NodeCommandSubject(testNode) },
			"cmd.node.gw-1"},
		{"command ack", func() (string, error) { return CommandAckSubject(testIMEI) },
			"cmd.ack.860123456789012"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.got()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("subject = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSubjectRejectsMalformedComponents is the security-relevant case: a dot or
// a wildcard smuggled into a component would silently widen a subscription
// across the tenant boundary.
func TestSubjectRejectsMalformedComponents(t *testing.T) {
	t.Parallel()

	longToken := strings.Repeat("a", maxTokenLen+1)

	cases := []struct {
		name string
		call func() (string, error)
	}{
		{"tenant empty", func() (string, error) { return EventSubject("", testIMEI, EventTopicLocation) }},
		{"tenant with dot", func() (string, error) { return EventSubject("ac.me", testIMEI, EventTopicLocation) }},
		{"tenant star", func() (string, error) { return EventSubject("*", testIMEI, EventTopicLocation) }},
		{"tenant angle", func() (string, error) { return EventSubject(">", testIMEI, EventTopicLocation) }},
		{"tenant too long", func() (string, error) { return EventSubject(longToken, testIMEI, EventTopicLocation) }},
		{"tenant space", func() (string, error) { return EventSubject("ac me", testIMEI, EventTopicLocation) }},
		{"tenant newline", func() (string, error) { return EventSubject("ac\nme", testIMEI, EventTopicLocation) }},
		{"device empty", func() (string, error) { return EventSubject(testTenant, "", EventTopicLocation) }},
		{"device with dot", func() (string, error) { return EventSubject(testTenant, "86012345678.012", EventTopicLocation) }},
		{"device wildcard", func() (string, error) { return EventSubject(testTenant, "*", EventTopicLocation) }},
		{"device not imei", func() (string, error) { return EventSubject(testTenant, "12345", EventTopicLocation) }},
		{"device non digit", func() (string, error) { return EventSubject(testTenant, "86012345678901X", EventTopicLocation) }},
		{"topic empty", func() (string, error) { return EventSubject(testTenant, testIMEI, "") }},
		{"topic wildcard", func() (string, error) { return EventSubject(testTenant, testIMEI, ">") }},
		{"tenant events bad tenant", func() (string, error) { return TenantEventSubject("a.b", EventTopicAlarm) }},
		{"tenant events bad topic", func() (string, error) { return TenantEventSubject(testTenant, "a.b") }},
		{"device events bad tenant", func() (string, error) { return DeviceEventSubject("a.b", testIMEI) }},
		{"device events bad device", func() (string, error) { return DeviceEventSubject(testTenant, "nope") }},
		{"finding bad tenant", func() (string, error) { return FindingSubject("a*b", testIMEI) }},
		{"finding bad device", func() (string, error) { return FindingSubject(testTenant, "nope") }},
		{"tenant findings bad", func() (string, error) { return TenantFindingSubject("") }},
		{"node empty", func() (string, error) { return NodeCommandSubject("") }},
		{"node fqdn", func() (string, error) { return NodeCommandSubject("gw-1.prod.internal") }},
		{"node wildcard", func() (string, error) { return NodeCommandSubject(">") }},
		{"ack bad device", func() (string, error) { return CommandAckSubject("not-an-imei") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.call()
			if err == nil {
				t.Fatalf("expected rejection, got subject %q", got)
			}
			if !errors.Is(err, ErrInvalidSubject) {
				t.Errorf("error = %v, want ErrInvalidSubject", err)
			}
			if got != "" {
				t.Errorf("subject = %q, want empty on error", got)
			}
		})
	}
}

func TestValidateTokenAcceptsRealisticIdentifiers(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"acme", "acme-fleet", "acme_fleet", "GW1", "860123456789012", strings.Repeat("a", maxTokenLen)} {
		if err := ValidateToken("token", ok); err != nil {
			t.Errorf("ValidateToken(%q) = %v, want nil", ok, err)
		}
	}
}

func TestTopicForEventKind(t *testing.T) {
	t.Parallel()

	cases := []struct {
		kind canonical.EventKind
		want EventTopic
	}{
		{canonical.EventKindPosition, EventTopicLocation},
		{canonical.EventKindAlarm, EventTopicAlarm},
		{canonical.EventKindTamper, EventTopicAlarm},
		{canonical.EventKindHealth, EventTopicHealth},
		{canonical.EventKindStatus, EventTopicHealth},
		{canonical.EventKindMedia, EventTopicHealth},
		{canonical.EventKindLifecycle, EventTopicLifecycle},
	}
	for _, tc := range cases {
		got, err := TopicForEventKind(tc.kind)
		if err != nil {
			t.Fatalf("TopicForEventKind(%s): %v", tc.kind, err)
		}
		if got != tc.want {
			t.Errorf("TopicForEventKind(%s) = %q, want %q", tc.kind, got, tc.want)
		}
	}

	for _, bad := range []canonical.EventKind{canonical.EventKindUnspecified, canonical.EventKind(200)} {
		if _, err := TopicForEventKind(bad); !errors.Is(err, ErrUnroutableEvent) {
			t.Errorf("TopicForEventKind(%v) error = %v, want ErrUnroutableEvent", bad, err)
		}
	}
}

func TestDeviceToken(t *testing.T) {
	t.Parallel()

	if got := DeviceToken(""); got != UnknownDeviceToken {
		t.Errorf("DeviceToken(empty) = %q, want %q", got, UnknownDeviceToken)
	}
	if got := DeviceToken(canonical.DeviceID(testIMEI)); got != testIMEI {
		t.Errorf("DeviceToken = %q, want %q", got, testIMEI)
	}
}

func TestSubjectMatches(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		subject string
		want    bool
	}{
		{"evt.acme.1.location", "evt.acme.1.location", true},
		{"evt.acme.*.location", "evt.acme.1.location", true},
		{"evt.acme.*.location", "evt.acme.1.alarm", false},
		{"evt.acme.*.location", "evt.other.1.location", false},
		{"evt.>", "evt.acme.1.location", true},
		{"evt.>", "evt.acme", true},
		{"evt.>", "evt", false},
		{"evt.>", "find.acme.1", false},
		{"cmd.node.gw-1", "cmd.node.gw-2", false},
		{"evt.acme.*", "evt.acme.1.location", false},
		{"evt.acme.1.location", "evt.acme.1", false},
		{"a.>.b", "a.x.b", false},
	}
	for _, tc := range cases {
		if got := SubjectMatches(tc.pattern, tc.subject); got != tc.want {
			t.Errorf("SubjectMatches(%q, %q) = %v, want %v", tc.pattern, tc.subject, got, tc.want)
		}
	}
}

// TestEveryEventTopicIsCapturedByTheStream guards the invariant that makes
// adding a topic safe.
//
// The EVENTS JetStream stream persists SubjectAllEvents, so a new topic is
// meant to be a code change here and a new subscription there — with no broker
// reconfiguration. If a topic ever stopped matching that wildcard, its messages
// would publish successfully and simply never be retained, which is the kind of
// data loss that looks like nothing at all until someone goes looking for the
// history.
func TestEveryEventTopicIsCapturedByTheStream(t *testing.T) {
	t.Parallel()

	topics := []EventTopic{
		EventTopicLocation,
		EventTopicAlarm,
		EventTopicHealth,
		EventTopicLifecycle,
		EventTopicMedia,
	}

	seen := make(map[string]bool, len(topics))
	for _, topic := range topics {
		subject, err := EventSubject("default", "861234567890123", topic)
		if err != nil {
			t.Fatalf("EventSubject(%q): %v", topic, err)
		}
		if !SubjectMatches(SubjectAllEvents, subject) {
			t.Errorf("topic %q produces %q, which %q does not match",
				topic, subject, SubjectAllEvents)
		}
		if seen[string(topic)] {
			// Two topics sharing a token would silently merge two kinds of
			// message onto one subject, and consumers decode by subject.
			t.Errorf("topic %q is duplicated", topic)
		}
		seen[string(topic)] = true
	}
}
