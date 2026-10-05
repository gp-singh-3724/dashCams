package busfeed

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-runtime/bus"
)

// sampleInfo is a fully populated hub snapshot, so a round trip proves every
// field survives rather than only the ones a minimal fixture happens to set.
func sampleInfo() hub.StreamInfo {
	started := time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC)
	return hub.StreamInfo{
		Key:           hub.StreamKey{TerminalID: "861234567890123", Channel: 3},
		TerminalID:    "861234567890123",
		Channel:       3,
		Codec:         "h264",
		HasVideo:      true,
		HasAudio:      true,
		FLVCapable:    true,
		StartedAt:     started,
		LastFrameAt:   started.Add(12 * time.Second),
		Frames:        3011,
		KeyFrames:     26,
		Bytes:         9_812_004,
		Subscribers:   2,
		DroppedFrames: 41,
	}
}

func sampleNode() NodeWire {
	return NodeWire{
		ID:              "media-1",
		IngestHost:      "media-1.apn.internal",
		IngestTCPPort:   1078,
		IngestUDPPort:   1079,
		DeliveryBaseURL: "https://media-1.example.net",
	}
}

func sampleEnvelope(kind StreamEventKind, reason EndReason) StreamEnvelope {
	info := sampleInfo()
	return StreamEnvelope{
		Version:    bus.WireVersion,
		Kind:       kind,
		TenantID:   "default",
		DeviceID:   info.TerminalID,
		ObservedAt: time.Date(2026, 8, 19, 10, 0, 30, 0, time.UTC),
		Reason:     reason,
		Node:       sampleNode(),
		Stream:     newStreamWire(info),
	}
}

func TestStreamEnvelopeRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		kind   StreamEventKind
		reason EndReason
	}{
		{name: "started", kind: KindStreamStarted},
		{name: "updated", kind: KindStreamUpdated},
		{name: "ended gone", kind: KindStreamEnded, reason: ReasonGone},
		{name: "ended restarted", kind: KindStreamEnded, reason: ReasonRestarted},
		{name: "ended node shutdown", kind: KindStreamEnded, reason: ReasonNodeShutdown},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			want := sampleEnvelope(tc.kind, tc.reason)
			payload, err := EncodeStreamEvent(want)
			if err != nil {
				t.Fatalf("EncodeStreamEvent: %v", err)
			}
			got, err := DecodeStreamEvent(payload)
			if err != nil {
				t.Fatalf("DecodeStreamEvent: %v", err)
			}
			if got != want {
				t.Errorf("round trip mismatch:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestStreamEnvelopeJSONKeys pins the wire contract. The console and the
// gateway parse these names, so a rename is a breaking change and must not be
// possible to make accidentally.
func TestStreamEnvelopeJSONKeys(t *testing.T) {
	t.Parallel()

	payload, err := EncodeStreamEvent(sampleEnvelope(KindStreamEnded, ReasonGone))
	if err != nil {
		t.Fatalf("EncodeStreamEvent: %v", err)
	}

	var raw map[string]json.RawMessage
	if uerr := json.Unmarshal(payload, &raw); uerr != nil {
		t.Fatalf("unmarshal: %v", uerr)
	}
	for _, key := range []string{"v", "kind", "tenant_id", "device_id", "observed_at", "reason", "node", "stream"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("envelope is missing key %q; payload: %s", key, payload)
		}
	}

	var stream map[string]json.RawMessage
	if uerr := json.Unmarshal(raw["stream"], &stream); uerr != nil {
		t.Fatalf("unmarshal stream: %v", uerr)
	}
	for _, key := range []string{
		"terminal_id", "channel", "codec", "has_video", "has_audio", "flv_capable",
		"started_at", "last_frame_at", "frames", "key_frames", "bytes",
		"subscribers", "dropped_frames",
	} {
		if _, ok := stream[key]; !ok {
			t.Errorf("stream is missing key %q; payload: %s", key, raw["stream"])
		}
	}

	var node map[string]json.RawMessage
	if uerr := json.Unmarshal(raw["node"], &node); uerr != nil {
		t.Fatalf("unmarshal node: %v", uerr)
	}
	for _, key := range []string{"id", "ingest_host", "ingest_tcp_port", "ingest_udp_port", "delivery_base_url"} {
		if _, ok := node[key]; !ok {
			t.Errorf("node is missing key %q; payload: %s", key, raw["node"])
		}
	}
}

// TestStreamEnvelopeOmitsEmptyReason proves a non-end transition carries no
// reason at all, rather than an empty string a consumer might branch on.
func TestStreamEnvelopeOmitsEmptyReason(t *testing.T) {
	t.Parallel()

	payload, err := EncodeStreamEvent(sampleEnvelope(KindStreamStarted, ""))
	if err != nil {
		t.Fatalf("EncodeStreamEvent: %v", err)
	}
	if strings.Contains(string(payload), "reason") {
		t.Errorf("started envelope carries a reason: %s", payload)
	}
}

func TestDecodeStreamEventRejects(t *testing.T) {
	t.Parallel()

	valid := func(mutate func(*StreamEnvelope)) []byte {
		env := sampleEnvelope(KindStreamEnded, ReasonGone)
		mutate(&env)
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}

	tests := []struct {
		name    string
		payload []byte
		want    string
	}{
		{
			name:    "not json",
			payload: []byte("{"),
			want:    "media stream event",
		},
		{
			name:    "future wire version",
			payload: valid(func(e *StreamEnvelope) { e.Version = bus.WireVersion + 1 }),
			want:    "wire version",
		},
		{
			name:    "zero wire version",
			payload: valid(func(e *StreamEnvelope) { e.Version = 0 }),
			want:    "wire version",
		},
		{
			name:    "unknown kind",
			payload: valid(func(e *StreamEnvelope) { e.Kind = "stream_paused" }),
			want:    "unknown media stream kind",
		},
		{
			name:    "unknown reason",
			payload: valid(func(e *StreamEnvelope) { e.Reason = "bored" }),
			want:    "unknown media stream end reason",
		},
		{
			name:    "end with no reason",
			payload: valid(func(e *StreamEnvelope) { e.Reason = "" }),
			want:    "unknown media stream end reason",
		},
		{
			name: "reason on a start",
			payload: valid(func(e *StreamEnvelope) {
				e.Kind = KindStreamStarted
				e.Reason = ReasonGone
			}),
			want: "carries reason",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := DecodeStreamEvent(tc.payload)
			if err == nil {
				t.Fatalf("DecodeStreamEvent(%s) = nil error, want one", tc.payload)
			}
			if !errors.Is(err, bus.ErrDecode) {
				t.Errorf("error %v does not wrap bus.ErrDecode", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// TestMediaTopicBuildsASubject proves the topic is usable with the bus's
// own builder — the point of not inventing a parallel naming scheme — and that
// the resulting subject is delivered by the platform-wide event wildcard, so
// the existing JetStream stream captures it with no reconfiguration.
func TestMediaTopicBuildsASubject(t *testing.T) {
	t.Parallel()

	subject, err := bus.EventSubject("default", "861234567890123", bus.EventTopicMedia)
	if err != nil {
		t.Fatalf("EventSubject: %v", err)
	}
	if want := "evt.default.861234567890123.media"; subject != want {
		t.Errorf("subject = %q, want %q", subject, want)
	}
	if !bus.SubjectMatches(bus.SubjectAllEvents, subject) {
		t.Errorf("subject %q is not matched by %q", subject, bus.SubjectAllEvents)
	}
}

// TestNewStreamWireNormalisesToUTC proves timestamps are published in UTC
// whatever zone the snapshot carried, because a consumer comparing two nodes'
// messages must not have to reason about the nodes' locale settings.
func TestNewStreamWireNormalisesToUTC(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("UTC+7", 7*60*60)
	info := sampleInfo()
	info.StartedAt = info.StartedAt.In(zone)
	info.LastFrameAt = info.LastFrameAt.In(zone)

	got := newStreamWire(info)
	if got.StartedAt.Location() != time.UTC {
		t.Errorf("StartedAt zone = %v, want UTC", got.StartedAt.Location())
	}
	if got.LastFrameAt.Location() != time.UTC {
		t.Errorf("LastFrameAt zone = %v, want UTC", got.LastFrameAt.Location())
	}
	if !got.StartedAt.Equal(sampleInfo().StartedAt) {
		t.Errorf("StartedAt = %v, want the same instant as %v", got.StartedAt, sampleInfo().StartedAt)
	}
}
