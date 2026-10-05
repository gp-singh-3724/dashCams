package body

import (
	"bytes"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// TestUplinkMessagesRegistered asserts that every uplink message this file set
// claims to implement is actually reachable through the registry.
//
// It catches the failure mode a package-level init makes easy: a body type that
// compiles, is fully tested in isolation, and is never registered, so the
// gateway decodes it as an unknown message and files a finding for a message it
// already understands.
func TestUplinkMessagesRegistered(t *testing.T) {
	t.Parallel()

	for _, id := range upMsgIDs {
		if !message.Default.Known(id) {
			t.Errorf("message 0x%04X is listed as implemented but is not registered", id)
			continue
		}

		b, ok := message.Default.New(id, message.Uplink)
		if !ok {
			t.Errorf("registry reported 0x%04X known but produced no body", id)
			continue
		}
		if got := b.MsgID(); got != id {
			t.Errorf("body for 0x%04X reports MsgID 0x%04X", id, got)
		}
		if got := b.Direction(); got != message.Uplink {
			t.Errorf("body for 0x%04X reports direction %v, want uplink", id, got)
		}
		if _, isDecodable := b.(message.Decodable); !isDecodable {
			t.Errorf("body for 0x%04X does not implement Decodable", id)
		}
		if _, isEncodable := b.(message.Encodable); !isEncodable {
			t.Errorf("body for 0x%04X does not implement Encodable", id)
		}
	}
}

// TestUnknownMessageIsPreservedNotDropped pins the rule the whole discovery
// pipeline rests on: an unrecognised identifier decodes to a Raw body holding
// the original bytes, so the frame can be archived, replayed under a corrected
// profile, and filed as a finding. Dropping it is how a vendor extension stays
// invisible for a quarter.
func TestUnknownMessageIsPreservedNotDropped(t *testing.T) {
	t.Parallel()

	const unknownID = 0x8F01
	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	b, known := message.Default.New(unknownID, message.Uplink)
	if known {
		t.Fatalf("0x%04X is registered; pick an identifier that is not", unknownID)
	}

	dec, ok := b.(message.Decodable)
	if !ok {
		t.Fatal("the fallback body is not Decodable")
	}
	r := codec.NewReader(payload, nil)
	dec.DecodeBody(r, message.Context{})
	if err := r.Err(); err != nil {
		t.Fatalf("decoding an unknown message failed: %v", err)
	}

	raw, ok := b.(*message.Raw)
	if !ok {
		t.Fatalf("fallback body is %T, want *message.Raw", b)
	}
	if !bytes.Equal(raw.Payload, payload) {
		t.Errorf("preserved % X, want % X", raw.Payload, payload)
	}
	if raw.MsgID() != unknownID {
		t.Errorf("Raw.MsgID = 0x%04X, want 0x%04X", raw.MsgID(), unknownID)
	}

	// It must also re-encode to exactly what arrived, so an archived frame can
	// be replayed byte for byte.
	enc, ok := b.(message.Encodable)
	if !ok {
		t.Fatal("the fallback body is not Encodable")
	}
	w := codec.NewWriter(nil, nil)
	enc.EncodeBody(w, message.Context{})
	if err := w.Err(); err != nil {
		t.Fatalf("re-encoding an unknown message failed: %v", err)
	}
	if !bytes.Equal(w.Bytes(), payload) {
		t.Errorf("re-encoded % X, want % X", w.Bytes(), payload)
	}
}
