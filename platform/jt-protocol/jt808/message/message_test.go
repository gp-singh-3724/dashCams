package message_test

import (
	"bytes"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// TestRegistryDuplicateRegistrationPanics covers the one deliberate panic in
// the protocol layer.
//
// A duplicate registration is a programmer error in package init, not device
// input, and failing at start-up is correct: the alternative is a silently
// shadowed decoder discovered in production, where one message type simply
// stops being understood and nobody knows why.
func TestRegistryDuplicateRegistrationPanics(t *testing.T) {
	t.Parallel()

	r := message.NewRegistry()
	r.Register(0x0200, func() message.Body { return &message.Raw{ID: 0x0200} })

	defer func() {
		if recover() == nil {
			t.Error("a duplicate registration was accepted; one decoder would silently shadow the other")
		}
	}()
	r.Register(0x0200, func() message.Body { return &message.Raw{ID: 0x0200} })
}

func TestRegistryLookup(t *testing.T) {
	t.Parallel()

	r := message.NewRegistry()
	if r.Known(0x0200) {
		t.Error("an empty registry reports a message known")
	}
	if got := r.IDs(); len(got) != 0 {
		t.Errorf("IDs() = %v on an empty registry", got)
	}

	r.Register(0x0200, func() message.Body { return &message.Raw{ID: 0x0200, Dir: message.Uplink} })
	if !r.Known(0x0200) {
		t.Error("a registered message reports unknown")
	}
	if got := r.IDs(); len(got) != 1 || got[0] != 0x0200 {
		t.Errorf("IDs() = %v, want [0x0200]", got)
	}

	b, known := r.New(0x0200, message.Uplink)
	if !known || b.MsgID() != 0x0200 {
		t.Errorf("New(0x0200) = %v, %v", b, known)
	}
}

// TestUnknownMessageFallsBackToRaw pins the rule the discovery pipeline rests
// on: an unrecognised identifier is preserved with its bytes, never dropped.
func TestUnknownMessageFallsBackToRaw(t *testing.T) {
	t.Parallel()

	r := message.NewRegistry()
	b, known := r.New(0x8F01, message.Downlink)
	if known {
		t.Fatal("an empty registry reported a message known")
	}

	raw, ok := b.(*message.Raw)
	if !ok {
		t.Fatalf("fallback body is %T, want *message.Raw", b)
	}
	if raw.MsgID() != 0x8F01 || raw.Direction() != message.Downlink {
		t.Errorf("Raw = %+v, want id 0x8F01 downlink", raw)
	}

	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	rd := codec.NewReader(payload, nil)
	raw.DecodeBody(rd, message.Context{})
	if err := rd.Err(); err != nil {
		t.Fatalf("decode: %v", err)
	}

	w := codec.NewWriter(nil, nil)
	raw.EncodeBody(w, message.Context{})
	if err := w.Err(); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(w.Bytes(), payload) {
		t.Errorf("re-encoded % X, want % X — an archived frame must replay byte for byte", w.Bytes(), payload)
	}
}

func TestVersionString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		v    message.Version
		want string
	}{
		{v: message.V2013, want: "2013"},
		{v: message.V2019, want: "2019"},
		{v: message.VersionUnspecified, want: "unspecified"},
	}
	for _, tt := range tests {
		if got := tt.v.String(); got != tt.want {
			t.Errorf("Version(%d).String() = %q, want %q", tt.v, got, tt.want)
		}
	}
	if got := message.Version(9).String(); got == "" {
		t.Error("an undefined Version rendered empty")
	}
}
