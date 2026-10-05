package body_test

import (
	"bytes"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// fuzzBody is a message body that can make the whole round trip, which is the
// only kind worth fuzzing on the encode side.
type fuzzBody interface {
	message.Decodable
	message.Encodable
}

// fuzzRoundTrip drives one body through decode and re-encode and asserts the
// property every encode-side fuzz target in this package was missing.
//
// Seven targets used to decode, re-encode and then t.Logf the result. A Logf is
// not an assertion: those targets executed every line of every encoder while
// proving nothing whatsoever about them, and the coverage number said they
// were well tested. The one line below is what makes them real — a body the
// decoder consumed WHOLE must re-encode to exactly the bytes it came from.
// Anything else means a value was silently altered on the way through, which is
// precisely the failure the archive strategy cannot survive: an archived frame
// replayed later under a corrected profile has to yield the same bytes.
//
// The r.Remaining() == 0 guard is what keeps the assertion honest rather than
// merely strict. A decoder that legitimately stops short — a fixed-width body
// handed a longer buffer — re-encodes only the part it read, and comparing that
// against the whole input would fail for a body that did nothing wrong.
//
// A decode or encode that FAILS is not a finding either. Most fuzz inputs are
// truncated or nonsensical, and refusing them is the correct behaviour; the
// property under test is that nothing panics and that whatever survives the
// trip survives it unchanged.
func fuzzRoundTrip(t *testing.T, name string, m fuzzBody, ctx message.Context, data []byte) {
	t.Helper()

	r := codec.NewReader(data, nil)
	m.DecodeBody(r, ctx)
	if r.Err() != nil {
		return
	}
	remaining := r.Remaining()

	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	if w.Err() != nil {
		return
	}

	if remaining == 0 && !bytes.Equal(w.Bytes(), data) {
		t.Errorf("%s round-trip changed the body:\n in  %x\n out %x", name, data, w.Bytes())
	}
}
