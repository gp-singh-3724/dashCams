package body

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// dnFuzzIDs is every downlink identifier implemented in the downlink_* files.
//
//nolint:gochecknoglobals // a test fixture, read-only
var dnFuzzIDs = []uint16{
	0x8001, 0x8003, 0x8100,
	0x8103, 0x8104, 0x8106, 0x8107,
	0x8105, 0x8108, 0x8201, 0x8202,
	0x8300,
	0x8800, 0x8801, 0x8802, 0x8803, 0x8900,
}

// FuzzDecodeDownlink drives every registered downlink body with arbitrary bytes
// under both protocol editions.
//
// The property is not that decoding succeeds - most inputs are truncated or
// nonsensical - but that it never panics and never leaves the reader claiming
// success on a body it could not read. A decoder that panics takes down the
// session goroutine and, with it, every vehicle multiplexed onto that
// connection, so hostile or merely broken input has to be ordinary data.
//
// Bodies that decode cleanly are also re-encoded, because an encoder that
// panics on a value its own decoder produced is the same outage arriving on the
// way out.
func FuzzDecodeDownlink(f *testing.F) {
	for _, c := range dnCases {
		seed, err := hex.DecodeString(c.wire)
		if err != nil {
			f.Fatalf("bad hex literal in case %q: %v", c.name, err)
		}
		f.Add(c.id, uint8(c.version), seed)
	}
	f.Add(uint16(0x8800), uint8(2), []byte{0, 0, 0, 1, 0xFF})
	f.Add(uint16(0x8103), uint8(1), []byte{0xFF, 0, 0, 0, 1, 0xFF})
	f.Add(uint16(0x8108), uint8(2), []byte{0, 1, 2, 3, 4, 5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, id uint16, rawVersion uint8, data []byte) {
		// The identifier selects among the implemented bodies rather than being
		// used directly, so that every input exercises a decoder instead of
		// falling through to the unknown-message path.
		msgID := dnFuzzIDs[int(id)%len(dnFuzzIDs)]
		version := message.V2013
		if rawVersion%2 == 1 {
			version = message.V2019
		}
		ctx := message.Context{Version: version}

		b, known := message.Default.New(msgID, message.Downlink)
		if !known {
			t.Fatalf("0x%04X is not registered", msgID)
		}
		dec, ok := b.(message.Decodable)
		if !ok {
			t.Fatalf("0x%04X does not implement message.Decodable", msgID)
		}
		r := codec.NewReader(data, nil)
		dec.DecodeBody(r, ctx)
		if r.Err() != nil {
			return
		}

		enc, ok := b.(message.Encodable)
		if !ok {
			t.Fatalf("0x%04X does not implement message.Encodable", msgID)
		}
		w := codec.NewWriter(nil, nil)
		enc.EncodeBody(w, ctx)
		if w.Err() != nil {
			return
		}

		// The assertion this target was missing. Decoding and re-encoding
		// without comparing the result executes every line of the encoder while
		// proving nothing about it — and that is not hypothetical: a decoder
		// that normalised an impossible BCD date (30 February became 1 March)
		// survived here for exactly that reason. A body the decoder consumed
		// whole must re-encode to the bytes it came from; anything else means a
		// value was silently altered on the way through.
		if r.Remaining() == 0 && !bytes.Equal(w.Bytes(), data) {
			t.Errorf("0x%04X round-trip changed the body:\n in  %x\n out %x", msgID, data, w.Bytes())
		}
	})
}
