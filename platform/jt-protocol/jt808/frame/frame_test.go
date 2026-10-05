package frame_test

import (
	"bufio"
	"bytes"
	"errors"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/frame"
)

// registration builds the payload of a JT/T 808-2019 terminal registration
// (0x0100): message ID, properties with the version flag set, protocol
// version, ten-byte BCD terminal identifier, serial number, then the body.
func registration(serial uint16, body []byte) []byte {
	p := make([]byte, 0, 17+len(body))
	p = append(p,
		0x01, 0x00, // message ID 0x0100
		0x40, 0x00, // properties: bit 14 = 2019 version flag, low 10 bits = body length
		0x01,                                                       // protocol version
		0x00, 0x00, 0x00, 0x08, 0x69, 0x12, 0x34, 0x56, 0x78, 0x90, // terminal ID, BCD
		byte(serial>>8), byte(serial),
	)
	p[2] |= byte(len(body) >> 8)
	p[3] = byte(len(body))
	return append(p, body...)
}

// stuff escapes and delimits payload independently of the implementation under
// test, so the round-trip assertions are anchored to the specification rather
// than to Encode's own idea of it.
func stuff(payload []byte) []byte {
	out := []byte{0x7E}
	var sum byte
	for _, c := range payload {
		sum ^= c
	}
	for _, c := range append(append([]byte{}, payload...), sum) {
		switch c {
		case 0x7D:
			out = append(out, 0x7D, 0x01)
		case 0x7E:
			out = append(out, 0x7D, 0x02)
		default:
			out = append(out, c)
		}
	}
	return append(out, 0x7E)
}

func TestChecksum(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []byte
		want byte
	}{
		{name: "empty", in: nil, want: 0x00},
		{name: "single", in: []byte{0x5A}, want: 0x5A},
		{name: "cancelling_pair", in: []byte{0xAA, 0xAA}, want: 0x00},
		{name: "header", in: []byte{0x01, 0x00, 0x40, 0x00, 0x01}, want: 0x40},
		{name: "hand_computed", in: []byte{0x01, 0x02, 0x04, 0x08}, want: 0x0F},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := frame.Checksum(tt.in); got != tt.want {
				t.Errorf("Checksum(% X) = %#x, want %#x", tt.in, got, tt.want)
			}
		})
	}
}

func TestEscape(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []byte
		want []byte
	}{
		{name: "empty", in: nil, want: []byte{}},
		{name: "no_special_bytes", in: []byte{0x01, 0x02, 0x7C, 0x7F}, want: []byte{0x01, 0x02, 0x7C, 0x7F}},
		{name: "escape_byte", in: []byte{0x7D}, want: []byte{0x7D, 0x01}},
		{name: "delimiter", in: []byte{0x7E}, want: []byte{0x7D, 0x02}},
		{name: "both", in: []byte{0x30, 0x7E, 0x08, 0x7D, 0x55}, want: []byte{0x30, 0x7D, 0x02, 0x08, 0x7D, 0x01, 0x55}},
		{name: "already_escaped_sequence", in: []byte{0x7D, 0x02}, want: []byte{0x7D, 0x01, 0x02}},
		{name: "all_special", in: []byte{0x7E, 0x7D, 0x7E, 0x7D}, want: []byte{0x7D, 0x02, 0x7D, 0x01, 0x7D, 0x02, 0x7D, 0x01}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := frame.Escape(nil, tt.in); !bytes.Equal(got, tt.want) {
				t.Errorf("Escape(% X) = % X, want % X", tt.in, got, tt.want)
			}
		})
	}
}

func TestUnescape(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      []byte
		want    []byte
		wantErr error
	}{
		{name: "empty", in: nil, want: []byte{}},
		{name: "no_escapes", in: []byte{0x01, 0x02, 0x03}, want: []byte{0x01, 0x02, 0x03}},
		{name: "escape_byte", in: []byte{0x7D, 0x01}, want: []byte{0x7D}},
		{name: "delimiter", in: []byte{0x7D, 0x02}, want: []byte{0x7E}},
		{name: "mixed", in: []byte{0x30, 0x7D, 0x02, 0x08, 0x7D, 0x01, 0x55}, want: []byte{0x30, 0x7E, 0x08, 0x7D, 0x55}},
		{name: "bare_delimiter_passes_through", in: []byte{0x7E}, want: []byte{0x7E}},
		// Vendor deviations: neither may be repaired silently.
		{name: "unknown_escape", in: []byte{0x01, 0x7D, 0x03}, wantErr: frame.ErrBadEscape},
		{name: "escape_of_escape_pair", in: []byte{0x7D, 0x7D}, wantErr: frame.ErrBadEscape},
		{name: "trailing_escape", in: []byte{0x01, 0x02, 0x7D}, wantErr: frame.ErrBadEscape},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := frame.Unescape(nil, tt.in)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Unescape(% X) err = %v, want %v", tt.in, err, tt.wantErr)
				}
				if got != nil {
					t.Errorf("Unescape returned % X alongside an error, want nil", got)
				}
				var fe *frame.FrameError
				if !errors.As(err, &fe) {
					t.Fatalf("err is %T, want *frame.FrameError", err)
				}
				if fe.Offset < 0 || fe.Offset >= len(tt.in) {
					t.Errorf("FrameError.Offset = %d, outside input of %d bytes", fe.Offset, len(tt.in))
				}
				if fe.Error() == "" {
					t.Error("FrameError.Error() is empty")
				}
				return
			}
			if err != nil {
				t.Fatalf("Unescape(% X) err = %v, want nil", tt.in, err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Unescape(% X) = % X, want % X", tt.in, got, tt.want)
			}
		})
	}
}

// TestUnescapeOffset pins the offset reported for a deviation to the 0x7D that
// started the bad sequence, which is what the packet inspector highlights.
func TestUnescapeOffset(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []byte
		want int
	}{
		{name: "unknown_second_byte", in: []byte{0x11, 0x22, 0x7D, 0xFF}, want: 2},
		{name: "at_end_of_frame", in: []byte{0x11, 0x22, 0x7D}, want: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := frame.Unescape(nil, tt.in)
			var fe *frame.FrameError
			if !errors.As(err, &fe) {
				t.Fatalf("err = %v, want *frame.FrameError", err)
			}
			if fe.Offset != tt.want {
				t.Errorf("Offset = %d, want %d", fe.Offset, tt.want)
			}
			if !errors.Is(fe, frame.ErrBadEscape) {
				t.Errorf("Unwrap = %v, want ErrBadEscape", errors.Unwrap(fe))
			}
		})
	}
}

// TestReusableBuffers asserts the dst argument is a genuine reuse path: a
// per-connection scratch slice with room must be written in place rather than
// replaced by a fresh allocation, since that is the whole point of the
// signature.
func TestReusableBuffers(t *testing.T) {
	t.Parallel()

	src := []byte{0x30, 0x7E, 0x7D, 0x31}

	t.Run("escape", func(t *testing.T) {
		t.Parallel()
		dst := make([]byte, 0, 64)
		out := frame.Escape(dst, src)
		if &dst[:1][0] != &out[:1][0] {
			t.Error("Escape allocated instead of reusing dst")
		}
		if !bytes.Equal(out, []byte{0x30, 0x7D, 0x02, 0x7D, 0x01, 0x31}) {
			t.Errorf("Escape = % X", out)
		}
	})

	t.Run("unescape", func(t *testing.T) {
		t.Parallel()
		dst := make([]byte, 0, 64)
		// Pre-fill to prove previous contents are discarded, not appended to.
		dst = append(dst, 0xFF, 0xFF, 0xFF)
		out, err := frame.Unescape(dst, []byte{0x7D, 0x02, 0x41})
		if err != nil {
			t.Fatalf("Unescape err = %v", err)
		}
		if &dst[:1][0] != &out[:1][0] {
			t.Error("Unescape allocated instead of reusing dst")
		}
		if !bytes.Equal(out, []byte{0x7E, 0x41}) {
			t.Errorf("Unescape = % X, want 7E 41", out)
		}
	})

	t.Run("encode", func(t *testing.T) {
		t.Parallel()
		dst := make([]byte, 0, 64)
		out := frame.Encode(dst, []byte{0x01, 0x02})
		if &dst[:1][0] != &out[:1][0] {
			t.Error("Encode allocated instead of reusing dst")
		}
		if !bytes.Equal(out, []byte{0x7E, 0x01, 0x02, 0x03, 0x7E}) {
			t.Errorf("Encode = % X, want 7E 01 02 03 7E", out)
		}
	})
}

func TestDecode(t *testing.T) {
	t.Parallel()

	plain := registration(1, []byte{0x00, 0x11, 0x22})
	escaped := registration(2, []byte{0x7E, 0x7D, 0x00})

	tests := []struct {
		name    string
		raw     []byte
		want    []byte
		wantErr error
	}{
		{
			name: "registration",
			raw:  unwrap(stuff(plain)),
			want: plain,
		},
		{
			name: "body_containing_7d_and_7e",
			raw:  unwrap(stuff(escaped)),
			want: escaped,
		},
		{
			name: "minimal_payload",
			raw:  []byte{0x41, 0x41},
			want: []byte{0x41},
		},
		{
			name:    "empty",
			raw:     nil,
			wantErr: frame.ErrShortFrame,
		},
		{
			name:    "checksum_only",
			raw:     []byte{0x00},
			wantErr: frame.ErrShortFrame,
		},
		{
			name:    "bad_checksum",
			raw:     []byte{0x01, 0x02, 0x04},
			wantErr: frame.ErrBadChecksum,
		},
		{
			name:    "bad_escape",
			raw:     []byte{0x01, 0x7D, 0x09, 0x02},
			wantErr: frame.ErrBadEscape,
		},
		{
			name: "checksum_computed_after_unescaping",
			// Payload 0x7E 0x01 has checksum 0x7F; both payload bytes and the
			// checksum are stuffed on the wire.
			raw:  []byte{0x7D, 0x02, 0x01, 0x7F},
			want: []byte{0x7E, 0x01},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := frame.Decode(tt.raw)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Decode(% X) err = %v, want %v", tt.raw, err, tt.wantErr)
				}
				var fe *frame.FrameError
				if !errors.As(err, &fe) {
					t.Fatalf("err is %T, want *frame.FrameError", err)
				}
				if fe.Error() == "" {
					t.Error("FrameError.Error() is empty")
				}
				return
			}
			if err != nil {
				t.Fatalf("Decode(% X) err = %v, want nil", tt.raw, err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("Decode(% X) = % X, want % X", tt.raw, got, tt.want)
			}
			if len(got) > 0 && len(tt.raw) > 0 && &got[0] == &tt.raw[0] {
				t.Error("Decode result aliases its input")
			}
		})
	}
}

// TestDecodeChecksumDetail asserts the two checksum values reach the operator,
// since "off by one bit" and "completely wrong frame" are diagnosed
// differently.
func TestDecodeChecksumDetail(t *testing.T) {
	t.Parallel()

	_, err := frame.Decode([]byte{0x01, 0x02, 0x04})
	var fe *frame.FrameError
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v, want *frame.FrameError", err)
	}
	if fe.Offset != 2 {
		t.Errorf("Offset = %d, want 2", fe.Offset)
	}
	if !bytes.Contains([]byte(fe.Detail), []byte("0x04")) || !bytes.Contains([]byte(fe.Detail), []byte("0x03")) {
		t.Errorf("Detail = %q, want it to name both 0x04 and the computed 0x03", fe.Detail)
	}
}

func TestEncode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		payload []byte
		want    []byte
	}{
		{
			name:    "empty_payload",
			payload: nil,
			want:    []byte{0x7E, 0x00, 0x7E},
		},
		{
			name:    "plain",
			payload: []byte{0x01, 0x02},
			want:    []byte{0x7E, 0x01, 0x02, 0x03, 0x7E},
		},
		{
			name:    "payload_needs_stuffing",
			payload: []byte{0x7E, 0x7D},
			want:    []byte{0x7E, 0x7D, 0x02, 0x7D, 0x01, 0x03, 0x7E},
		},
		{
			name: "checksum_needs_stuffing",
			// 0x01 ^ 0x7F = 0x7E, so the check byte itself must be stuffed.
			payload: []byte{0x01, 0x7F},
			want:    []byte{0x7E, 0x01, 0x7F, 0x7D, 0x02, 0x7E},
		},
		{
			name: "checksum_is_escape_byte",
			// 0x01 ^ 0x7C = 0x7D.
			payload: []byte{0x01, 0x7C},
			want:    []byte{0x7E, 0x01, 0x7C, 0x7D, 0x01, 0x7E},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := frame.Encode(nil, tt.payload); !bytes.Equal(got, tt.want) {
				t.Errorf("Encode(% X) = % X, want % X", tt.payload, got, tt.want)
			}
		})
	}
}

// TestFrameRoundTrip is the property the whole layer exists to satisfy: a
// well-formed frame off the wire must re-encode byte for byte after decoding.
// Anything else means the gateway would echo back something subtly different
// from what a conformance capture recorded.
func TestFrameRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		payload []byte
	}{
		{name: "registration", payload: registration(1, []byte("BJ12345 SIM"))},
		{name: "registration_with_stuffing", payload: registration(0x7E7D, []byte{0x7D, 0x7E, 0x7D, 0x01, 0x7D, 0x02})},
		{name: "empty_body", payload: registration(0xFFFF, nil)},
		{name: "single_byte", payload: []byte{0x00}},
		{name: "all_bytes", payload: allBytes()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			wire := stuff(tt.payload)

			got, err := frame.Decode(unwrap(wire))
			if err != nil {
				t.Fatalf("Decode err = %v", err)
			}
			if !bytes.Equal(got, tt.payload) {
				t.Fatalf("Decode = % X, want % X", got, tt.payload)
			}
			if re := frame.Encode(nil, got); !bytes.Equal(re, wire) {
				t.Errorf("Encode(Decode(f)) = % X, want % X", re, wire)
			}
		})
	}
}

func allBytes() []byte {
	b := make([]byte, 256)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// unwrap strips the leading and trailing delimiters, yielding what a scanner
// token holds and what Decode expects.
func unwrap(wire []byte) []byte {
	return wire[1 : len(wire)-1]
}

func TestSplitFrames(t *testing.T) {
	t.Parallel()

	const maxLen = 8

	tests := []struct {
		name        string
		data        []byte
		atEOF       bool
		wantAdvance int
		wantToken   []byte
		wantErr     error
	}{
		{name: "empty_at_eof", data: nil, atEOF: true},
		{name: "empty_needs_more", data: nil},
		{name: "garbage_only", data: []byte{0x01, 0x02, 0x03}, wantAdvance: 3},
		{name: "garbage_only_at_eof", data: []byte{0x01, 0x02, 0x03}, atEOF: true, wantAdvance: 3},
		{name: "partial_needs_more", data: []byte{0x7E, 0x01, 0x02}},
		{name: "partial_at_eof", data: []byte{0x7E, 0x01, 0x02}, atEOF: true, wantAdvance: 3},
		{name: "garbage_then_partial", data: []byte{0xAA, 0xBB, 0x7E, 0x01}, wantAdvance: 2},
		{name: "complete", data: []byte{0x7E, 0x01, 0x02, 0x7E}, wantAdvance: 3, wantToken: []byte{0x01, 0x02}},
		{name: "leading_garbage_then_complete", data: []byte{0xAA, 0x7E, 0x01, 0x7E}, wantAdvance: 3, wantToken: []byte{0x01}},
		{name: "doubled_delimiters", data: []byte{0x7E, 0x7E, 0x01, 0x02, 0x7E}, wantAdvance: 4, wantToken: []byte{0x01, 0x02}},
		// Advance is 3, not 4: the final delimiter is deliberately left in the
		// stream because it may open the next frame once more data arrives.
		// Consuming it here would strand the following frame's payload as
		// leading garbage and silently drop a real frame.
		{name: "run_of_delimiters", data: []byte{0x7E, 0x7E, 0x7E, 0x7E}, wantAdvance: 3},
		{name: "run_of_delimiters_then_frame", data: []byte{0x7E, 0x7E, 0x7E, 0x09, 0x7E}, wantAdvance: 4, wantToken: []byte{0x09}},
		{
			name:    "open_frame_over_limit",
			data:    []byte{0x7E, 1, 2, 3, 4, 5, 6, 7, 8, 9},
			wantErr: frame.ErrFrameTooLarge,
		},
		{
			name:    "complete_frame_over_limit",
			data:    []byte{0x7E, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x7E},
			wantErr: frame.ErrFrameTooLarge,
		},
		{
			name:        "at_limit_is_accepted",
			data:        []byte{0x7E, 1, 2, 3, 4, 5, 6, 7, 8, 0x7E},
			wantAdvance: 9,
			wantToken:   []byte{1, 2, 3, 4, 5, 6, 7, 8},
		},
		{
			name:        "over_limit_at_eof_is_discarded",
			data:        []byte{0x7E, 1, 2, 3, 4, 5, 6, 7, 8, 9},
			atEOF:       true,
			wantAdvance: 10,
		},
	}

	split := frame.SplitFrames(maxLen)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			advance, token, err := split(tt.data, tt.atEOF)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				var fe *frame.FrameError
				if !errors.As(err, &fe) {
					t.Fatalf("err is %T, want *frame.FrameError", err)
				}
				if fe.Error() == "" {
					t.Error("FrameError.Error() is empty")
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if advance != tt.wantAdvance {
				t.Errorf("advance = %d, want %d", advance, tt.wantAdvance)
			}
			if !bytes.Equal(token, tt.wantToken) {
				t.Errorf("token = % X, want % X", token, tt.wantToken)
			}
		})
	}
}

// TestSplitFramesStream drives a real bufio.Scanner over the messy streams
// devices actually produce: leading garbage from a mid-frame reconnect, frames
// sharing a delimiter, doubled delimiters, and a truncated tail.
func TestSplitFramesStream(t *testing.T) {
	t.Parallel()

	first := registration(1, []byte{0x01})
	second := registration(2, []byte{0x7E, 0x7D})
	third := registration(3, nil)

	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	shared := func(wire []byte) []byte { return wire[:len(wire)-1] } // drop trailing delimiter

	tests := []struct {
		name   string
		stream []byte
		want   [][]byte
	}{
		{
			name:   "single_frame",
			stream: stuff(first),
			want:   [][]byte{first},
		},
		{
			name:   "back_to_back_doubled_delimiters",
			stream: join(stuff(first), stuff(second), stuff(third)),
			want:   [][]byte{first, second, third},
		},
		{
			name:   "back_to_back_shared_delimiter",
			stream: join(shared(stuff(first)), shared(stuff(second)), stuff(third)),
			want:   [][]byte{first, second, third},
		},
		{
			name:   "leading_garbage",
			stream: join([]byte{0x11, 0x22, 0x33}, stuff(first)),
			want:   [][]byte{first},
		},
		{
			name:   "truncated_tail_is_dropped",
			stream: join(stuff(first), stuff(second)[:4]),
			want:   [][]byte{first},
		},
		{
			name:   "only_delimiters",
			stream: []byte{0x7E, 0x7E, 0x7E},
			want:   nil,
		},
		{
			name:   "only_garbage",
			stream: []byte{0x11, 0x22, 0x33},
			want:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sc := bufio.NewScanner(bytes.NewReader(tt.stream))
			sc.Buffer(make([]byte, 0, 64), 4096)
			sc.Split(frame.SplitFrames(1024))

			var got [][]byte
			for sc.Scan() {
				payload, err := frame.Decode(sc.Bytes())
				if err != nil {
					t.Fatalf("Decode(% X) = %v", sc.Bytes(), err)
				}
				got = append(got, payload)
			}
			if err := sc.Err(); err != nil {
				t.Fatalf("scanner err = %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d frames, want %d", len(got), len(tt.want))
			}
			for i := range got {
				if !bytes.Equal(got[i], tt.want[i]) {
					t.Errorf("frame %d = % X, want % X", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestSplitFramesBounded is the memory-exhaustion guard: a device that opens a
// frame and never closes it must break its own connection, not the gateway.
func TestSplitFramesBounded(t *testing.T) {
	t.Parallel()

	const maxLen = 512

	flood := make([]byte, 0, 4096)
	flood = append(flood, 0x7E)
	for range 4000 {
		flood = append(flood, 0x41)
	}

	sc := bufio.NewScanner(bytes.NewReader(flood))
	sc.Buffer(make([]byte, 0, 64), 1<<20)
	sc.Split(frame.SplitFrames(maxLen))

	for sc.Scan() {
		t.Fatalf("unexpected token of %d bytes", len(sc.Bytes()))
	}
	if !errors.Is(sc.Err(), frame.ErrFrameTooLarge) {
		t.Fatalf("scanner err = %v, want ErrFrameTooLarge", sc.Err())
	}
}

// TestSplitFramesDefaultLimit pins the non-positive maxLen fallback, so a
// caller that forgets to configure a limit still gets a bounded scanner rather
// than an unbounded one.
func TestSplitFramesDefaultLimit(t *testing.T) {
	t.Parallel()

	oversized := make([]byte, frame.DefaultMaxFrameLen+2)
	oversized[0] = 0x7E
	for i := 1; i < len(oversized); i++ {
		oversized[i] = 0x41
	}

	for _, maxLen := range []int{0, -1} {
		split := frame.SplitFrames(maxLen)

		if _, _, err := split(oversized, false); !errors.Is(err, frame.ErrFrameTooLarge) {
			t.Errorf("SplitFrames(%d) over default limit: err = %v, want ErrFrameTooLarge", maxLen, err)
		}
		// One byte under the default limit must still be accepted.
		ok := append(append([]byte{0x7E}, oversized[1:frame.DefaultMaxFrameLen]...), 0x7E)
		_, token, err := split(ok, false)
		if err != nil {
			t.Errorf("SplitFrames(%d) at default limit: err = %v", maxLen, err)
		}
		if len(token) != frame.DefaultMaxFrameLen-1 {
			t.Errorf("token = %d bytes, want %d", len(token), frame.DefaultMaxFrameLen-1)
		}
	}
}
