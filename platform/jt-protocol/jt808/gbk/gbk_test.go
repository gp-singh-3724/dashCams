package gbk_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/gbk"
	"github.com/dashcams/platform/jt-protocol/profile"
)

func TestNew(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		enc     profile.StringEncoding
		wantErr error
	}{
		{name: "gbk", enc: profile.EncodingGBK},
		{name: "utf8", enc: profile.EncodingUTF8},
		{name: "unknown", enc: profile.StringEncoding("latin1"), wantErr: gbk.ErrUnsupportedEncoding},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := gbk.New(tt.enc)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("New(%q) err = %v, want %v", tt.enc, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New(%q) err = %v", tt.enc, err)
			}
			if c == nil {
				t.Fatal("New returned nil codec")
			}
		})
	}
}

// TestDecodeStringCases pins the behaviour that matters: valid text decodes,
// invalid bytes are escaped rather than replaced, and the escape character
// itself is doubled so the form stays unambiguous.
func TestDecodeStringCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{name: "empty", in: []byte{}, want: ""},
		{name: "ascii", in: []byte("MH12AB1234"), want: "MH12AB1234"},
		{name: "backslash_doubled", in: []byte(`a\b`), want: `a\\b`},
		{name: "invalid_lead_escaped", in: []byte{0xFF, 0xFF}, want: `\x{FF}\x{FF}`},
		{name: "truncated_lead", in: []byte{0xB5}, want: `\x{B5}`},
		{name: "mixed", in: append([]byte("AB"), 0xFF), want: `AB\x{FF}`},
		{name: "nul_padding_preserved", in: []byte{'A', 0x00, 0x00}, want: "A\x00\x00"},
	}

	c := gbk.NewGBK()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := c.DecodeString(tt.in); got != tt.want {
				t.Errorf("DecodeString(% x) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestDecodeChineseText proves real GBK text survives, since plate numbers and
// manufacturer identifiers are the fields this actually runs on.
func TestDecodeChineseText(t *testing.T) {
	t.Parallel()

	// GBK bytes for 京A12345 (a Beijing plate).
	in := []byte{0xBE, 0xA9, 'A', '1', '2', '3', '4', '5'}
	const want = "京A12345"

	if got := gbk.NewGBK().DecodeString(in); got != want {
		t.Errorf("DecodeString = %q, want %q", got, want)
	}
	if gbk.HasEscapes(want) {
		t.Error("HasEscapes reported a deviation on clean text")
	}
}

func TestEncodeStringErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		wantErr error
	}{
		{name: "lone_backslash", in: `a\b`, wantErr: gbk.ErrInvalidEscape},
		{name: "truncated_escape", in: `\x{F`, wantErr: gbk.ErrInvalidEscape},
		{name: "bad_hex", in: `\x{ZZ}`, wantErr: gbk.ErrInvalidEscape},
		{name: "unmappable_rune", in: "emoji \U0001F600", wantErr: gbk.ErrUnmappableRune},
	}

	c := gbk.NewGBK()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := c.EncodeString(tt.in); !errors.Is(err, tt.wantErr) {
				t.Errorf("EncodeString(%q) err = %v, want %v", tt.in, err, tt.wantErr)
			}
		})
	}
}

func TestTrimPadding(t *testing.T) {
	t.Parallel()

	tests := []struct{ in, want string }{
		{in: "ACME\x00\x00", want: "ACME"},
		{in: "ACME   ", want: "ACME"},
		{in: "ACME \x00 ", want: "ACME"},
		{in: "", want: ""},
		{in: "\x00\x00", want: ""},
	}
	for _, tt := range tests {
		if got := gbk.TrimPadding(tt.in); got != tt.want {
			t.Errorf("TrimPadding(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// FuzzGBKRoundTrip is the most important test in this package.
//
// EncodeString(DecodeString(b)) must equal b exactly, for ANY byte input. That
// property is what lets a captured frame be archived, re-decoded under a
// corrected profile months later, and re-encoded to compare against the
// original bytes. A decoder that collapses undecodable bytes into U+FFFD would
// break it silently, and with it the evidentiary value of every capture.
func FuzzGBKRoundTrip(f *testing.F) {
	f.Add([]byte("MH12AB1234"))
	f.Add([]byte{0xBE, 0xA9, 'A', '1'})
	f.Add([]byte{0xFF, 0xFE, 0xFD})
	f.Add([]byte(`back\slash`))
	f.Add([]byte{0x80})
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x20, 0x7F})

	c := gbk.NewGBK()
	f.Fuzz(func(t *testing.T, b []byte) {
		s := c.DecodeString(b)
		got, err := c.EncodeString(s)
		if err != nil {
			t.Fatalf("EncodeString(DecodeString(% x)) = %q: %v", b, s, err)
		}
		if !bytes.Equal(got, b) {
			t.Fatalf("round trip: % x -> %q -> % x", b, s, got)
		}
	})
}

// FuzzUTF8RoundTrip asserts the same property for the UTF-8 codec, which some
// vendor firmware uses despite the specification naming GBK.
func FuzzUTF8RoundTrip(f *testing.F) {
	f.Add([]byte("plain ascii"))
	f.Add([]byte("日本語"))
	f.Add([]byte{0xC3, 0x28})
	f.Add([]byte(`esc\ape`))
	f.Add([]byte{})

	c := gbk.NewUTF8()
	f.Fuzz(func(t *testing.T, b []byte) {
		s := c.DecodeString(b)
		got, err := c.EncodeString(s)
		if err != nil {
			t.Fatalf("EncodeString(DecodeString(% x)) = %q: %v", b, s, err)
		}
		if !bytes.Equal(got, b) {
			t.Fatalf("round trip: % x -> %q -> % x", b, s, got)
		}
	})
}
