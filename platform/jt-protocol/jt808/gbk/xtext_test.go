package gbk

import (
	"bytes"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// This file pins the behaviour of golang.org/x/text that [gbkCodec] is built
// on top of. It replaces an exploratory fmt.Printf script that asserted
// nothing: the script ran on every CI build, printed thirty lines nobody read,
// and inflated this package's coverage while proving nothing at all.
//
// The assumptions below are not incidental. Every one of them is a reason
// impl.go is shaped the way it is, and if a future x/text release changed any
// of them the decoder would start silently losing the vendor evidence this
// package exists to preserve. A test is the only thing that makes an
// assumption about a dependency load-bearing rather than folklore.

// TestDecoderNeverReportsUndecodableBytes pins the assumption stated at the top
// of impl.go: the x/text GBK decoder does NOT report an error for bytes it
// cannot decode. It substitutes U+FFFD and returns nil.
//
// That substitution is lossy and irreversible, and it lands on exactly the
// bytes worth keeping — a device emitting non-GBK bytes in a plate number is
// deviating, and the original bytes are the proof. It is why gbkDecodeUnit
// tests for utf8.RuneError explicitly instead of trusting the error, and why
// DecodeString escapes the byte and resynchronises rather than accepting the
// decoder's answer.
func TestDecoderNeverReportsUndecodableBytes(t *testing.T) {
	t.Parallel()

	// 0xFF and a lone 0xA1 are structurally impossible; 0xAAA1 is in the
	// user-defined area, which is well-formed GBK that maps to no Unicode
	// character. All three are the shapes real firmware emits.
	for _, in := range [][]byte{{0xFF}, {0xA1}, {0xAA, 0xA1}, {0xFF, 0xFF}, {0xA1, 0x20}} {
		out, err := simplifiedchinese.GBK.NewDecoder().Bytes(in)
		if err != nil {
			t.Errorf("decoding % X returned %v; impl.go relies on the decoder NEVER erroring", in, err)
			continue
		}
		if !containsReplacement(string(out)) {
			t.Errorf("decoding % X gave %q, want a U+FFFD substitution", in, out)
		}
		// The second half of the safety net: the substitution does not survive
		// a re-encode, so gbkDecodeUnit's round-trip check catches it even
		// where the RuneError check would not.
		if _, encErr := simplifiedchinese.GBK.NewEncoder().Bytes(out); encErr == nil {
			t.Errorf("U+FFFD from % X re-encoded cleanly; the round-trip check would not catch it", in)
		}
	}
}

// TestUndecodableBytesAreEscapedNotLost is the same property one level up,
// where it actually matters: every byte the decoder cannot handle survives in
// the decoded string in a form that re-encodes to the identical bytes.
func TestUndecodableBytesAreEscapedNotLost(t *testing.T) {
	t.Parallel()

	c := gbkCodec{}
	for _, in := range [][]byte{{0xFF}, {0xA1}, {0xAA, 0xA1}, {0xFF, 0xFF}, {0x41, 0xFF, 0x42}} {
		s := c.DecodeString(in)
		if containsReplacement(s) {
			t.Errorf("DecodeString(% X) = %q; a U+FFFD destroys the evidence the bytes are", in, s)
		}
		back, err := c.EncodeString(s)
		if err != nil {
			t.Errorf("EncodeString(%q) failed: %v", s, err)
			continue
		}
		if !bytes.Equal(back, in) {
			t.Errorf("round trip of % X gave % X via %q", in, back, s)
		}
	}
}

// TestSingleByte0x80DecodesToEuro pins the one single-byte value above ASCII
// that GBK maps, which is why gbkUnitLen special-cases it. Treating 0x80 as
// the lead byte of a two-byte unit would consume the byte after it.
func TestSingleByte0x80DecodesToEuro(t *testing.T) {
	t.Parallel()

	if got := gbkUnitLen([]byte{0x80, 0x41}, 0); got != 1 {
		t.Errorf("gbkUnitLen(80 41) = %d, want 1: 0x80 is a complete unit, not a lead byte", got)
	}
	s, ok := gbkDecodeUnit([]byte{0x80})
	if !ok || s != "€" {
		t.Errorf("gbkDecodeUnit(80) = %q, %v; want the euro sign", s, ok)
	}
	if got := (gbkCodec{}).DecodeString([]byte{0x80, 0x41}); got != "€A" {
		t.Errorf("DecodeString(80 41) = %q, want %q", got, "€A")
	}
}

// TestEncoderReportsUnmappableRunes pins the converse assumption: the ENCODER
// does report an error rather than substituting, which is what lets
// gbkEncodeLiteral surface ErrUnmappableRune instead of shipping a question
// mark where a driver's name should be.
func TestEncoderReportsUnmappableRunes(t *testing.T) {
	t.Parallel()

	for _, s := range []string{"😀", "ábç", "�"} {
		if _, err := gbkEncodeLiteral(s); err == nil {
			t.Errorf("gbkEncodeLiteral(%q) succeeded; an unmappable rune must be reported, not substituted", s)
		}
	}
	// Characters GBK does carry must still encode, including the ones that
	// look like they might not.
	for _, s := range []string{"€", "·", "日本語", "粤"} {
		if _, err := gbkEncodeLiteral(s); err != nil {
			t.Errorf("gbkEncodeLiteral(%q) failed: %v", s, err)
		}
	}
}

// containsReplacement reports whether s carries the decoder's substitution
// character.
func containsReplacement(s string) bool {
	for _, r := range s {
		if r == '�' {
			return true
		}
	}
	return false
}
