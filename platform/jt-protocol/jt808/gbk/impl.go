package gbk

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// gbkCodec implements [Codec] for GBK, the encoding JT/T 808 specifies.
//
// The x/text GBK decoder cannot be used directly, because it silently
// substitutes U+FFFD for anything it cannot decode and never reports an error.
// That substitution is lossy and irreversible, which would destroy exactly the
// evidence this package exists to preserve: a device emitting non-GBK bytes in
// a plate number or a manufacturer field is deviating, and we need to see the
// original bytes to prove it.
//
// So decoding walks the input unit by unit and, for every unit it decodes,
// verifies the result re-encodes to the identical source bytes. Anything that
// fails that check is escaped verbatim instead. The verification also closes a
// subtler hole: GBK is not a strict bijection, so two different byte pairs can
// map to the same rune and a naive decode/encode cycle would silently rewrite
// one into the other.
type gbkCodec struct{}

// utf8Codec implements [Codec] for firmware that ships UTF-8 despite the
// specification. It escapes invalid sequences rather than replacing them, so it
// holds the same round-trip property as [gbkCodec].
type utf8Codec struct{}

// DecodeString implements [Codec].
func (gbkCodec) DecodeString(b []byte) string {
	if isASCII(b) {
		return escapeText(string(b))
	}

	var sb strings.Builder
	sb.Grow(len(b) + len(b)/4)

	for i := 0; i < len(b); {
		n := gbkUnitLen(b, i)
		if n > 0 {
			if s, ok := gbkDecodeUnit(b[i : i+n]); ok {
				writeText(&sb, s)
				i += n
				continue
			}
		}
		// Either structurally invalid, or it did not survive the round-trip
		// check. Escape one byte and resynchronise at the next.
		writeByteEscape(&sb, b[i])
		i++
	}
	return sb.String()
}

// EncodeString implements [Codec].
func (gbkCodec) EncodeString(s string) ([]byte, error) {
	out, err := splitEscaped(s, gbkEncodeLiteral)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeString implements [Codec].
func (utf8Codec) DecodeString(b []byte) string {
	if isASCII(b) {
		return escapeText(string(b))
	}

	var sb strings.Builder
	sb.Grow(len(b) + len(b)/4)

	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n <= 1 {
			writeByteEscape(&sb, b[i])
			i++
			continue
		}
		writeText(&sb, string(b[i:i+n]))
		i += n
	}
	return sb.String()
}

// EncodeString implements [Codec].
func (utf8Codec) EncodeString(s string) ([]byte, error) {
	out, err := splitEscaped(s, func(lit string) ([]byte, error) {
		return []byte(lit), nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// isASCII reports whether every byte is below 0x80, the case where GBK and
// UTF-8 agree with each other and with the source bytes.
func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// gbkUnitLen returns the length of the GBK unit starting at i, or 0 when the
// byte cannot begin a structurally valid unit.
//
// GBK encodes one byte below 0x80 (ASCII), one byte at 0x80 (the euro sign),
// and two bytes for a lead in 0x81-0xFE followed by a trail in 0x40-0xFE
// excluding 0x7F.
func gbkUnitLen(b []byte, i int) int {
	c := b[i]
	switch {
	case c < utf8.RuneSelf, c == 0x80:
		return 1
	case c >= 0x81 && c <= 0xFE:
		if i+1 >= len(b) {
			return 0
		}
		t := b[i+1]
		if t >= 0x40 && t <= 0xFE && t != 0x7F {
			return 2
		}
		return 0
	default:
		return 0
	}
}

// gbkDecodeUnit decodes one GBK unit and verifies it re-encodes to the same
// bytes. The verification is what makes [gbkCodec] losslessly reversible.
func gbkDecodeUnit(unit []byte) (string, bool) {
	dec, err := simplifiedchinese.GBK.NewDecoder().Bytes(unit)
	if err != nil {
		return "", false
	}
	s := string(dec)
	if !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
		return "", false
	}
	back, err := simplifiedchinese.GBK.NewEncoder().Bytes(dec)
	if err != nil || !bytes.Equal(back, unit) {
		return "", false
	}
	return s, true
}

// gbkEncodeLiteral encodes a run of literal text to GBK, reporting runes the
// encoding cannot represent rather than substituting them.
func gbkEncodeLiteral(lit string) ([]byte, error) {
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(lit))
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrUnmappableRune, lit)
	}
	return b, nil
}

// TrimPadding removes the trailing NUL and space padding JT/T 808 uses to fill
// fixed-width string fields.
//
// Trimming is deliberately separate from decoding so that the packet inspector
// can show the raw padded form. What a device puts in its padding is
// occasionally diagnostic in itself.
func TrimPadding(s string) string {
	return strings.TrimRight(s, "\x00 ")
}
