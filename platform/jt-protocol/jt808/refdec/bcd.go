package refdec

import "strconv"

// hexAlphabet renders a nibble that is not a valid BCD digit.
const hexAlphabet = "0123456789abcdef"

// bcdDigits expands b to two characters per byte, high nibble first, and
// reports whether every nibble was a valid decimal digit. An invalid nibble is
// rendered as a lower-case hexadecimal character so that no information is
// lost and the function stays total.
func bcdDigits(b []byte) (digits string, valid bool) {
	out := make([]byte, 0, len(b)*2)
	valid = true
	for i := 0; i < len(b); i++ {
		hi := b[i] >> 4
		lo := b[i] & 0x0F
		if hi > 9 || lo > 9 {
			valid = false
		}
		out = append(out, hexAlphabet[hi], hexAlphabet[lo])
	}
	return string(out), valid
}

// bcdPair decodes one BCD byte to the number zero to ninety-nine, and reports
// whether both nibbles were decimal digits.
func bcdPair(b byte) (value int, valid bool) {
	hi := int(b >> 4)
	lo := int(b & 0x0F)
	if hi > 9 || lo > 9 {
		return 0, false
	}
	return hi*10 + lo, true
}

// trimLeadingZeros removes leading '0' characters, which is how a BCD
// identifier that is right-aligned and zero-padded is read by a human. An
// all-zero input gives "0" rather than the empty string.
func trimLeadingZeros(s string) string {
	i := 0
	for i < len(s)-1 && s[i] == '0' {
		i++
	}
	return s[i:]
}

// itoa is strconv.Itoa under a shorter name, used when building finding text.
func itoa(v int) string {
	return strconv.Itoa(v)
}

// hexString renders b as lower-case hexadecimal with no separators.
func hexString(b []byte) string {
	out := make([]byte, 0, len(b)*2)
	for i := 0; i < len(b); i++ {
		out = append(out, hexAlphabet[b[i]>>4], hexAlphabet[b[i]&0x0F])
	}
	return string(out)
}
