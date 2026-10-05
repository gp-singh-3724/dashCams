package gbk

import (
	"fmt"
	"strings"
)

// The escape vocabulary. A byte that cannot be decoded is written as \x{HH}
// with two uppercase hex digits, and the escape character is doubled so the
// form stays unambiguous and therefore reversible.
const (
	escapeChar   = '\\'
	escapedEsc   = `\\`
	escapeOpen   = `\x{`
	escapeLen    = len(escapeOpen) + 2 + 1 // \x{ + HH + }
	hexUppercase = "0123456789ABCDEF"
)

// writeByteEscape appends the escaped form of one raw byte.
func writeByteEscape(sb *strings.Builder, c byte) {
	sb.WriteString(escapeOpen)
	sb.WriteByte(hexUppercase[c>>4])
	sb.WriteByte(hexUppercase[c&0x0F])
	sb.WriteByte('}')
}

// writeText appends decoded text, doubling any escape character within it so
// that it cannot be confused with the introducer of a byte escape.
func writeText(sb *strings.Builder, s string) {
	if !strings.ContainsRune(s, escapeChar) {
		sb.WriteString(s)
		return
	}
	for _, r := range s {
		if r == escapeChar {
			sb.WriteString(escapedEsc)
			continue
		}
		sb.WriteRune(r)
	}
}

// escapeText returns s with every escape character doubled. It is the bulk form
// of writeText, used on the fast path where the whole buffer decoded cleanly.
func escapeText(s string) string {
	return strings.ReplaceAll(s, string(escapeChar), escapedEsc)
}

// HasEscapes reports whether decoded text contains a \x{HH} byte escape, that
// is, whether the source bytes deviated from the declared encoding.
//
// The packet inspector uses it to flag a field as evidence of a vendor
// deviation, and the conformance harness uses it to decide whether a captured
// string is worth filing as a finding. A doubled escape character alone is not
// a deviation and does not count.
func HasEscapes(s string) bool {
	return strings.Contains(s, escapeOpen) && func() bool {
		_, err := splitEscaped(s, func(lit string) ([]byte, error) {
			return []byte(lit), nil
		})
		return err == nil
	}()
}

// splitEscaped resolves the escape vocabulary in s, delegating runs of literal
// text to encodeLiteral and emitting escaped bytes verbatim.
//
// It is the shared half of both encoders: GBK and UTF-8 differ only in what a
// run of literal text becomes on the wire, never in how escapes are read.
func splitEscaped(s string, encodeLiteral func(string) ([]byte, error)) ([]byte, error) {
	out := make([]byte, 0, len(s))
	var lit []byte

	flush := func() error {
		if len(lit) == 0 {
			return nil
		}
		b, err := encodeLiteral(string(lit))
		if err != nil {
			return err
		}
		out = append(out, b...)
		lit = lit[:0]
		return nil
	}

	for i := 0; i < len(s); {
		if s[i] != escapeChar {
			j := i
			for j < len(s) && s[j] != escapeChar {
				j++
			}
			lit = append(lit, s[i:j]...)
			i = j
			continue
		}

		switch {
		case i+1 < len(s) && s[i+1] == escapeChar:
			lit = append(lit, escapeChar)
			i += 2

		case strings.HasPrefix(s[i:], escapeOpen):
			c, ok := parseByteEscape(s[i:])
			if !ok {
				return nil, escapeError(s, i)
			}
			if err := flush(); err != nil {
				return nil, err
			}
			out = append(out, c)
			i += escapeLen

		default:
			return nil, escapeError(s, i)
		}
	}

	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// parseByteEscape reads a \x{HH} escape from the front of s.
func parseByteEscape(s string) (b byte, ok bool) {
	if len(s) < escapeLen || s[escapeLen-1] != '}' {
		return 0, false
	}
	hi, hiOK := hexValue(s[len(escapeOpen)])
	lo, loOK := hexValue(s[len(escapeOpen)+1])
	if !hiOK || !loOK {
		return 0, false
	}
	return hi<<4 | lo, true
}

// hexValue decodes one hexadecimal digit. Both cases are accepted on input;
// only uppercase is ever produced.
func hexValue(c byte) (v byte, ok bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// escapeError describes a malformed escape precisely enough to fix it, quoting
// the offending run rather than the whole string.
func escapeError(s string, at int) error {
	end := at + escapeLen
	if end > len(s) {
		end = len(s)
	}
	return fmt.Errorf("%w at offset %d: %q (write %q for a literal backslash)",
		ErrInvalidEscape, at, s[at:end], escapedEsc)
}
