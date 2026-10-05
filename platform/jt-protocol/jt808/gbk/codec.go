package gbk

import (
	"errors"
	"fmt"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// ErrUnsupportedEncoding indicates a [profile.StringEncoding] this package does
// not implement. It is returned by [New] rather than defaulting to GBK, because
// a profile that names an encoding nobody implemented is a configuration bug
// that must surface at load time, not a decode that quietly guesses.
var ErrUnsupportedEncoding = errors.New("gbk: unsupported string encoding")

// ErrInvalidEscape indicates a malformed escape sequence in text handed to
// [Codec.EncodeString]: a backslash that is neither doubled nor introducing a
// well-formed \x{HH} byte escape.
var ErrInvalidEscape = errors.New("gbk: invalid escape sequence")

// ErrUnmappableRune indicates a rune with no representation in the target
// encoding, such as an emoji or a Latin-1 accent in GBK.
var ErrUnmappableRune = errors.New("gbk: rune not representable in encoding")

// Codec converts between UTF-8 Go strings and JT/T 808 protocol text.
//
// It satisfies both [codec.StringDecoder] and [codec.StringEncoder], and is
// what the reader and writer are constructed with. Implementations are
// stateless and safe for concurrent use by multiple goroutines.
type Codec interface {
	// DecodeString converts protocol bytes to UTF-8. It never fails and never
	// emits U+FFFD; see the package documentation for the escape form.
	DecodeString(b []byte) string

	// EncodeString converts UTF-8 text, with escapes resolved, to protocol
	// bytes. It fails on a malformed escape ([ErrInvalidEscape]) or a rune the
	// target encoding cannot represent ([ErrUnmappableRune]).
	EncodeString(s string) ([]byte, error)
}

// Compile-time proof that both codecs satisfy the contracts the reader and
// writer inject, which is the whole reason this package exists.
var (
	_ codec.StringDecoder = gbkCodec{}
	_ codec.StringEncoder = gbkCodec{}
	_ codec.StringDecoder = utf8Codec{}
	_ codec.StringEncoder = utf8Codec{}
	_ Codec               = gbkCodec{}
	_ Codec               = utf8Codec{}
)

// New returns the codec for a device profile's declared string encoding.
//
// It is the constructor the session builder uses: the profile decides, because
// GBK is what JT/T 808 specifies and UTF-8 is what some firmware ships anyway.
func New(enc profile.StringEncoding) (Codec, error) {
	switch enc {
	case profile.EncodingGBK:
		return NewGBK(), nil
	case profile.EncodingUTF8:
		return NewUTF8(), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedEncoding, string(enc))
	}
}

// NewGBK returns the GBK codec, the encoding JT/T 808 specifies.
func NewGBK() Codec { return gbkCodec{} }

// NewUTF8 returns the UTF-8 pass-through codec, for firmware that ships UTF-8
// despite the specification. It escapes rather than replaces invalid UTF-8, so
// it holds the same round-trip property as the GBK codec.
func NewUTF8() Codec { return utf8Codec{} }
