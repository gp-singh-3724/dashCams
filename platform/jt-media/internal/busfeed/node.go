package busfeed

import (
	"fmt"
	"os"

	"github.com/dashcams/platform/jt-runtime/bus"
)

// DefaultNodeToken names a media node whose hostname is unusable as a subject
// token.
const DefaultNodeToken = "media"

// maxNodeTokenLen matches the bus's own subject-token limit. Truncating here
// rather than letting the bus reject the result is what keeps a long hostname
// from being a startup failure on a default configuration.
const maxNodeTokenLen = 64

// NodeToken returns this media node's identifier, which must be usable as a
// single bus subject token.
//
// It mirrors the gateway's derivation deliberately, because an operator reading
// a stream announcement and a session row should be looking at names built by
// the same rule. The default is the hostname, and hostnames routinely contain
// dots ("media-1.eu-west-1.internal"; every macOS box is "something.local"). A
// dot is the subject separator, so an unsanitised hostname does not merely
// produce an odd subject — it is rejected, and the node would fail to publish
// anything at all on a default configuration. Deriving a valid token is
// therefore part of reading the flag, not something each caller is left to
// remember.
//
// An explicitly supplied identifier is validated rather than rewritten. An
// operator who names a node has to be able to find that exact name in the bus,
// in the console's stream list and in a 0x9101 command's target, so silently
// changing it would be worse than refusing it.
func NodeToken(supplied string) (string, error) {
	if supplied != "" {
		if err := bus.ValidateToken("node id", supplied); err != nil {
			return "", fmt.Errorf("node id %q: %w", supplied, err)
		}
		return supplied, nil
	}

	// A hostname that cannot be read, or that sanitises to something the bus
	// still rejects, is not a reason to refuse to start: the node simply gets a
	// generic name and its streams remain announced. Only an identifier the
	// operator chose explicitly is worth failing over, because only that one
	// was meant to be findable.
	token := DefaultNodeToken
	if host, err := os.Hostname(); err == nil && host != "" {
		if s := sanitiseToken(host); bus.ValidateToken("node id", s) == nil {
			token = s
		}
	}
	return token, nil
}

// sanitiseToken rewrites a string into the bus's subject-token alphabet.
func sanitiseToken(s string) string {
	b := []byte(s)
	for i := range b {
		switch {
		case b[i] >= 'a' && b[i] <= 'z', b[i] >= 'A' && b[i] <= 'Z',
			b[i] >= '0' && b[i] <= '9', b[i] == '-', b[i] == '_':
		default:
			b[i] = '-'
		}
	}
	if len(b) > maxNodeTokenLen {
		b = b[:maxNodeTokenLen]
	}
	return string(b)
}
