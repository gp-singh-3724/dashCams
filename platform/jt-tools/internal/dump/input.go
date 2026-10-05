package dump

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dashcams/platform/jt-protocol/profile"
)

// ParseHex decodes a hexadecimal string into bytes, tolerating the forms a
// packet dump is actually pasted in.
//
// Whitespace of any kind, 0x prefixes, commas and separating colons or hyphens
// are removed, so all of these are the same input:
//
//	7E0200...7E
//	7e 02 00 ... 7e
//	0x7E,0x02,0x00
//	7E:02:00
//
// An odd number of digits is an error rather than a silent left pad: a dropped
// nibble changes every byte after it, and guessing which end lost it would
// produce a plausible-looking wrong frame.
func ParseHex(s string) ([]byte, error) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ', c == '\t', c == '\n', c == '\r', c == ',', c == ':', c == '-', c == '_':
			continue
		case c == '0' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X'):
			i++
			continue
		default:
			b.WriteByte(c)
		}
	}
	clean := b.String()
	if clean == "" {
		return nil, fmt.Errorf("%w: input is empty", ErrNoInput)
	}
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("%w: %d hex digits is an odd count", ErrBadHex, len(clean))
	}
	out, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadHex, err)
	}
	return out, nil
}

// ReadFile reads a raw capture from disk.
func ReadFile(path string) ([]byte, error) {
	// The path is the operator's own capture file, named on their command
	// line; there is no untrusted input here to constrain.
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied capture path
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrNoInput, path, err)
	}
	return b, nil
}

// ReadAll reads a raw capture from an open stream, such as standard input.
func ReadAll(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoInput, err)
	}
	return b, nil
}

// LoadProfile reads and compiles a device profile from a YAML file.
//
// Inheritance is resolved against the profile's own directory and its parent,
// which is the layout the repository's testdata uses: a vendor profile in
// profiles/vendor extending "baseline/jt808-2019" in profiles/baseline. A
// version suffix such as .v1 is matched, so an extends reference names a
// profile rather than a specific file.
func LoadProfile(path string) (*profile.Compiled, error) {
	// Operator-supplied profile path, same as the capture file.
	f, err := os.Open(path) //nolint:gosec // operator-supplied profile path
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrProfile, path, err)
	}
	defer func() { _ = f.Close() }()

	dir := filepath.Dir(path)
	src := &dirSource{roots: []string{dir, filepath.Dir(dir)}}
	c, err := profile.LoadAndCompile(f, src)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrProfile, path, err)
	}
	return c, nil
}

// dirSource resolves extends references against directories on disk.
type dirSource struct {
	roots []string
}

// Open implements [profile.Source].
func (s *dirSource) Open(name string) (io.ReadCloser, error) {
	for _, root := range s.roots {
		base := filepath.Join(root, filepath.FromSlash(name))
		candidates := []string{base + ".yaml", base + ".yml"}
		for _, pattern := range []string{base + ".*.yaml", base + ".*.yml"} {
			matches, err := filepath.Glob(pattern)
			if err != nil {
				continue
			}
			sort.Strings(matches)
			candidates = append(candidates, matches...)
		}
		for _, c := range candidates {
			// Candidate paths are built from the operator's own profile
			// directory; the extends reference only selects among them.
			f, err := os.Open(c) //nolint:gosec // resolved under the operator's profile directory
			if err == nil {
				return f, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: %q not found under %s", ErrProfile, name, strings.Join(s.roots, ", "))
}
