package busfeed

import (
	"errors"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-runtime/bus"
)

func TestNodeToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		supplied string
		want     string
		wantErr  bool
	}{
		{name: "explicit token is kept verbatim", supplied: "media-3", want: "media-3"},
		{name: "underscores are permitted", supplied: "media_3", want: "media_3"},
		{
			name:     "explicit hostname is refused rather than rewritten",
			supplied: "media-3.eu-west-1.internal",
			wantErr:  true,
		},
		{name: "explicit wildcard is refused", supplied: "media-*", wantErr: true},
		{name: "explicit oversized token is refused", supplied: strings.Repeat("m", 65), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := NodeToken(tc.supplied)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NodeToken(%q) = %q, want an error", tc.supplied, got)
				}
				if !errors.Is(err, bus.ErrInvalidSubject) {
					t.Errorf("error %v does not wrap bus.ErrInvalidSubject", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NodeToken(%q): %v", tc.supplied, err)
			}
			if got != tc.want {
				t.Errorf("NodeToken(%q) = %q, want %q", tc.supplied, got, tc.want)
			}
		})
	}
}

// TestNodeTokenDefaultIsAlwaysUsable is the property that matters on a default
// configuration: whatever this machine's hostname is — and a developer's is
// almost certainly "something.local" — the derived token must be publishable,
// because a node that cannot build a subject announces nothing at all.
func TestNodeTokenDefaultIsAlwaysUsable(t *testing.T) {
	t.Parallel()

	got, err := NodeToken("")
	if err != nil {
		t.Fatalf("NodeToken(\"\"): %v", err)
	}
	if got == "" {
		t.Fatal("NodeToken(\"\") returned an empty token")
	}
	if verr := bus.ValidateToken("node id", got); verr != nil {
		t.Errorf("derived token %q is not a valid subject token: %v", got, verr)
	}
}

func TestSanitiseToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "already a token", in: "media-1", want: "media-1"},
		{name: "dots become dashes", in: "media-1.local", want: "media-1-local"},
		{name: "wildcards become dashes", in: "media.*.>", want: "media----"},
		{name: "unicode is replaced byte by byte", in: "médi", want: "m--di"},
		{
			name: "oversized input is truncated to the bus limit",
			in:   strings.Repeat("h", maxNodeTokenLen+10),
			want: strings.Repeat("h", maxNodeTokenLen),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := sanitiseToken(tc.in)
			if got != tc.want {
				t.Fatalf("sanitiseToken(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if verr := bus.ValidateToken("node id", got); verr != nil {
				t.Errorf("sanitised token %q is still invalid: %v", got, verr)
			}
		})
	}
}
