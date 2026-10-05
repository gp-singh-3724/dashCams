package handler

import (
	"net/netip"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func TestVersionNumber(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   message.Version
		want int
	}{
		{name: "2013", in: message.V2013, want: 2013},
		{name: "2019", in: message.V2019, want: 2019},
		{name: "unspecified", in: message.VersionUnspecified, want: 0},
		{name: "out of range", in: message.Version(200), want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := versionNumber(tc.in); got != tc.want {
				t.Errorf("versionNumber(%v) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

// TestCaptureKey covers the order identity arrives in. Getting this wrong
// scatters one device's frames across several rings, which is indistinguishable
// from capture not working.
func TestCaptureKey(t *testing.T) {
	t.Parallel()

	const imei = "861234567890123"

	tests := []struct {
		name  string
		setup func(s *session.Session)
		hdr   *header.Header
		want  string
	}{
		{
			name:  "authenticated identity wins",
			setup: func(s *session.Session) { s.MarkAuthenticated(canonical.DeviceID(imei)) },
			hdr:   &header.Header{Version: message.V2019, TerminalID: "00000999999999999999"},
			want:  imei,
		},
		{
			name: "header identity before authentication",
			hdr:  &header.Header{Version: message.V2019, TerminalID: "00000" + imei},
			want: imei,
		},
		{
			name: "2013 header identity is narrower than an imei but still a key",
			hdr:  &header.Header{Version: message.V2013, TerminalID: "000861234567"},
			want: "861234567",
		},
		{
			name:  "claimed identity when there is no header",
			setup: func(s *session.Session) { s.SetClaimedID("00000" + imei) },
			want:  imei,
		},
		{
			name: "session scoped when nothing identifies the connection",
			want: "session:s1",
		},
		{
			name: "an all-zero header identifies nothing",
			hdr:  &header.Header{Version: message.V2019, TerminalID: "00000000000000000000"},
			want: "session:s1",
		},
	}

	h := New(Config{}, session.NewRegistry())
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := session.New("s1", netip.AddrPort{}, time.Time{}, session.Config{})
			if tc.setup != nil {
				tc.setup(s)
			}
			if got := h.captureKey(s, tc.hdr); got != tc.want {
				t.Errorf("captureKey = %q, want %q", got, tc.want)
			}
		})
	}
}
