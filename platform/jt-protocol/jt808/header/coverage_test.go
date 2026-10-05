package header_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

func TestEncryptionString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		enc  header.Encryption
		want string
	}{
		{enc: header.EncryptionNone, want: "none"},
		{enc: header.EncryptionRSA, want: "rsa"},
	}
	for _, tt := range tests {
		if got := tt.enc.String(); got != tt.want {
			t.Errorf("Encryption(%d).String() = %q, want %q", tt.enc, got, tt.want)
		}
	}
	// An undefined value must render diagnosably rather than as an empty
	// string; the packet inspector shows this verbatim.
	if got := header.Encryption(6).String(); got == "" {
		t.Error("undefined Encryption rendered empty")
	}
}

// TestAppendTo covers the swallow-on-error variant, whose contract is that an
// invalid header appends nothing rather than writing a partial one. A partial
// header on the wire would desynchronise the peer's parser.
func TestAppendTo(t *testing.T) {
	t.Parallel()

	t.Run("valid_appends", func(t *testing.T) {
		t.Parallel()
		raw := build2019(t, 0x0200, testIMEI, 42, 0)
		h, n, err := header.Parse(raw, profile.Dialect2019)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		prefix := []byte{0xAA, 0xBB}
		out := h.AppendTo(prefix, profile.Dialect2019)
		if !bytes.Equal(out[:2], prefix) {
			t.Errorf("prefix clobbered: % X", out[:2])
		}
		if !bytes.Equal(out[2:], raw[:n]) {
			t.Errorf("appended % X, want % X", out[2:], raw[:n])
		}
	})

	t.Run("invalid_appends_nothing", func(t *testing.T) {
		t.Parallel()
		bad := header.Header{Props: header.Properties{BodyLen: header.MaxBodyLen + 1}}
		prefix := []byte{0xAA}
		out := bad.AppendTo(prefix, profile.Dialect2019)
		if !bytes.Equal(out, prefix) {
			t.Errorf("AppendTo on invalid header returned % X, want % X", out, prefix)
		}
	})
}

func TestWriteErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		h       header.Header
		dialect profile.Dialect
		wantErr error
	}{
		{
			name:    "terminal_id_too_long_for_2013",
			h:       header.Header{TerminalID: strings.Repeat("9", 20)},
			dialect: profile.Dialect2013,
			wantErr: header.ErrTerminalID,
		},
		{
			name:    "unknown_dialect",
			h:       header.Header{TerminalID: "000000000000"},
			dialect: profile.Dialect("weird"),
			wantErr: header.ErrUnknownDialect,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, err := tt.h.Write([]byte{0x01}, tt.dialect)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Write err = %v, want %v", err, tt.wantErr)
			}
			if !bytes.Equal(out, []byte{0x01}) {
				t.Errorf("dst mutated on error: % X", out)
			}
		})
	}
}

func TestSubpackageEncodeRoundTrip(t *testing.T) {
	t.Parallel()

	h := header.Header{
		MsgID: 0x0200,
		Props: header.Properties{
			BodyLen:     4,
			Subpackage:  true,
			VersionFlag: true,
		},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      "00000" + testIMEI,
		SerialNo:        9,
		PackageTotal:    3,
		PackageIndex:    2,
	}

	out, err := h.Write(nil, profile.Dialect2019)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := h.Len(profile.Dialect2019); got != len(out) {
		t.Errorf("Len = %d, encoded %d bytes", got, len(out))
	}

	back, n, err := header.Parse(append(out, make([]byte, 4)...), profile.Dialect2019)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n != len(out) {
		t.Errorf("consumed %d, want %d", n, len(out))
	}
	pkg, ok := back.Package()
	if !ok || pkg.Total != 3 || pkg.Index != 2 {
		t.Errorf("Package = %+v, %v", pkg, ok)
	}
}

func TestPackageAbsent(t *testing.T) {
	t.Parallel()

	h := header.Header{Props: header.Properties{Subpackage: false}}
	if pkg, ok := h.Package(); ok {
		t.Errorf("Package() = %+v, true; want absent", pkg)
	}
}

func TestLenUnresolvedAuto(t *testing.T) {
	t.Parallel()

	// A header built by hand and never parsed has no resolved Version, so the
	// width follows the version flag — matching what Write would emit, which
	// is what keeps Len usable for buffer sizing.
	if got := (header.Header{}).Len(profile.DialectAuto); got != 12 {
		t.Errorf("Len(auto, flag clear) = %d, want 12 (2013 layout)", got)
	}
	flagged := header.Header{Props: header.Properties{VersionFlag: true}}
	if got := flagged.Len(profile.DialectAuto); got != 17 {
		t.Errorf("Len(auto, flag set) = %d, want 17 (2019 layout)", got)
	}
	// Only a dialect that names no edition leaves nothing to measure.
	if got := (header.Header{}).Len(profile.Dialect("bogus")); got != 0 {
		t.Errorf("Len(unknown dialect) = %d, want 0", got)
	}
}

func TestLenFollowsHeaderVersionUnderAuto(t *testing.T) {
	t.Parallel()

	h2019 := header.Header{Version: message.V2019}
	if got := h2019.Len(profile.DialectAuto); got != 17 {
		t.Errorf("Len(auto, resolved 2019) = %d, want 17", got)
	}
	h2013 := header.Header{Version: message.V2013}
	if got := h2013.Len(profile.DialectAuto); got != 12 {
		t.Errorf("Len(auto, resolved 2013) = %d, want 12", got)
	}
}

func TestIMEIRejectsNonIMEIPadding(t *testing.T) {
	t.Parallel()

	// A twenty-digit field whose leading five digits are not zeros is not an
	// IMEI-bearing identifier, however well-formed it otherwise looks.
	h := header.Header{Version: message.V2019, TerminalID: "12345861234567890123"}
	if imei, ok := h.IMEI(); ok {
		t.Errorf("IMEI() = %q, true; want false for non-zero padding", imei)
	}
}

func TestDetectionFindingOnAgreement(t *testing.T) {
	t.Parallel()

	raw := build2019(t, 0x0200, testIMEI, 1, 8)
	_, d, _, err := header.ParseDetect(raw, profile.DialectAuto)
	if err != nil {
		t.Fatalf("ParseDetect: %v", err)
	}
	if d.Deviation() {
		t.Fatal("clean frame reported a deviation")
	}
	// With nothing anomalous there is no finding to file.
	if d.FindingKey() != "" || d.FindingDetail() != "" {
		t.Errorf("agreement produced a finding: %q / %q", d.FindingKey(), d.FindingDetail())
	}
}

func TestParseDetectForcedDialectSkipsCrossCheck(t *testing.T) {
	t.Parallel()

	raw := build2019(t, 0x0200, testIMEI, 1, 8)
	_, d, _, err := header.ParseDetect(raw, profile.Dialect2019)
	if err != nil {
		t.Fatalf("ParseDetect: %v", err)
	}
	if d.CrossChecked {
		t.Error("cross-check ran under a forced dialect")
	}
	if d.Resolved != profile.Dialect2019 {
		t.Errorf("Resolved = %v, want 2019", d.Resolved)
	}
}

func TestParseUnknownDialect(t *testing.T) {
	t.Parallel()

	raw := build2019(t, 0x0200, testIMEI, 1, 8)
	if _, _, err := header.Parse(raw, profile.Dialect("bogus")); !errors.Is(err, header.ErrUnknownDialect) {
		t.Errorf("err = %v, want ErrUnknownDialect", err)
	}
}

func TestParseBodyLengthMismatchForced(t *testing.T) {
	t.Parallel()

	// Under a forced dialect a body-length disagreement is reported rather
	// than silently tolerated: it means the device is not speaking the
	// edition the profile claims.
	raw := build2019(t, 0x0200, testIMEI, 1, 8)
	short := raw[:len(raw)-2]
	if _, _, err := header.Parse(short, profile.Dialect2019); !errors.Is(err, header.ErrBodyLengthMismatch) {
		t.Errorf("err = %v, want ErrBodyLengthMismatch", err)
	}
}

func TestTerminalIDNonDigitRejected(t *testing.T) {
	t.Parallel()

	h := header.Header{
		Version:    message.V2019,
		TerminalID: "0000086123456789012A",
	}
	if _, err := h.Write(nil, profile.Dialect2019); !errors.Is(err, header.ErrTerminalID) {
		t.Errorf("Write err = %v, want ErrTerminalID", err)
	}
}
