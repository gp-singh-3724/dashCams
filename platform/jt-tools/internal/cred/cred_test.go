package cred

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// SharedKeyVectors are the terminal identifiers whose normalisation both this
// package and the gateway's store.CredentialKey must agree on.
//
// The same table is asserted in jt-gateway/internal/store. The two
// implementations cannot import each other across the internal boundary, so
// the vectors are the contract between them. Getting this wrong files a
// credential under a key the gateway will never look up, which is a device
// that can never authenticate again and no error anywhere.
var SharedKeyVectors = []struct {
	Name     string
	Terminal string
	Want     string
}{
	{"a 15-digit imei is itself", "860123456789012", "860123456789012"},
	{"2013 BCD[6] is twelve digits, left-padded", "012345678901", "000012345678901"},
	{"2019 BCD[10] is twenty digits, the imei right-aligned", "00000860123456789012", "860123456789012"},
	{"separators are not digits", "86-0123 4567/89012", "860123456789012"},
	{"a short id pads", "7", "000000000000007"},
	{"a long id keeps its rightmost fifteen", "99999860123456789012345", "123456789012345"},
}

func TestKeyMatchesTheGateway(t *testing.T) {
	for _, tc := range SharedKeyVectors {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := Key(tc.Terminal)
			if err != nil {
				t.Fatalf("Key(%q): %v", tc.Terminal, err)
			}
			if got != tc.Want {
				t.Errorf("Key(%q) = %q, want %q", tc.Terminal, got, tc.Want)
			}
		})
	}
	if _, err := Key("no digits here"); !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("Key with no digits = %v, want ErrInvalidRecord", err)
	}
}

// sampleRecords returns two credentials shaped like the real ones.
func sampleRecords() []Record {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	return []Record{
		{IMEI: "860123456789012", TenantID: "default", AuthCode: "AUTH-1", IssuedAt: at, IssuedBy: "gateway"},
		{IMEI: "860123456789013", TenantID: "default", AuthCode: "AUTH-2", IssuedAt: at, IssuedBy: "gateway", Rotations: 2},
	}
}

func TestRecordsRoundTrip(t *testing.T) {
	want := sampleRecords()
	// An auth code is an opaque vendor string. These are the characters that
	// make CSV a bad choice and JSON a safe one; a credential mangled in
	// transit is indistinguishable from a correct one until a vehicle fails to
	// authenticate months later.
	want[0].AuthCode = `co,mma "quote" \back\ 中文` + "\ttab"

	var buf bytes.Buffer
	if err := WriteRecords(&buf, want); err != nil {
		t.Fatalf("WriteRecords: %v", err)
	}
	if lines := strings.Count(buf.String(), "\n"); lines != len(want) {
		t.Errorf("wrote %d lines for %d records", lines, len(want))
	}

	got, err := ReadRecords(&buf)
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("read %d records, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].IMEI != want[i].IMEI || got[i].AuthCode != want[i].AuthCode ||
			got[i].TenantID != want[i].TenantID || got[i].Rotations != want[i].Rotations ||
			!got[i].IssuedAt.Equal(want[i].IssuedAt) {
			t.Errorf("record %d round-tripped as %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestReadRecordsNormalisesKeys(t *testing.T) {
	// A file written by hand from a vendor's twenty-digit 2019 terminal ids
	// must import onto the keys the gateway looks up.
	const line = `{"imei":"00000860123456789012","tenant_id":"default","auth_code":"A",` +
		`"issued_at":"2026-03-01T12:00:00Z","issued_by":"gateway","rotations":0}`
	got, err := ReadRecords(strings.NewReader(line))
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if got[0].IMEI != "860123456789012" {
		t.Errorf("imei = %q, want the normalised fifteen-digit key", got[0].IMEI)
	}
}

func TestReadRecordsRejectsBadInput(t *testing.T) {
	const good = `{"imei":"860123456789012","tenant_id":"default","auth_code":"A",` +
		`"issued_at":"2026-03-01T12:00:00Z","issued_by":"gateway"}`

	tests := []struct {
		name  string
		input string
		want  error
	}{
		{"a duplicate device", good + "\n" + good + "\n", ErrDuplicate},
		{
			"an empty auth code",
			`{"imei":"860123456789012","tenant_id":"default","auth_code":"",` +
				`"issued_at":"2026-03-01T12:00:00Z"}`,
			ErrInvalidRecord,
		},
		{
			"no tenant",
			`{"imei":"860123456789012","auth_code":"A","issued_at":"2026-03-01T12:00:00Z"}`,
			ErrInvalidRecord,
		},
		{
			"no issue time",
			`{"imei":"860123456789012","tenant_id":"default","auth_code":"A"}`,
			ErrInvalidRecord,
		},
		{"an imei with no digits", `{"imei":"none","tenant_id":"t","auth_code":"A"}`, ErrInvalidRecord},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadRecords(strings.NewReader(tc.input)); !errors.Is(err, tc.want) {
				t.Errorf("ReadRecords = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReadRecordsSkipsBlankLines(t *testing.T) {
	const good = `{"imei":"860123456789012","tenant_id":"default","auth_code":"A",` +
		`"issued_at":"2026-03-01T12:00:00Z","issued_by":"gateway"}`
	got, err := ReadRecords(strings.NewReader("\n" + good + "\n\n"))
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("read %d records, want 1", len(got))
	}
}

func TestCreateExportFileIsPrivateAndRefusesToOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "creds.jsonl")

	f, err := CreateExportFile(path, false)
	if err != nil {
		t.Fatalf("CreateExportFile: %v", err)
	}
	if werr := WriteRecords(f, sampleRecords()); werr != nil {
		t.Fatalf("WriteRecords: %v", werr)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	// The usual way a secret leaks is not that somebody read it deliberately
	// but that it sat in a shared directory at 0644 until a backup picked it
	// up.
	if perm := info.Mode().Perm(); perm != ExportFileMode {
		t.Errorf("export file is mode %v, want %v", perm, ExportFileMode)
	}

	// The file it would replace is very likely the previous export, and
	// overwriting a known-good credential dump with a wrong-database one is
	// the worst mistake this tool can cause.
	if _, err = CreateExportFile(path, false); !errors.Is(err, ErrFileExists) {
		t.Errorf("second CreateExportFile = %v, want ErrFileExists", err)
	}
	f2, err := CreateExportFile(path, true)
	if err != nil {
		t.Fatalf("CreateExportFile with force: %v", err)
	}
	if cerr := f2.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
}

func TestOpenImportFileReportsPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "creds.jsonl")
	// Deliberately world-readable: the point of the test is that the tool
	// notices and says so.
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	f, perm, err := OpenImportFile(path)
	if err != nil {
		t.Fatalf("OpenImportFile: %v", err)
	}
	defer func() { _ = f.Close() }()
	if perm&0o077 == 0 {
		t.Errorf("perm = %v, want the group and world bits reported", perm)
	}
	if _, _, err = OpenImportFile(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("OpenImportFile on a missing file = %v", err)
	}
}

func TestWriteRecordsRejectsAnInvalidRecord(t *testing.T) {
	var buf bytes.Buffer
	err := WriteRecords(&buf, []Record{{IMEI: "short", TenantID: "t", AuthCode: "A", IssuedAt: time.Now()}})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("WriteRecords = %v, want ErrInvalidRecord", err)
	}
}

func TestCreateExportFileReportsAnUnusablePath(t *testing.T) {
	// A directory that does not exist, so the failure happens before any
	// credential is read out of the database.
	if _, err := CreateExportFile(filepath.Join(t.TempDir(), "absent", "creds.jsonl"), false); err == nil {
		t.Error("CreateExportFile accepted an unusable path")
	}
	if _, err := CreateExportFile(filepath.Join(t.TempDir(), "absent", "creds.jsonl"), true); err == nil {
		t.Error("CreateExportFile with -force accepted an unusable path")
	}
}

// errWriter fails every write, standing in for a full disk.
type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestWriteRecordsPropagatesAWriteFailure(t *testing.T) {
	// An export that silently lost its tail is worse than no export: it looks
	// like a complete DR artefact and restores part of a fleet.
	if err := WriteRecords(errWriter{}, sampleRecords()); err == nil {
		t.Error("WriteRecords hid a failing writer")
	}
}

func TestAllDigits(t *testing.T) {
	// The empty string is not "all digits": Validate rejects a zero-length
	// IMEI on length first, but nothing should depend on that ordering.
	for _, tc := range []struct {
		in   string
		want bool
	}{{"", false}, {"0", true}, {"860123456789012", true}, {"86012345678901x", false}, {" 1", false}} {
		if got := allDigits(tc.in); got != tc.want {
			t.Errorf("allDigits(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
