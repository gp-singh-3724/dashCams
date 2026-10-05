package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-tools/internal/cred"
)

// runCLI invokes the command and returns its exit status and streams.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsage(t *testing.T) {
	code, _, stderr := runCLI(t)
	if code != exitUsage {
		t.Errorf("no arguments = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr, "jtcred") {
		t.Errorf("no usage on stderr: %q", stderr)
	}

	if code, stdout, _ := runCLI(t, cmdHelp); code != exitOK || !strings.Contains(stdout, cmdExport) {
		t.Errorf("help = %d, stdout %q", code, stdout)
	}
	if code, _, _ := runCLI(t, "nonsense"); code != exitUsage {
		t.Errorf("unknown command = %d, want %d", code, exitUsage)
	}
}

// TestExportRefusesWithoutAcknowledgement is the important one in this file.
//
// Every guard here fires before the tool connects to a database, so a mistyped
// invocation cannot produce a file full of credentials as a side effect of
// finding out it was mistyped.
func TestExportRefusesWithoutAcknowledgement(t *testing.T) {
	out := filepath.Join(t.TempDir(), "creds.jsonl")

	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			"no acknowledgement flag",
			[]string{cmdExport, "-dsn", "postgres://nowhere", "-out", out},
			revealFlag,
		},
		{
			"no output path",
			[]string{cmdExport, "-dsn", "postgres://nowhere", "-" + revealFlag},
			"-out is required",
		},
		{
			"no dsn",
			[]string{cmdExport, "-out", out, "-" + revealFlag},
			"-dsn or -dsn-env is required",
		},
		{
			"both dsn forms",
			[]string{cmdExport, "-dsn", "x", "-dsn-env", "Y", "-out", out, "-" + revealFlag},
			"not both",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCLI(t, tc.args...)
			if code != exitUsage {
				t.Errorf("exit = %d, want %d", code, exitUsage)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", stderr, tc.want)
			}
			if _, err := os.Stat(out); err == nil {
				t.Error("a refused export still created the output file")
			}
		})
	}
}

func TestShowAndRevokeGuards(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			"show without the acknowledgement",
			[]string{cmdShow, "-dsn", "x", "-imei", "860123456789012"},
			revealFlag,
		},
		{
			"show without an imei",
			[]string{cmdShow, "-dsn", "x", "-" + revealFlag},
			"-imei is required",
		},
		{
			"revoke without a reason",
			[]string{cmdRevoke, "-dsn", "x", "-imei", "860123456789012"},
			"-reason is required",
		},
		{
			"revoke without an imei",
			[]string{cmdRevoke, "-dsn", "x", "-reason", "unit replaced"},
			"-imei is required",
		},
		{"import without a file", []string{cmdImport, "-dsn", "x"}, "-in is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCLI(t, tc.args...)
			if code != exitUsage {
				t.Errorf("exit = %d, want %d", code, exitUsage)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", stderr, tc.want)
			}
		})
	}
}

func TestDSNFromEnvironment(t *testing.T) {
	// A DSN on the command line is a password in the process list, so the
	// environment form has to work.
	t.Setenv("JTCRED_TEST_DSN", "postgres://127.0.0.1:1/none?connect_timeout=1")
	code, _, stderr := runCLI(t, cmdShow,
		"-dsn-env", "JTCRED_TEST_DSN", "-imei", "860123456789012", "-"+revealFlag)
	// It gets past every usage check and fails on the connection, which is
	// exactly how far this test can go without a database.
	if code != exitFailed {
		t.Errorf("exit = %d, want %d (a connection failure, not a usage error): %s", code, exitFailed, stderr)
	}
	if !strings.Contains(stderr, "show:") {
		t.Errorf("stderr = %q, want the failure attributed to the subcommand", stderr)
	}
}

func TestImportRejectsAMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(path, []byte("not json\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	code, _, stderr := runCLI(t, cmdImport, "-dsn", "postgres://nowhere", "-in", path)
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	// The file is parsed before the database is touched, so a bad file fails
	// without opening a transaction against a fleet's credentials.
	if !strings.Contains(stderr, "line 1") {
		t.Errorf("stderr = %q, want the failing line number", stderr)
	}
}

func TestDefaultActorIsNeverEmpty(t *testing.T) {
	// A blank actor in the audit log would be worse than an unverified one.
	if got := defaultActor(); got == "" || !strings.Contains(got, "@") {
		t.Errorf("defaultActor = %q", got)
	}
}

// --------------------------------------------------------------------------
// The subcommands, driven against a stub store.
//
// Everything asserted below is a property an operator depends on and a
// database cannot demonstrate: the mode of the file the export leaves behind,
// the warning printed after it, the refusal to replace a live credential, and
// the exit status each path produces.
// --------------------------------------------------------------------------

// stubStore is a credentialStore that records what it was asked to do.
type stubStore struct {
	records  []cred.Record
	result   cred.ImportResult
	code     string
	exported bool
	imported *cred.ImportOptions
	revoked  string
	reason   string
	closed   bool
	failWith error
	auditErr error
}

func (s *stubStore) Export(context.Context, string) ([]cred.Record, error) {
	if s.failWith != nil {
		return nil, s.failWith
	}
	s.exported = true
	return s.records, nil
}

func (s *stubStore) Import(_ context.Context, records []cred.Record, opt cred.ImportOptions) (cred.ImportResult, error) {
	if s.failWith != nil {
		return cred.ImportResult{}, s.failWith
	}
	s.records = records
	s.imported = &opt
	return s.result, nil
}

func (s *stubStore) Credential(context.Context, string) (string, error) {
	if s.failWith != nil {
		return "", s.failWith
	}
	return s.code, nil
}

func (s *stubStore) Revoke(_ context.Context, terminalID, reason, _ string, _ time.Time) error {
	if s.failWith != nil {
		return s.failWith
	}
	s.revoked, s.reason = terminalID, reason
	return nil
}

func (s *stubStore) RecordExport(context.Context, []string, string, int, time.Time) error {
	return s.auditErr
}

func (s *stubStore) Close() { s.closed = true }

// withStore installs stub as the store every subcommand dials, for one test.
func withStore(t *testing.T, stub *stubStore) {
	t.Helper()
	prev := dialStore
	dialStore = func(context.Context, string) (credentialStore, error) { return stub, nil }
	t.Cleanup(func() { dialStore = prev })
}

// twoRecords is a small credential set with an awkward code in it.
func twoRecords() []cred.Record {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	return []cred.Record{
		{IMEI: "860123456789012", TenantID: "default", AuthCode: `co,mma "quote"`, IssuedAt: at, IssuedBy: "gateway"},
		{IMEI: "860123456789013", TenantID: "acme", AuthCode: "AUTH-2", IssuedAt: at, IssuedBy: "gateway"},
	}
}

func TestExportWritesAPrivateFileAndWarns(t *testing.T) {
	stub := &stubStore{records: twoRecords()}
	withStore(t, stub)
	out := filepath.Join(t.TempDir(), "creds.jsonl")

	code, stdout, stderr := runCLI(t, cmdExport, "-dsn", "x", "-out", out, "-"+revealFlag)
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if !stub.exported || !stub.closed {
		t.Errorf("store was not exported from (%v) or not closed (%v)", stub.exported, stub.closed)
	}
	if !strings.Contains(stdout, "exported 2 credentials for 2 tenant(s)") {
		t.Errorf("stdout = %q", stdout)
	}
	// The warning is the whole reason this file is dangerous to leave lying
	// around, so it must be printed, and printed to stderr where a redirected
	// stdout cannot swallow it.
	if !strings.Contains(stderr, "cleartext") || !strings.Contains(stderr, "delete it") {
		t.Errorf("stderr = %q, want the cleartext warning", stderr)
	}

	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != cred.ExportFileMode {
		t.Errorf("export file is mode %v, want %v", perm, cred.ExportFileMode)
	}

	// The file must be the records, and must survive a round trip through the
	// reader with its awkward code intact.
	f, err := os.Open(out)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()
	got, err := cred.ReadRecords(f)
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(got) != 2 || got[0].AuthCode != `co,mma "quote"` {
		t.Errorf("round trip = %+v", got)
	}
}

func TestExportRefusesToClobberAnExistingFile(t *testing.T) {
	withStore(t, &stubStore{records: twoRecords()})
	out := filepath.Join(t.TempDir(), "creds.jsonl")
	if err := os.WriteFile(out, []byte("previous export\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The file it would replace is very likely the previous export.
	code, _, stderr := runCLI(t, cmdExport, "-dsn", "x", "-out", out, "-"+revealFlag)
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	if !strings.Contains(stderr, "-force") {
		t.Errorf("stderr = %q, want it to name the flag that would allow this", stderr)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(body) != "previous export\n" {
		t.Error("the refused export overwrote the file anyway")
	}

	if code, _, _ = runCLI(t, cmdExport, "-dsn", "x", "-out", out, "-"+revealFlag, "-force"); code != exitOK {
		t.Errorf("-force exit = %d, want %d", code, exitOK)
	}
}

func TestExportOfAnEmptyStoreFails(t *testing.T) {
	withStore(t, &stubStore{})
	out := filepath.Join(t.TempDir(), "creds.jsonl")

	// An empty file would look like a successful DR artefact and would restore
	// nothing, so this has to be loud rather than a zero-length file.
	code, _, stderr := runCLI(t, cmdExport, "-dsn", "x", "-out", out, "-"+revealFlag)
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	if !strings.Contains(stderr, "nothing to export") {
		t.Errorf("stderr = %q", stderr)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("an empty store still produced an export file")
	}
}

func TestExportSurvivesAFailedAuditRow(t *testing.T) {
	stub := &stubStore{records: twoRecords(), auditErr: errors.New("audit chain locked")}
	withStore(t, stub)
	out := filepath.Join(t.TempDir(), "creds.jsonl")

	// The export is on disk and correct. Refusing to report it because the
	// audit row failed would throw away the thing the operator came for.
	code, stdout, stderr := runCLI(t, cmdExport, "-dsn", "x", "-out", out, "-"+revealFlag)
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "exported 2 credentials") {
		t.Errorf("stdout = %q", stdout)
	}
	if !strings.Contains(stderr, "not recorded in the audit log") {
		t.Errorf("stderr = %q, want the audit failure surfaced", stderr)
	}
}

func TestExportPropagatesAStoreFailure(t *testing.T) {
	withStore(t, &stubStore{failWith: errors.New("connection reset")})
	code, _, stderr := runCLI(t, cmdExport,
		"-dsn", "x", "-out", filepath.Join(t.TempDir(), "c.jsonl"), "-"+revealFlag)
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	if !strings.Contains(stderr, "export:") {
		t.Errorf("stderr = %q, want the failure attributed to the subcommand", stderr)
	}
}

// writeExport writes records to a file the import subcommand can read.
func writeExport(t *testing.T, dir string, records []cred.Record, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "in.jsonl")
	var buf bytes.Buffer
	if err := cred.WriteRecords(&buf, records); err != nil {
		t.Fatalf("WriteRecords: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), perm); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestImportRestoresAndReports(t *testing.T) {
	stub := &stubStore{result: cred.ImportResult{Inserted: 2, TenantsCreated: 1}}
	withStore(t, stub)
	path := writeExport(t, t.TempDir(), twoRecords(), 0o600)

	code, stdout, stderr := runCLI(t, cmdImport, "-dsn", "x", "-in", path, "-actor", "alice@runbook")
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if stub.imported != nil && stub.imported.Actor != "alice@runbook" {
		t.Errorf("actor = %q, want the operator's explicit identity", stub.imported.Actor)
	}
	if !strings.Contains(stdout, "restored 2 credentials: 2 new") {
		t.Errorf("stdout = %q", stdout)
	}
	if stub.imported == nil || stub.imported.Overwrite || stub.imported.DryRun {
		t.Errorf("import options = %+v, want a plain restore", stub.imported)
	}
	if stub.imported.Actor == "" || stub.imported.Now.IsZero() {
		t.Errorf("import options = %+v, want an actor and a timestamp", stub.imported)
	}
	if len(stub.records) != 2 || stub.records[0].AuthCode != `co,mma "quote"` {
		t.Errorf("the awkward code did not survive the file: %+v", stub.records)
	}
}

func TestImportWarnsAboutLeftConflicts(t *testing.T) {
	withStore(t, &stubStore{result: cred.ImportResult{Unchanged: 1, Conflicts: 1}})
	path := writeExport(t, t.TempDir(), twoRecords(), 0o600)

	code, stdout, stderr := runCLI(t, cmdImport, "-dsn", "x", "-in", path)
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "1 conflicting (0 overwritten)") {
		t.Errorf("stdout = %q", stdout)
	}
	// A conflict left in place is a device holding one of two codes, and only
	// one of them will authenticate. It must not be something to scroll past.
	if !strings.Contains(stderr, "DIFFERENT credential") || !strings.Contains(stderr, "-overwrite") {
		t.Errorf("stderr = %q, want the conflict called out", stderr)
	}
}

func TestImportWarnsAboutAWorldReadableFile(t *testing.T) {
	withStore(t, &stubStore{result: cred.ImportResult{Inserted: 2}})
	// By the time this runs the file has already been exposed for however long
	// it sat there; the value of saying so is that somebody rotates what needs
	// rotating rather than assuming the restore was the only event.
	path := writeExport(t, t.TempDir(), twoRecords(), 0o644)

	code, _, stderr := runCLI(t, cmdImport, "-dsn", "x", "-in", path)
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "readable by other users") {
		t.Errorf("stderr = %q, want the permission warning", stderr)
	}
}

func TestImportDryRunAndOverwriteReachTheStore(t *testing.T) {
	stub := &stubStore{result: cred.ImportResult{Inserted: 2}}
	withStore(t, stub)
	path := writeExport(t, t.TempDir(), twoRecords(), 0o600)

	code, stdout, _ := runCLI(t, cmdImport, "-dsn", "x", "-in", path, "-dry-run", "-overwrite")
	if code != exitOK {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(stdout, "would restore") {
		t.Errorf("stdout = %q, want the conditional wording for a dry run", stdout)
	}
	if !stub.imported.DryRun || !stub.imported.Overwrite {
		t.Errorf("import options = %+v, want both flags carried through", stub.imported)
	}
}

func TestImportOfAnEmptyFileFails(t *testing.T) {
	withStore(t, &stubStore{})
	path := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(path, []byte("\n\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	code, _, stderr := runCLI(t, cmdImport, "-dsn", "x", "-in", path)
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	if !strings.Contains(stderr, "no credential records") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestImportOfAMissingFileFails(t *testing.T) {
	withStore(t, &stubStore{})
	code, _, stderr := runCLI(t, cmdImport, "-dsn", "x", "-in", filepath.Join(t.TempDir(), "absent"))
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	if !strings.Contains(stderr, "import:") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestShowPrintsTheNormalisedKeyWithTheCode(t *testing.T) {
	withStore(t, &stubStore{code: "THE-CODE"})

	// The key is printed beside the code because it is the thing that actually
	// goes wrong: a credential filed one digit off is a device that can never
	// authenticate, and this is where an operator sees which key was used.
	code, stdout, stderr := runCLI(t, cmdShow,
		"-dsn", "x", "-imei", "00000860123456789012", "-"+revealFlag)
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if stdout != "860123456789012\tTHE-CODE\n" {
		t.Errorf("stdout = %q", stdout)
	}

	if code, _, stderr = runCLI(t, cmdShow, "-dsn", "x", "-imei", "no digits", "-"+revealFlag); code != exitFailed {
		t.Errorf("a terminal id with no digits exited %d: %s", code, stderr)
	}
}

func TestRevokeReportsWhatItDidAndWhatItMeans(t *testing.T) {
	stub := &stubStore{}
	withStore(t, stub)

	code, stdout, stderr := runCLI(t, cmdRevoke,
		"-dsn", "x", "-imei", "00000860123456789012", "-reason", "unit replaced")
	if code != exitOK {
		t.Fatalf("exit = %d: %s", code, stderr)
	}
	if stub.revoked != "00000860123456789012" || stub.reason != "unit replaced" {
		t.Errorf("store saw %q / %q", stub.revoked, stub.reason)
	}
	if !strings.Contains(stdout, "revoked the credential for 860123456789012") {
		t.Errorf("stdout = %q", stdout)
	}
	// The consequence matters as much as the act: if the physical unit was not
	// actually replaced, it still holds the old code and is now stranded.
	if !strings.Contains(stderr, "register again") || !strings.Contains(stderr, "device_credential_history") {
		t.Errorf("stderr = %q, want the consequence spelled out", stderr)
	}
}

func TestRevokePropagatesAStoreFailure(t *testing.T) {
	withStore(t, &stubStore{failWith: errors.New("no such device")})
	code, _, stderr := runCLI(t, cmdRevoke, "-dsn", "x", "-imei", "860123456789012", "-reason", "r")
	if code != exitFailed {
		t.Errorf("exit = %d, want %d", code, exitFailed)
	}
	if !strings.Contains(stderr, "revoke:") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestDistinctTenants(t *testing.T) {
	got := distinctTenants([]cred.Record{
		{TenantID: "zeta"}, {TenantID: "acme"}, {TenantID: "zeta"},
	})
	// Sorted and deduplicated, because it decides how many audit rows an
	// export writes and in what order.
	if len(got) != 2 || got[0] != "acme" || got[1] != "zeta" {
		t.Errorf("distinctTenants = %v", got)
	}
	if n := len(distinctTenants(nil)); n != 0 {
		t.Errorf("distinctTenants(nil) has %d entries", n)
	}
}

func TestBadFlagIsAUsageError(t *testing.T) {
	code, _, _ := runCLI(t, cmdExport, "-nonsense")
	if code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
	// -h on a subcommand is a request for help, not a failure.
	if code, _, _ = runCLI(t, cmdImport, "-h"); code != exitOK {
		t.Errorf("subcommand -h exited %d, want %d", code, exitOK)
	}
}
