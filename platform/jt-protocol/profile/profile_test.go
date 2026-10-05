package profile_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// profileDir is the shipped profile corpus, relative to this package.
const profileDir = "../../testdata/profiles"

// dirSource resolves extends references against the shipped corpus.
type dirSource struct{ root string }

func (d dirSource) Open(name string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(d.root, name+".v1.yaml"))
}

func loadFile(t *testing.T, rel string) profile.Profile {
	t.Helper()
	f, err := os.Open(filepath.Join(profileDir, rel))
	if err != nil {
		t.Fatalf("open %s: %v", rel, err)
	}
	defer func() { _ = f.Close() }()

	p, err := profile.Load(f)
	if err != nil {
		t.Fatalf("load %s: %v", rel, err)
	}
	return p
}

// TestShippedProfilesCompile is the golden test for the corpus: every profile
// that ships must load, validate and compile. It is what stops a profile edit
// from reaching a device untested.
func TestShippedProfilesCompile(t *testing.T) {
	t.Parallel()

	var files []string
	err := filepath.Walk(profileDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".yaml") {
			rel, relErr := filepath.Rel(profileDir, path)
			if relErr != nil {
				return relErr
			}
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no profiles found; the corpus must not be empty")
	}

	src := dirSource{root: profileDir}
	for _, rel := range files {
		t.Run(rel, func(t *testing.T) {
			t.Parallel()
			f, oerr := os.Open(filepath.Join(profileDir, rel))
			if oerr != nil {
				t.Fatalf("open: %v", oerr)
			}
			defer func() { _ = f.Close() }()

			c, cerr := profile.LoadAndCompile(f, src)
			if cerr != nil {
				t.Fatalf("compile: %v", cerr)
			}
			if c.ID == "" {
				t.Error("compiled profile has no id")
			}
			if c.Timezone == nil {
				t.Error("compiled profile has no timezone")
			}
		})
	}
}

// TestVendorProfilesDeclareTheirOwnTimezone is the regression test for the
// shipped fleet decoding Indian timestamps at Beijing time.
//
// Every one of these devices runs in India. None of the three vendor profiles
// used to declare a transport block at all, so all three inherited the
// baseline's Asia/Shanghai and shifted every trip and every alarm 2h30m early
// — early enough to be wrong, close enough to look right. The zone has to be
// stated in the vendor document itself, because that is the only document that
// describes a real fleet.
func TestVendorProfilesDeclareTheirOwnTimezone(t *testing.T) {
	t.Parallel()

	const wantZone = "Asia/Kolkata"
	src := dirSource{root: profileDir}

	for _, rel := range []string{
		"vendor/front.v1.yaml",
		"vendor/front-rear.v1.yaml",
		"vendor/front-cabin.v1.yaml",
	} {
		t.Run(rel, func(t *testing.T) {
			t.Parallel()

			// The authored document, before inheritance: the zone must be
			// stated here rather than acquired from an ancestor.
			p := loadFile(t, rel)
			if p.Transport.Timezone != wantZone {
				t.Errorf("authored bcdTimezone = %q, want %q stated explicitly (not inherited)",
					p.Transport.Timezone, wantZone)
			}

			f, err := os.Open(filepath.Join(profileDir, rel))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer func() { _ = f.Close() }()

			c, err := profile.LoadAndCompile(f, src)
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			if c.Timezone.String() != wantZone {
				t.Errorf("compiled timezone = %q, want %q", c.Timezone, wantZone)
			}
		})
	}
}

// TestPublishedProfileMustStateATimezone pins the rule that makes the fix
// above impossible to undo by omission: a profile a real device binds to has
// to state its own zone, and cannot fall back on an ancestor's.
func TestPublishedProfileMustStateATimezone(t *testing.T) {
	t.Parallel()

	p := loadFile(t, "vendor/front.v1.yaml")
	p.Transport.Timezone = ""
	p.Status = profile.StatusPublished

	_, err := profile.Compile(p)
	if err == nil {
		t.Fatal("a published profile with no bcdTimezone compiled")
	}
	if !strings.Contains(err.Error(), "bcdTimezone") {
		t.Errorf("err = %v, want it to name bcdTimezone", err)
	}
}

func TestBaselineContent(t *testing.T) {
	t.Parallel()

	p := loadFile(t, "baseline/jt808-2019.v1.yaml")
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	if c.Transport.TerminalIDWidth != 10 {
		t.Errorf("terminalIdWidth = %d, want 10 (a 15-digit IMEI needs BCD[10])", c.Transport.TerminalIDWidth)
	}
	if c.Transport.Strings != profile.EncodingGBK {
		t.Errorf("strings = %q, want gbk (JT/T 808 specifies GBK)", c.Transport.Strings)
	}
	if c.Media.TerminalIDWidth != profile.MediaIDWidthProbe {
		t.Errorf("media.terminalIdWidth = %q, want probe (the width is genuinely unresolved)", c.Media.TerminalIDWidth)
	}
	if c.Transport.MaxBodyLen != 1023 {
		t.Errorf("maxBodyLen = %d, want 1023 (the ten-bit field maximum)", c.Transport.MaxBodyLen)
	}
	if c.Media.MaxBodyBytes != 950 {
		t.Errorf("media.maxBodyBytes = %d, want 950", c.Media.MaxBodyBytes)
	}

	// Named enums must have resolved through TextUnmarshaler, not silently
	// defaulted to zero.
	b, ok := c.AlarmForBit(0)
	if !ok || b.Code != canonical.AlarmKindSOS || b.Severity != canonical.SeverityCritical {
		t.Errorf("alarm bit 0 = %+v, %v; want sos/critical", b, ok)
	}
	if b, ok = c.AlarmForBit(29); !ok || b.Code != canonical.AlarmKindCollision {
		t.Errorf("alarm bit 29 = %+v, %v; want collision", b, ok)
	}

	if e, eok := c.Extra(0x01); !eok || e.Name != "mileage" || e.Scale != 0.1 {
		t.Errorf("extra 0x01 = %+v, %v; want mileage scale 0.1", e, eok)
	}

	if got := c.RepliesFor(0x9205); len(got) != 1 || got[0] != 0x1205 {
		t.Errorf("RepliesFor(0x9205) = %#v, want [0x1205]", got)
	}
	if id, mok := c.MessageIDFor(canonical.CommandKindStartLiveStream); !mok || id != 0x9101 {
		t.Errorf("MessageIDFor(start_live_stream) = %#04x, %v; want 0x9101", id, mok)
	}

	// The baseline encodes the standards, and the standards say nothing about a
	// timezone. It must therefore state none: a value here would be inherited
	// by every vendor profile that forgot to state its own, and a
	// wrongly-converted timestamp is plausible where an unconverted one is
	// obvious. Compiling with no zone means UTC, not a vendor default.
	if p.Transport.Timezone != "" {
		t.Errorf("baseline states bcdTimezone %q; the baseline must supply no vendor default",
			p.Transport.Timezone)
	}
	if c.Timezone != time.UTC {
		t.Errorf("timezone = %q, want UTC for a profile that states none", c.Timezone)
	}
	if c.Capabilities.SnapshotIntervalMin != 5*time.Second {
		t.Errorf("snapshotIntervalMin = %v, want 5s", c.Capabilities.SnapshotIntervalMin)
	}
}

// TestBaselineGapReport pins the baseline's whole purpose: it declares no
// vendor bindings, so every SMS command and every unresolved area must appear
// in the gap report.
func TestBaselineGapReport(t *testing.T) {
	t.Parallel()

	p := loadFile(t, "baseline/jt808-2019.v1.yaml")
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	gaps := c.GapReport()
	byCommand := make(map[canonical.CommandKind]profile.Gap)
	areas := make(map[string]bool)
	for _, g := range gaps {
		if g.Area != "" {
			areas[g.Area] = true
			continue
		}
		byCommand[g.Command] = g
	}

	// Commands the standard carries over the data link are not gaps.
	for _, k := range []canonical.CommandKind{
		canonical.CommandKindReboot,
		canonical.CommandKindSetResolution,
		canonical.CommandKindCaptureSnapshot,
	} {
		if _, bad := byCommand[k]; bad {
			t.Errorf("%s reported as a gap despite a standard data-link binding", k)
		}
	}

	// Commands with no standard binding at all must be reported, with the
	// author's reason carried through.
	for _, k := range []canonical.CommandKind{
		canonical.CommandKindWake,
		canonical.CommandKindFormatStorage,
		canonical.CommandKindSetCabinPrivacy,
		canonical.CommandKindQueryDMSStatus,
	} {
		g, found := byCommand[k]
		if !found {
			t.Errorf("%s is unbound but absent from the gap report", k)
			continue
		}
		if g.Reason == "" {
			t.Errorf("gap for %s carries no reason", k)
		}
	}

	if !areas["media.terminalIdWidth"] {
		t.Error("the unresolved media terminal-id width is not reported as a gap")
	}
	if !areas["transport.headerDialect"] {
		t.Error("auto header dialect is not reported as a gap")
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	// An unrecognised key is a typo, not a future feature. Silently ignoring
	// it would let a misspelled binding look configured while doing nothing.
	_, err := profile.Load(strings.NewReader("id: x\nnosuchfield: 1\n"))
	if !errors.Is(err, profile.ErrMalformedDocument) {
		t.Errorf("err = %v, want ErrMalformedDocument", err)
	}
}

func TestLoadRejectsUnknownSchema(t *testing.T) {
	t.Parallel()

	_, err := profile.Load(strings.NewReader("apiVersion: other/v9\nid: x\n"))
	if !errors.Is(err, profile.ErrUnknownSchema) {
		t.Errorf("err = %v, want ErrUnknownSchema", err)
	}
}

func TestUnknownEnumNameRejected(t *testing.T) {
	t.Parallel()

	// A profile naming an alarm that does not exist must fail at load, not
	// quietly bind to the zero value and never fire.
	_, err := profile.Load(strings.NewReader(
		"id: x\nalarms:\n  statusWord:\n    0: {code: no_such_alarm, severity: critical}\n"))
	if err == nil {
		t.Fatal("unknown alarm name accepted")
	}
	if !strings.Contains(err.Error(), "no_such_alarm") {
		t.Errorf("err = %v, want it to name the offending value", err)
	}
}

func TestValidationCollectsAllErrors(t *testing.T) {
	t.Parallel()

	// Deliberately broken on several axes at once: a profile author wants the
	// whole list, not one problem per run.
	p := profile.Profile{
		ID:     "broken",
		Status: profile.StatusPublished,
		// no version, no variant, no timezone
		Transport: profile.Transport{
			HeaderDialect: "nonsense",
			Strings:       "ebcdic",
			MaxBodyLen:    5000,
		},
		Media:        profile.Media{MaxBodyBytes: 4096},
		Capabilities: profile.Capabilities{Channels: 3},
	}

	_, err := profile.Compile(p)
	if !errors.Is(err, profile.ErrInvalidProfile) {
		t.Fatalf("err = %v, want ErrInvalidProfile", err)
	}

	msg := err.Error()
	for _, want := range []string{
		"version",
		"variant",
		"headerDialect",
		"strings",
		"maxBodyLen",
		"maxBodyBytes",
		"bcdTimezone",
		"capabilities.channels",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("joined error omits %q:\n%s", want, msg)
		}
	}

	// All eleven SMS commands are unaccounted for and must each be named.
	for _, k := range profile.SMSCommandSet() {
		if !strings.Contains(msg, k.String()) {
			t.Errorf("joined error omits unbound command %q", k)
		}
	}
}

func TestUnauthenticatedSMSIsRejected(t *testing.T) {
	t.Parallel()

	p := loadFile(t, "baseline/jt808-2019.v1.yaml")
	p.SMS.Provider = "smpp"
	p.SMS.Syntax.RequiresPassword = false

	_, err := profile.Compile(p)
	if err == nil {
		t.Fatal("an unauthenticated SMS channel was accepted")
	}
	if !strings.Contains(err.Error(), "requiresPassword") {
		t.Errorf("err = %v, want it to flag requiresPassword", err)
	}
}
