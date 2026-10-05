// Command jtcred is the device credential recovery tool.
//
// A JT/T 808 device registers once in its life, writes the authentication code
// the platform issues to flash, and replays it forever. It never registers
// again. Lose device_credential — a bad restore, a wrong DSN, a region rebuild
// that missed one table — and every device in the field is permanently
// unauthenticatable, recoverable only by physically visiting each vehicle.
// This was measured, not assumed: a gateway started against an empty database
// with 3,000 enrolled devices produced 3,000 authentication failures, one per
// device.
//
// jtcred is the path back. It exports the whole credential store to a file and
// restores it into a different database, which is what makes disaster recovery
// into a rebuilt region possible at all. It also exposes revoke, which the
// platform needs because the gateway refuses to re-register a terminal that
// already holds a credential: a genuinely replaced unit cannot register until
// an operator clears the old row.
//
// Usage:
//
//	jtcred export -dsn DSN -out FILE -allow-credential-reveal [-force] [-tenant T]
//	jtcred import -dsn DSN -in FILE [-overwrite] [-dry-run]
//	jtcred show   -dsn DSN -imei ID -allow-credential-reveal
//	jtcred revoke -dsn DSN -imei ID -reason TEXT
//
// The DSN may be given as -dsn-env NAME instead, which is how it should be
// given: a DSN on the command line is a password in the process list and in
// whatever shell history or deployment manifest produced it.
//
// The exported file contains every device's credential in cleartext. There is
// no way to make that safe — the codes cannot be hashed, because JT/T 808
// transmits them in the clear on every reconnect and the ability to read one
// back out is the only way to re-provision a unit whose flash failed. So the
// file is created 0600, an existing one is never replaced without -force, the
// export refuses to run without an explicit acknowledgement flag, and every
// export, import and revoke is written to the platform's hash-chained audit
// log. Delete the file when the restore is done.
//
// Exit status is 0 on success, 1 on an operational failure, and 2 when the
// invocation itself was wrong.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"sort"
	"time"

	"github.com/dashcams/platform/jt-tools/internal/cred"
)

// Exit statuses. They are the tool's contract with whatever runbook or CI job
// invokes it, so they are named.
const (
	// exitOK means the operation completed.
	exitOK = 0
	// exitFailed means the operation was well-formed but did not succeed.
	exitFailed = 1
	// exitUsage means the invocation or the input could not be used at all.
	exitUsage = 2
)

// Subcommand names.
const (
	cmdExport = "export"
	cmdImport = "import"
	cmdShow   = "show"
	cmdRevoke = "revoke"
	cmdHelp   = "help"
)

// revealFlag is the acknowledgement an operator must type before this tool
// will put a credential where a human can read it. It matches the gateway's
// own -allow-credential-reveal, so the vocabulary is the same in both places.
const revealFlag = "allow-credential-reveal"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its arguments and output injected, so the whole command is
// testable. It mirrors cmd/jtdump and cmd/simulator.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	ctx := context.Background()

	var err error
	switch args[0] {
	case cmdExport:
		err = runExport(ctx, args[1:], stdout, stderr)
	case cmdImport:
		err = runImport(ctx, args[1:], stdout, stderr)
	case cmdShow:
		err = runShow(ctx, args[1:], stdout, stderr)
	case cmdRevoke:
		err = runRevoke(ctx, args[1:], stdout, stderr)
	case cmdHelp, "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "jtcred: unknown command %q\n", args[0])
		usage(stderr)
		return exitUsage
	}

	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errUsage):
		fmt.Fprintf(stderr, "jtcred: %v\n", err)
		return exitUsage
	default:
		fmt.Fprintf(stderr, "jtcred: %v\n", err)
		return exitFailed
	}
}

// errUsage marks a failure caused by the invocation rather than by the world.
var errUsage = errors.New("invalid invocation")

// credentialStore is what the subcommands need from the credential store.
//
// It is an interface, and dialStore is a variable, so that the parts of this
// file that matter most can be tested without Postgres: the mode of the file
// the export writes, the warning printed after it, the refusal to overwrite a
// live credential, and the exit status each path produces. Those are the
// properties that make the tool safe to hand an operator, and covering them
// only in a suite that needs a database means covering them only when somebody
// remembers to start one.
type credentialStore interface {
	Export(ctx context.Context, tenant string) ([]cred.Record, error)
	Import(ctx context.Context, records []cred.Record, opt cred.ImportOptions) (cred.ImportResult, error)
	Credential(ctx context.Context, terminalID string) (string, error)
	Revoke(ctx context.Context, terminalID, reason, actor string, now time.Time) error
	RecordExport(ctx context.Context, tenants []string, actor string, count int, now time.Time) error
	Close()
}

// dialStore connects to the credential store. Tests replace it.
var dialStore = func(ctx context.Context, dsn string) (credentialStore, error) {
	return cred.Open(ctx, dsn)
}

func usage(w io.Writer) {
	fmt.Fprint(w, `jtcred — device credential export, restore and revoke

  jtcred export -dsn DSN -out FILE -`+revealFlag+` [-force] [-tenant T]
  jtcred import -dsn DSN -in FILE [-overwrite] [-dry-run]
  jtcred show   -dsn DSN -imei ID -`+revealFlag+`
  jtcred revoke -dsn DSN -imei ID -reason TEXT

Prefer -dsn-env NAME over -dsn: a DSN on the command line is a password in the
process list.

The export file holds every device's authentication code in cleartext. It is
written 0600 and must be deleted when the restore is finished.
`)
}

// commonFlags are the flags every subcommand takes.
type commonFlags struct {
	dsn    *string
	dsnEnv *string
	actor  *string
}

func registerCommon(fs *flag.FlagSet) commonFlags {
	return commonFlags{
		dsn: fs.String("dsn", "", "Postgres DSN"),
		dsnEnv: fs.String("dsn-env", "",
			"read the Postgres DSN from this environment variable instead of -dsn"),
		actor: fs.String("actor", "",
			"operator identity recorded in the audit log; empty uses user@host"),
	}
}

// resolve returns the DSN and the actor to record.
func (c commonFlags) resolve() (dsn, actor string, err error) {
	switch {
	case *c.dsn != "" && *c.dsnEnv != "":
		return "", "", fmt.Errorf("%w: pass -dsn or -dsn-env, not both", errUsage)
	case *c.dsnEnv != "":
		dsn = os.Getenv(*c.dsnEnv)
		if dsn == "" {
			return "", "", fmt.Errorf("%w: %s is empty or unset", errUsage, *c.dsnEnv)
		}
	case *c.dsn != "":
		dsn = *c.dsn
	default:
		return "", "", fmt.Errorf("%w: -dsn or -dsn-env is required", errUsage)
	}
	return dsn, orDefault(*c.actor, defaultActor()), nil
}

// defaultActor identifies who ran the tool.
//
// It is a best-effort label, not an authenticated identity — the audit log
// records what the operator claims, and the tamper-evident chain records that
// the claim was made. A blank actor would be worse than an unverified one.
func defaultActor() string {
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	return name + "@" + host
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// parse runs fs.Parse and normalises flag.ErrHelp into a nil-error exit.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return fmt.Errorf("%w: %s", errUsage, err.Error())
	}
	return nil
}

// --------------------------------------------------------------------------
// export
// --------------------------------------------------------------------------

func runExport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(cmdExport, flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := registerCommon(fs)
	var (
		out    = fs.String("out", "", "write the export here; required")
		tenant = fs.String("tenant", "", "export only this tenant; empty exports all")
		force  = fs.Bool("force", false, "replace -out if it already exists")
		reveal = fs.Bool(revealFlag, false,
			"required: acknowledge that the output file holds every device's authentication code in cleartext")
		noAudit = fs.Bool("no-audit", false,
			"skip the audit-log entry; for exporting from a read-only replica")
	)
	if err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("%w: -out is required; jtcred never writes credentials to stdout", errUsage)
	}
	if !*reveal {
		return fmt.Errorf("%w: pass -%s; this writes every device's credential in the clear",
			errUsage, revealFlag)
	}
	dsn, actor, err := common.resolve()
	if err != nil {
		return err
	}

	store, err := dialStore(ctx, dsn)
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	defer store.Close()

	records, err := store.Export(ctx, *tenant)
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if len(records) == 0 {
		return errors.New("the credential store is empty; there is nothing to export " +
			"(check -dsn and -tenant before assuming the credentials are gone)")
	}

	f, err := cred.CreateExportFile(*out, *force)
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if werr := cred.WriteRecords(f, records); werr != nil {
		_ = f.Close()
		return fmt.Errorf("export: %w", werr)
	}
	// Close is checked: the last records may still be in the kernel's buffer,
	// and an export that silently lost its tail is worse than no export.
	if cerr := f.Close(); cerr != nil {
		return fmt.Errorf("close %s: %w", *out, cerr)
	}

	tenants := distinctTenants(records)
	if !*noAudit {
		if aerr := store.RecordExport(ctx, tenants, actor, len(records), time.Now().UTC()); aerr != nil {
			// The export is on disk and correct. Refusing to report it because
			// the audit row failed would throw away the thing the operator
			// came for.
			fmt.Fprintf(stderr, "jtcred: warning: export written but not recorded in the audit log: %v\n", aerr)
		}
	}

	fmt.Fprintf(stdout, "exported %d credentials for %d tenant(s) to %s (mode %v)\n",
		len(records), len(tenants), *out, cred.ExportFileMode)
	fmt.Fprintf(stderr, "jtcred: WARNING: %s contains %d device authentication codes in cleartext.\n"+
		"jtcred: These codes cannot be rotated remotely. Anyone holding this file can impersonate\n"+
		"jtcred: every device in the fleet. Store it encrypted and delete it when the restore is done.\n",
		*out, len(records))
	return nil
}

// distinctTenants returns the tenants present in records, sorted.
func distinctTenants(records []cred.Record) []string {
	set := map[string]struct{}{}
	for i := range records {
		set[records[i].TenantID] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// --------------------------------------------------------------------------
// import
// --------------------------------------------------------------------------

func runImport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(cmdImport, flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := registerCommon(fs)
	var (
		in        = fs.String("in", "", "read the export from here; required")
		overwrite = fs.Bool("overwrite", false,
			"replace credentials the target database already holds with different codes")
		dryRun = fs.Bool("dry-run", false, "report what would change and write nothing")
	)
	if err := parse(fs, args); err != nil {
		return err
	}
	if *in == "" {
		return fmt.Errorf("%w: -in is required", errUsage)
	}
	dsn, actor, err := common.resolve()
	if err != nil {
		return err
	}

	f, perm, err := cred.OpenImportFile(*in)
	if err != nil {
		return fmt.Errorf("import: %w", err)
	}
	if perm&0o077 != 0 {
		fmt.Fprintf(stderr, "jtcred: warning: %s is mode %v — this credential file has been "+
			"readable by other users\n", *in, perm)
	}
	records, err := cred.ReadRecords(f)
	if cerr := f.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("close %s: %w", *in, cerr)
	}
	if err != nil {
		return fmt.Errorf("import: %w", err)
	}
	if len(records) == 0 {
		return fmt.Errorf("%s holds no credential records", *in)
	}

	store, err := dialStore(ctx, dsn)
	if err != nil {
		return fmt.Errorf("import: %w", err)
	}
	defer store.Close()

	res, err := store.Import(ctx, records, cred.ImportOptions{
		Overwrite: *overwrite,
		DryRun:    *dryRun,
		Actor:     actor,
		Now:       time.Now().UTC(),
	})
	if err != nil {
		return fmt.Errorf("import: %w", err)
	}

	verb := "restored"
	if *dryRun {
		verb = "would restore"
	}
	fmt.Fprintf(stdout, "%s %d credentials: %d new, %d already identical, %d conflicting (%d overwritten), %d tenant(s) created\n",
		verb, len(records), res.Inserted, res.Unchanged, res.Conflicts, res.Overwritten, res.TenantsCreated)

	// A conflict left in place is a device holding one of two codes, and only
	// one of them will authenticate. It is the single thing in this output an
	// operator must not scroll past.
	if res.Conflicts > res.Overwritten {
		fmt.Fprintf(stderr, "jtcred: WARNING: %d device(s) already hold a DIFFERENT credential and were left "+
			"untouched.\njtcred: Each one is a device that will fail to authenticate against whichever code is "+
			"wrong.\njtcred: Re-run with -overwrite only if this file is the newer truth; the replaced codes are\n"+
			"jtcred: archived to device_credential_history either way.\n",
			res.Conflicts-res.Overwritten)
	}
	return nil
}

// --------------------------------------------------------------------------
// show
// --------------------------------------------------------------------------

func runShow(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(cmdShow, flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := registerCommon(fs)
	var (
		imei   = fs.String("imei", "", "terminal identifier; 12, 15 or 20 digits")
		reveal = fs.Bool(revealFlag, false,
			"required: acknowledge that this prints a device's authentication code in the clear")
	)
	if err := parse(fs, args); err != nil {
		return err
	}
	if *imei == "" {
		return fmt.Errorf("%w: -imei is required", errUsage)
	}
	if !*reveal {
		return fmt.Errorf("%w: pass -%s", errUsage, revealFlag)
	}
	dsn, _, err := common.resolve()
	if err != nil {
		return err
	}

	store, err := dialStore(ctx, dsn)
	if err != nil {
		return fmt.Errorf("show: %w", err)
	}
	defer store.Close()

	// The normalised key is printed alongside the code because it is the thing
	// that actually goes wrong: a device filed under a key one digit off is a
	// device that can never authenticate, and this is where an operator sees
	// which key the store used.
	key, err := cred.Key(*imei)
	if err != nil {
		return fmt.Errorf("show: %w", err)
	}
	code, err := store.Credential(ctx, *imei)
	if err != nil {
		return fmt.Errorf("show: %w", err)
	}
	fmt.Fprintf(stdout, "%s\t%s\n", key, code)
	return nil
}

// --------------------------------------------------------------------------
// revoke
// --------------------------------------------------------------------------

func runRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(cmdRevoke, flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := registerCommon(fs)
	var (
		imei   = fs.String("imei", "", "terminal identifier; 12, 15 or 20 digits")
		reason = fs.String("reason", "",
			"why the credential is being revoked; recorded in the audit log and required")
	)
	if err := parse(fs, args); err != nil {
		return err
	}
	if *imei == "" {
		return fmt.Errorf("%w: -imei is required", errUsage)
	}
	if *reason == "" {
		return fmt.Errorf("%w: -reason is required; a revoke with no recorded reason is "+
			"indistinguishable from an accident", errUsage)
	}
	dsn, actor, err := common.resolve()
	if err != nil {
		return err
	}

	store, err := dialStore(ctx, dsn)
	if err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	defer store.Close()

	key, err := cred.Key(*imei)
	if err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	if rerr := store.Revoke(ctx, *imei, *reason, actor, time.Now().UTC()); rerr != nil {
		return fmt.Errorf("revoke: %w", rerr)
	}
	fmt.Fprintf(stdout, "revoked the credential for %s\n", key)
	fmt.Fprintf(stderr, "jtcred: %s can now register again and will be issued a NEW code.\n"+
		"jtcred: The old code is archived in device_credential_history; if the physical device was\n"+
		"jtcred: not replaced, it still holds the old code and will fail to authenticate until it\n"+
		"jtcred: re-registers.\n", key)
	return nil
}
