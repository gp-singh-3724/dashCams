package cred

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// ExportFileMode is the permission an export file is created with.
//
// 0600, and enforced rather than requested: the file holds every device's
// unrotatable credential in cleartext, and the usual reason a secret leaks is
// not that somebody read it deliberately but that it sat in a shared directory
// with the default 0644 until a backup job picked it up.
const ExportFileMode fs.FileMode = 0o600

// ErrFileExists indicates the export target is already there.
var ErrFileExists = errors.New("cred: export file already exists")

// CreateExportFile opens path for writing with [ExportFileMode].
//
// Without force it uses O_EXCL, so an existing file is refused rather than
// replaced. That is the conservative direction: the file it would replace is
// very likely the previous export, and overwriting last week's known-good
// credential dump with a truncated or wrong-database one is the mistake this
// tool is most able to cause.
//
// The mode is asserted after opening. O_CREATE's mode is masked by the
// process umask, which can only remove bits, but the file may also have been
// created by something else if force allowed an overwrite — and a 0644 file
// full of credentials must be a failure, not a warning.
func CreateExportFile(path string, force bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, ExportFileMode) //nolint:gosec // the path is the operator's chosen output
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%w: %s (pass -force to replace it)", ErrFileExists, path)
		}
		return nil, fmt.Errorf("cred: create %s: %w", path, err)
	}
	if cerr := f.Chmod(ExportFileMode); cerr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cred: secure %s: %w", path, cerr)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cred: stat %s: %w", path, err)
	}
	if perm := info.Mode().Perm(); perm != ExportFileMode {
		_ = f.Close()
		return nil, fmt.Errorf("cred: %s has mode %v, want %v", path, perm, ExportFileMode)
	}
	return f, nil
}

// OpenImportFile opens path for reading and warns when it is readable by
// anyone else.
//
// The warning is returned rather than printed so the caller decides how loud
// to be. A credential file with group or world read bits has, by the time this
// runs, already been exposed for however long it sat there — the value of
// saying so is that somebody rotates what needs rotating rather than assuming
// the restore was the only event.
func OpenImportFile(path string) (*os.File, fs.FileMode, error) {
	f, err := os.Open(path) //nolint:gosec // the path is the operator's chosen input
	if err != nil {
		return nil, 0, fmt.Errorf("cred: open %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("cred: stat %s: %w", path, err)
	}
	return f, info.Mode().Perm(), nil
}
