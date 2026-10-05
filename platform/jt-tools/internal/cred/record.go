package cred

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Sentinel errors. Callers match with [errors.Is].
var (
	// ErrInvalidRecord indicates a record the tool refuses to write or import.
	ErrInvalidRecord = errors.New("cred: invalid credential record")
	// ErrDuplicate indicates two records in one file claiming the same device.
	ErrDuplicate = errors.New("cred: duplicate device in file")
	// ErrNotFound indicates a device with no credential.
	ErrNotFound = errors.New("cred: no credential for device")
)

// imeiKeyLen is the width of the credential key: the IMEI length, which the
// requirement documents fix at fifteen digits.
const imeiKeyLen = 15

// Record is one device's credential as it appears in an export file.
//
// The field names are the column names, so that somebody reading the file
// during an incident does not have to hold a mapping in their head.
type Record struct {
	// IMEI is the credential key exactly as device_credential stores it:
	// fifteen digits, already normalised. See [Key].
	IMEI string `json:"imei"`
	// TenantID must exist in the tenant table, or be creatable there. Import
	// creates a missing tenant rather than failing, because the target of a
	// restore is by definition a database that does not have this data yet.
	TenantID string `json:"tenant_id"`
	// AuthCode is the credential, in the clear. This is the whole file's
	// reason to exist and the whole reason to handle it carefully.
	AuthCode string `json:"auth_code"`
	// IssuedAt is when the platform issued the code.
	IssuedAt time.Time `json:"issued_at"`
	// IssuedBy is the actor recorded at issue, normally "gateway".
	IssuedBy string `json:"issued_by"`
	// Rotations counts how many times this device's credential has been
	// reissued. It is carried through a restore verbatim: an import puts the
	// store back into the state the file describes, so incrementing it here
	// would invent a rotation that never happened.
	Rotations int `json:"rotations"`
}

// Validate reports whether r can be stored.
//
// The checks mirror the database's own constraints — device_credential.imei is
// char(15) with a fifteen-digit regex check, and auth_code must be non-empty
// — so a bad file is rejected with a line number rather than with a
// constraint violation two thousand rows into a transaction.
func (r Record) Validate() error {
	switch {
	case len(r.IMEI) != imeiKeyLen || !allDigits(r.IMEI):
		return fmt.Errorf("%w: imei %q is not fifteen digits", ErrInvalidRecord, r.IMEI)
	case r.TenantID == "":
		return fmt.Errorf("%w: %s has no tenant_id", ErrInvalidRecord, r.IMEI)
	case r.AuthCode == "":
		return fmt.Errorf("%w: %s has an empty auth_code", ErrInvalidRecord, r.IMEI)
	case r.IssuedAt.IsZero():
		return fmt.Errorf("%w: %s has no issued_at", ErrInvalidRecord, r.IMEI)
	default:
		return nil
	}
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// Key normalises a protocol terminal identifier to the 15-character database
// key.
//
// It is a deliberate copy of store.CredentialKey, which lives in
// jt-gateway/internal and is therefore unreachable from this module. The
// duplication is the price of the internal boundary, and it is tested against
// the same vectors in both places, because the failure it guards against is
// the worst one this tool has: a credential filed under a key one digit
// different from the one the gateway looks up is a device that can never
// authenticate again, and nothing reports it until the vehicle is in the
// field.
//
// The rule, from the two editions of the standard:
//
//   - JT/T 808-2013 carries the terminal identifier as BCD[6] — twelve digits,
//     which cannot hold a fifteen-digit IMEI at all.
//   - JT/T 808-2019 carries BCD[10] — twenty digits, with the IMEI written
//     zero-padded on the left.
//
// So: digits only, rightmost fifteen when longer, zero-padded on the left when
// shorter. Both editions land on the same key for the same device, which is
// what lets a device upgraded from 2013 to 2019 firmware keep its credential —
// and what makes a round trip through an export file preserve the key the
// store actually uses.
func Key(terminalID string) (string, error) {
	var digits strings.Builder
	for i := range len(terminalID) {
		if c := terminalID[i]; c >= '0' && c <= '9' {
			digits.WriteByte(c)
		}
	}
	d := digits.String()
	switch {
	case d == "":
		return "", fmt.Errorf("%w: terminal id %q has no digits", ErrInvalidRecord, terminalID)
	case len(d) > imeiKeyLen:
		return d[len(d)-imeiKeyLen:], nil
	case len(d) < imeiKeyLen:
		return strings.Repeat("0", imeiKeyLen-len(d)) + d, nil
	default:
		return d, nil
	}
}

// WriteRecords writes records as JSON Lines.
//
// Timestamps are rendered by encoding/json as RFC 3339 with nanoseconds, which
// round-trips a timestamptz exactly.
func WriteRecords(w io.Writer, records []Record) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	for i := range records {
		if err := records[i].Validate(); err != nil {
			return err
		}
		if err := enc.Encode(records[i]); err != nil {
			return fmt.Errorf("cred: write record %d: %w", i+1, err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("cred: flush export: %w", err)
	}
	return nil
}

// maxRecordLine bounds one line of an import file.
//
// bufio.Scanner would otherwise stop at 64 KiB with an error that reads like a
// truncated file, and an auth code is never remotely this long: the cap exists
// to give a hostile or corrupt file a clear failure rather than a confusing
// one.
const maxRecordLine = 1 << 20

// ReadRecords parses a JSON Lines credential file.
//
// Blank lines are skipped so a hand-edited file still loads. Every other
// failure names the line, because the operator reading the error is midway
// through a restore and needs to know which record to fix, not that "the file"
// is bad.
//
// Keys are normalised through [Key] on the way in: a file hand-written from a
// vendor's twenty-digit 2019 terminal ids imports onto the same keys the
// gateway will look up.
func ReadRecords(r io.Reader) ([]Record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxRecordLine)

	var (
		out  []Record
		seen = map[string]int{}
		line int
	)
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(text), &rec); err != nil {
			return nil, fmt.Errorf("cred: line %d: %w", line, err)
		}
		key, err := Key(rec.IMEI)
		if err != nil {
			return nil, fmt.Errorf("cred: line %d: %w", line, err)
		}
		rec.IMEI = key
		if err = rec.Validate(); err != nil {
			return nil, fmt.Errorf("cred: line %d: %w", line, err)
		}
		// Two records for one device means the file is a merge of two exports,
		// and whichever one wins would be arbitrary. Restoring the wrong one
		// strands the device just as thoroughly as restoring nothing.
		if prev, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: %s appears on lines %d and %d",
				ErrDuplicate, key, prev, line)
		}
		seen[key] = line
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cred: read import file: %w", err)
	}
	return out, nil
}
