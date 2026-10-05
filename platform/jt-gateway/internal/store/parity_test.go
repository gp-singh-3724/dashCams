package store

import (
	"testing"
	"time"
)

// The vectors in this file are shared with jt-tools/internal/cred, which
// reimplements CredentialKey and AuditHash because this package is under
// internal/ and no other module can import it.
//
// That duplication is the price of the boundary, and these tests are what stop
// it from becoming a divergence. Neither failure mode announces itself: a key
// normalised differently files a credential under an identifier the gateway
// will never look up, which is a device that can never authenticate again with
// no error anywhere; a hash computed differently produces an audit log that
// simply does not verify, discovered during the audit the tamper-evident log
// existed for. Both are caught here, at build time, by one assertion each.
//
// If a vector changes, change it in both places in the same commit.

// keyVectors mirrors cred.SharedKeyVectors.
var keyVectors = []struct {
	name     string
	terminal string
	want     string
}{
	{"a 15-digit imei is itself", "860123456789012", "860123456789012"},
	{"2013 BCD[6] is twelve digits, left-padded", "012345678901", "000012345678901"},
	{"2019 BCD[10] is twenty digits, the imei right-aligned", "00000860123456789012", "860123456789012"},
	{"separators are not digits", "86-0123 4567/89012", "860123456789012"},
	{"a short id pads", "7", "000000000000007"},
	{"a long id keeps its rightmost fifteen", "99999860123456789012345", "123456789012345"},
}

func TestCredentialKeyMatchesTheTooling(t *testing.T) {
	for _, tc := range keyVectors {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CredentialKey(tc.terminal)
			if err != nil {
				t.Fatalf("CredentialKey(%q): %v", tc.terminal, err)
			}
			if got != tc.want {
				t.Errorf("CredentialKey(%q) = %q, want %q", tc.terminal, got, tc.want)
			}
		})
	}
}

// The audit vector, mirroring cred.SharedAudit*.
const (
	sharedAuditTenant = "default"
	sharedAuditActor  = "operator@host"
	sharedAuditAction = "credential.export"
	sharedAuditHash   = "41e1b42c3074f3397bee7db0ca960e719a7bd404f819439bd5c75a108e8b6814"
)

var sharedAuditTS = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestAuditHashMatchesTheTooling(t *testing.T) {
	got, err := AuditHash(GenesisHash, AuditRecord{
		TenantID: sharedAuditTenant,
		TS:       sharedAuditTS,
		Actor:    sharedAuditActor,
		Action:   sharedAuditAction,
		Subject:  sharedAuditTenant,
		Detail:   map[string]any{"credentials": 3},
	})
	if err != nil {
		t.Fatalf("AuditHash: %v", err)
	}
	if got != sharedAuditHash {
		t.Errorf("AuditHash = %s, want %s", got, sharedAuditHash)
	}
}
