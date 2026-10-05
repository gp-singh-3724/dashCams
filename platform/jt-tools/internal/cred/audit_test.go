package cred

import (
	"testing"
	"time"
)

// The shared audit-chain vector.
//
// jt-gateway/internal/store computes the same digest for the same row, and
// asserts it against the same constant in TestAuditHashMatchesTheTooling. The
// two implementations cannot import each other across the internal boundary,
// so this digest is the contract: if either side changes its field order, its
// length prefixes, or its timestamp format, one of the two tests fails here
// rather than producing an audit log that silently no longer verifies.
const (
	// SharedAuditTenant is the tenant of the shared vector.
	SharedAuditTenant = "default"
	// SharedAuditActor is the actor of the shared vector.
	SharedAuditActor = "operator@host"
	// SharedAuditDetail is the canonical JSON detail of the shared vector.
	SharedAuditDetail = `{"credentials":3}`
	// SharedAuditHash is the digest both implementations must produce.
	SharedAuditHash = "41e1b42c3074f3397bee7db0ca960e719a7bd404f819439bd5c75a108e8b6814"
)

// SharedAuditTS is the timestamp of the shared vector.
var SharedAuditTS = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestAuditHashMatchesTheGateway(t *testing.T) {
	got := auditHash(GenesisHash, SharedAuditTenant, SharedAuditTS,
		SharedAuditActor, ActionExport, SharedAuditTenant, SharedAuditDetail)
	if got != SharedAuditHash {
		t.Errorf("auditHash = %s, want %s", got, SharedAuditHash)
	}
}

func TestAuditHashIsLengthPrefixed(t *testing.T) {
	// Without length prefixes an actor of "ab" with action "c" and an actor of
	// "a" with action "bc" hash identically, and anybody who controls one
	// field can rewrite another for free.
	a := auditHash(GenesisHash, "t", SharedAuditTS, "ab", "c", "s", "{}")
	b := auditHash(GenesisHash, "t", SharedAuditTS, "a", "bc", "s", "{}")
	if a == b {
		t.Error("field boundaries are not part of the digest")
	}
}

func TestAuditHashChains(t *testing.T) {
	first := auditHash(GenesisHash, "t", SharedAuditTS, "a", ActionRevoke, "s", "{}")
	second := auditHash(first, "t", SharedAuditTS, "a", ActionRevoke, "s", "{}")
	// Two identical rows must differ, or a row could be duplicated or removed
	// without breaking the chain.
	if first == second {
		t.Error("the previous hash does not feed the next")
	}
}

func TestCanonicalJSONSortsKeys(t *testing.T) {
	// Two processes recording the same detail must produce the same digest, so
	// the encoding cannot depend on map iteration order.
	for range 10 {
		got, err := canonicalJSON(map[string]any{"b": 2, "a": 1, "c": 3})
		if err != nil {
			t.Fatalf("canonicalJSON: %v", err)
		}
		if got != `{"a":1,"b":2,"c":3}` {
			t.Fatalf("canonicalJSON = %s", got)
		}
	}
	got, err := canonicalJSON(nil)
	if err != nil {
		t.Fatalf("canonicalJSON(nil): %v", err)
	}
	if got != "{}" {
		t.Errorf("canonicalJSON(nil) = %s, want {}", got)
	}
}
