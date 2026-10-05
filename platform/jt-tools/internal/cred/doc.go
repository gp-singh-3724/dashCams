// Package cred reads and writes the platform's device credential store.
//
// # Why this exists
//
// A JT/T 808 device registers exactly once in its life. The platform answers
// 0x0100 with an authentication code, the device writes that code to flash,
// and it replays the code on every reconnect for the rest of its service life.
// It never asks again, because a device that believes it is registered will
// never send another registration message. Lose device_credential and every
// device in the field becomes permanently unauthenticatable.
//
// That was measured rather than assumed: a gateway started against a freshly
// created empty database with 3,000 devices already holding auth codes
// produced 3,000 authentication failures, one per device. The fleet only
// recovered because the simulator re-registers, and its own comment says a
// real device would be stranded.
//
// Before this package the store had Credential, CredentialHistory and Revoke
// methods with no non-test callers anywhere, no admin API, and no bulk import
// or export. Recovering from a bad restore, a wrong DSN, or a region rebuild
// that missed one table meant an RDS snapshot restore, hand-written SQL, or
// visiting a hundred thousand vehicles. This package is what makes a disaster
// recovery restore into a *different* database possible at all.
//
// # Why JSONL and not CSV
//
// An authentication code is an opaque vendor-chosen string. JT/T 808 carries
// it as GBK-encoded bytes, and the codes seen in the field include commas,
// quotes and non-ASCII characters. CSV has no single agreed quoting dialect;
// a file written by one implementation and read by another mangles exactly
// those codes, and a mangled credential is indistinguishable from a correct
// one until a vehicle fails to authenticate months later. JSON string escaping
// is unambiguous and universally implemented.
//
// One record per line rather than one JSON array also matters for a file this
// size: 100,000 records stream in and out without holding the whole fleet in
// memory, and a file truncated by a full disk loses only its last line, which
// the reader reports as a parse error on a known line number rather than as a
// document that will not parse at all.
//
// # Handling
//
// The exported file contains every device's unrotatable credential in
// cleartext. Everything here treats it accordingly: export requires an
// explicit acknowledgement flag, writes with mode 0600, and refuses to
// overwrite an existing file; import refuses to overwrite a credential that is
// already in the database unless told to; and both append to the platform's
// hash-chained audit log so that "somebody took a copy of every credential in
// the fleet" is a recorded fact rather than a lost one.
package cred
