// Package archive writes the raw device frames that [canonical.RawRef] points
// at, and reads them back.
//
// # The promise this package keeps
//
// canonical.RawRef documents a central design decision: events reference
// frames rather than carrying them, which keeps the event bus cheap and keeps
// multi-megabyte packet dumps out of the log pipeline, where per-GB ingestion
// pricing would dominate the infrastructure budget. That promise is only worth
// anything if something actually writes the archive the reference names. This
// package is that something. Without it every event carries an empty RawRef
// and the audit trail the program plan depends on — "packet capture teaches
// more about a vendor than the specification does" — stops at the point where
// a frame was decoded.
//
// # !!! The archive holds device credentials in cleartext !!!
//
// These are raw device frames, byte for byte, including message 0x0102
// terminal authentication. That frame carries the device's authentication
// code, which is the single most sensitive value the platform handles: a JT/T
// 808 device registers exactly once in its life, writes the code to flash, and
// replays it on every reconnect for the rest of its service life. There is no
// remote re-registration path and therefore no rotation. See the internal/store
// package documentation for the full argument.
//
// Anyone who can read an archive segment can authenticate as every device that
// appears in it, permanently, and the only remediation is to physically visit
// each vehicle. Treat the archive bucket or directory as a credential store,
// not as logs:
//
//   - the S3 sink always sets server-side encryption, and prefers SSE-KMS so
//     that "who read this frame" is answerable from CloudTrail;
//   - the bucket must stay private, TLS-only and lifecycle-expired — the
//     Terraform in deploy/aws provisions exactly that;
//   - the filesystem sink writes 0600 files under a 0700 tree, because on a
//     bring-up rig the archive is the same secret sitting on a laptop.
//
// Nothing here redacts anything. That is deliberate: the archive's entire value
// is fidelity, and a redacted frame cannot be replayed against a decoder to
// reproduce a vendor deviation, which is the reason the archive exists. The
// risk is managed by controlling access to the archive, not by damaging it.
//
// # Segments, not objects per frame
//
// One object per frame is not an option. A fleet of 100k devices reporting
// every ten seconds is roughly 10k frames a second; at S3's per-request pricing
// the PUTs alone cost more than a full-time engineer, and the resulting object
// count makes the bucket unlistable. So frames are batched into a segment
// object which rolls on size or on age, and [canonical.RawRef.Offset] locates
// one frame inside it. That is precisely why RawRef carries an offset rather
// than only a key.
//
// A segment is self-describing — magic, version, per-record headers and CRCs —
// so it can be read without consulting the database that produced it. See
// [ParseSegment] for the layout, and [ReadFrame] for the single ranged read
// that turns a RawRef back into frame bytes.
//
// # Ingest must never block on the object store
//
// [Archiver.Archive] is called from device connection goroutines. It performs
// no I/O at all: it appends to an in-memory segment under a short mutex and
// returns. Sealed segments go to a bounded queue that a single writer goroutine
// drains. When that queue is full frames are dropped and counted, exactly as
// internal/store's sinks drop events, and for the same reason — blocking the
// caller pushes back into the socket read loop, which stops the gateway
// acknowledging frames, which makes every device in the fleet time out and
// reconnect at once. A stalled object store must not be able to convert itself
// into a fleet-wide outage.
//
// # A reference is never handed out for bytes that will not be written
//
// The caller needs a RawRef to attach to its event, synchronously, but the
// segment is written later. [Archiver.Archive] therefore assigns the key and
// the running offset under the mutex and defers only the upload. The ordering
// that makes this safe is that the bounded resource is checked *before* the
// offset is allocated: when a segment must roll and the writer queue has no
// room, the frame is dropped and the zero RawRef is returned, leaving the open
// segment untouched. A dropped frame therefore leaves no hole in a segment and
// no event pointing at bytes that were never written. The one residual case is
// an upload that fails after the reference was issued; that is an
// infrastructure failure rather than a design hole, and it is counted in
// [Stats.WriteErrors] and logged.
package archive
