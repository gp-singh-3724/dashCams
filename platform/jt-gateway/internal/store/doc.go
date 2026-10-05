// Package store is the gateway's Postgres persistence layer.
//
// # The credential store is the point of this package
//
// [PostgresCredentialStore] holds the single most operationally critical piece
// of state the platform owns. A JT/T 808 device registers exactly ONCE in its
// life: the platform answers 0x0100 with an authentication code, the device
// writes that code to flash, and it replays the code on every reconnect for
// the rest of its service life. It never asks again. There is no remote
// re-registration path, because a device that believes it is registered will
// never send another registration message.
//
// Lose device_credential and every device in the field becomes permanently
// unauthenticatable, recoverable only by physically visiting each vehicle.
// That single fact drives several decisions that would otherwise look
// over-engineered:
//
//   - The credential table has no foreign key to device. The credential must
//     outlive every other fact the platform holds — a device row deleted by a
//     bad import, a tenant reassignment, a fleet handover.
//   - Every issue is appended to device_credential_history before the current
//     row is overwritten, so an accidental rotation is recoverable.
//   - The code is stored as issued rather than hashed. See the migration for
//     the argument; briefly, JT/T 808 sends it in cleartext on every reconnect
//     so hashing defends against nothing real, while destroying the only
//     recovery path that exists.
//   - Verification is constant-time, because leaking a bearer token's prefix
//     through timing would be gratuitous on top of a token sent in the clear.
//
// # Ingest must never block on the database
//
// [EventSink] and [FindingSink] are called from device connection goroutines.
// A fleet of 100k devices reporting every ten seconds is roughly 10k events a
// second, and one INSERT per event will not survive that — nor will a design
// where a slow database backs pressure up into the socket read loop, because
// the result is that every device in the fleet times out and reconnects at
// once, which is the worst possible response to a database that is already
// struggling.
//
// So both sinks are bounded and non-blocking. Publish appends to a fixed-size
// queue and returns immediately; a single writer goroutine drains it, batching
// on whichever comes first, a size trigger or a flush interval measured on the
// injected [clock.Clock]. When the queue is full, events are dropped and
// counted rather than blocking the caller. Dropping telemetry is bad; stalling
// the ingest path for the entire fleet is worse, and the drop counter makes
// the former visible in a way that a stalled goroutine never is.
//
// Batches are written with pgx.Batch rather than pgx.CopyFrom. CopyFrom is
// faster, but it cannot express ON CONFLICT, and duplicate location reports
// are routine — JT/T 808 devices retransmit when an acknowledgement is lost,
// so the same report arrives twice with the same serial number. With CopyFrom
// one duplicate aborts the entire batch and discards several hundred good
// rows; with a pipelined batch of INSERT ... ON CONFLICT DO NOTHING the
// duplicate is absorbed. A pipelined batch is one network round trip, so the
// cost is per-row parse overhead, not latency.
//
// # The tenant seam
//
// Every table carrying data has tenant_id, and every write in this package
// stamps it. The platform is single-tenant in practice today. This is not
// speculation about a multi-tenant future: it is the observation that adding
// tenant isolation to a live telematics database means rewriting every row,
// rebuilding every index and auditing every query, under load, with devices
// still reporting. Stamping a constant costs nothing now.
//
// # Testability without a database
//
// Everything here is written against [DB], a small interface that
// *pgxpool.Pool satisfies. Batching, flushing, drop counting, credential
// round-trips and audit hash chaining are all unit-tested against a fake
// implementation with no database in sight. Tests that genuinely need
// Postgres — schema application, partition creation, the append-only
// triggers — are behind the `integration` build tag and skip unless
// PLATFORM_TEST_DSN is set.
package store
