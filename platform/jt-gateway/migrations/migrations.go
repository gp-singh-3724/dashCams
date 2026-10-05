// Package migrations embeds the platform's SQL schema migrations.
//
// The files are append-only. Once a migration has been applied anywhere its
// contents are frozen, because the runner records a checksum and refuses to
// start when a previously applied file has changed. Editing 0001 after it has
// run in production means every environment silently disagrees about what the
// schema is; adding 0007 means they converge.
//
// This package exists only because go:embed cannot reach outside its own
// directory: the SQL lives beside the deployment tooling that also reads it,
// so the embedding declaration comes to the SQL rather than the other way
// round.
package migrations

import "embed"

// FS holds every numbered migration, named NNNN_description.sql.
//
// The four-digit prefix is the version and defines apply order. Gaps are
// allowed; duplicates are rejected by the runner.
//
//go:embed *.sql
var FS embed.FS
