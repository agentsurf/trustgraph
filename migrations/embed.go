// Package migrations holds the database schema. Every statement runs on both
// SQLite, the default, and PostgreSQL.
package migrations

import "embed"

// FS holds the migration files.
//
//go:embed *.sql
var FS embed.FS

// TenantTables lists the tables that hold tenants' data. On PostgreSQL each
// gets row-level security. Control-plane tables are not listed: the service
// reads them across tenants, for example to load emitter credentials.
var TenantTables = []string{
	"segments", "checkpoints", "sealed_events", "duplicates",
	"seq_ranges", "seq_explained", "emitter_instances", "seq_holes", "findings",
	"events_idx", "event_principals", "cursors", "event_keys", "edges", "entities", "aliases",
	"coverage_manifests", "view_rebuilds",
}
