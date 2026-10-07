// Package app holds the settings and wiring the commands share.
package app

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/registry"
	"github.com/agentsurf/trustgraph/internal/seal"
	classes "github.com/agentsurf/trustgraph/registry"
)

// Config says where everything lives. With nothing set, everything is under
// one data directory: a SQLite database, and local directories for the
// evidence log and the anchor. That is the single-binary default. Production
// sets a PostgreSQL URL and S3 buckets.
type Config struct {
	DataDir  string
	DB       string
	Evidence string
	Anchor   string
	KeysDir  string
	Registry string
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// Bind adds the shared flags. Each also reads an environment variable.
func (c *Config) Bind(fs *flag.FlagSet) {
	fs.StringVar(&c.DataDir, "data-dir", env("TRUSTGRAPH_DATA_DIR", "trustgraph-data"), "directory for everything not set separately [TRUSTGRAPH_DATA_DIR]")
	fs.StringVar(&c.DB, "db", env("TRUSTGRAPH_DB", ""), "database: sqlite:<path> or postgres://... (default: SQLite in the data directory) [TRUSTGRAPH_DB]")
	fs.StringVar(&c.Evidence, "evidence", env("TRUSTGRAPH_EVIDENCE", ""), "evidence log: file://<dir> or s3://bucket?endpoint=... (default: a directory in the data directory) [TRUSTGRAPH_EVIDENCE]")
	fs.StringVar(&c.Anchor, "anchor", env("TRUSTGRAPH_ANCHOR", ""), "where checkpoints are copied; storage the customer owns (default: a directory in the data directory) [TRUSTGRAPH_ANCHOR]")
	fs.StringVar(&c.KeysDir, "keys-dir", env("TRUSTGRAPH_KEYS_DIR", ""), "directory of per-tenant signing keys (default: in the data directory) [TRUSTGRAPH_KEYS_DIR]")
	fs.StringVar(&c.Registry, "registry", env("TRUSTGRAPH_REGISTRY", ""), "class registry directory (default: the registry built into the binary) [TRUSTGRAPH_REGISTRY]")
}

// Resolve fills every unset location from the data directory.
func (c *Config) Resolve() error {
	abs, err := filepath.Abs(c.DataDir)
	if err != nil {
		return err
	}
	c.DataDir = abs
	if c.DB == "" {
		c.DB = "sqlite:" + filepath.Join(abs, "trustgraph.db")
	}
	if c.Evidence == "" {
		c.Evidence = "file://" + filepath.Join(abs, "evidence")
	}
	if c.Anchor == "" {
		c.Anchor = "file://" + filepath.Join(abs, "anchor")
	}
	if c.KeysDir == "" {
		c.KeysDir = filepath.Join(abs, "keys")
	}
	return nil
}

// StatePath is a file under the data directory's state folder.
func (c *Config) StatePath(name string) string { return filepath.Join(c.DataDir, "state", name) }

// OpenRegistry loads the class registry: from a directory if one is set,
// otherwise the one built into the binary.
func (c *Config) OpenRegistry() (*registry.Registry, error) {
	var reg *registry.Registry
	var probs []registry.Problem
	if c.Registry != "" {
		reg, probs = registry.Load(c.Registry)
	} else {
		reg, probs = registry.LoadFS(classes.FS, "registry")
	}
	if len(probs) > 0 {
		return nil, fmt.Errorf("class registry is invalid: %s (and %d more)", probs[0], len(probs)-1)
	}
	return reg, nil
}

// OpenDB opens the database and brings its schema up to date.
func (c *Config) OpenDB(ctx context.Context) (*db.DB, error) { return db.Open(ctx, c.DB) }

// OpenEvidence opens the evidence log.
func (c *Config) OpenEvidence(ctx context.Context) (objstore.Store, error) {
	s, err := objstore.Open(ctx, c.Evidence)
	if err != nil {
		return nil, fmt.Errorf("evidence log: %w", err)
	}
	return s, nil
}

// OpenAnchor opens the store checkpoints are copied to.
func (c *Config) OpenAnchor(ctx context.Context) (objstore.Store, error) {
	s, err := objstore.Open(ctx, c.Anchor)
	if err != nil {
		return nil, fmt.Errorf("anchor: %w", err)
	}
	return s, nil
}

// OpenSigner opens the per-tenant signing keys.
func (c *Config) OpenSigner() (*seal.FileSigner, error) { return seal.NewFileSigner(c.KeysDir) }

// Logger writes structured logs to standard error.
func Logger() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }
