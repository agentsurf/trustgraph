// Package ingest is the stateless gateway that accepts events as OTLP and
// writes them to the evidence log. It acknowledges only after the write, and
// accepting events depends on object storage and nothing else.
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Credentials answers which emitter a bearer token belongs to. It is loaded
// from the database and then held in memory and on disk, so ingest keeps
// working, and can restart, while the database is down.
type Credentials struct {
	db       *db.DB
	snapshot string
	log      *slog.Logger

	mu       sync.RWMutex
	byHash   map[string]control.Emitter
	loadedAt time.Time
}

// NewCredentials loads the credentials. If the database cannot be read it
// falls back to the snapshot from the last successful load.
func NewCredentials(ctx context.Context, d *db.DB, snapshot string, log *slog.Logger) (*Credentials, error) {
	c := &Credentials{db: d, snapshot: snapshot, log: log, byHash: map[string]control.Emitter{}}
	if err := c.Refresh(ctx); err != nil {
		raw, readErr := os.ReadFile(snapshot)
		if readErr != nil {
			return nil, errors.Join(errors.New("emitter credentials cannot be loaded and there is no snapshot"), err)
		}
		var list []control.Emitter
		if jsonErr := json.Unmarshal(raw, &list); jsonErr != nil {
			return nil, errors.Join(errors.New("emitter credential snapshot is damaged"), jsonErr)
		}
		c.set(list)
		log.Warn("database is not reachable; using the saved emitter credentials", "count", len(list), "error", err)
	}
	return c, nil
}

// OpenCredentials is NewCredentials for when the database itself could not be
// opened: it reads only the snapshot.
func OpenCredentials(snapshot string, log *slog.Logger) (*Credentials, error) {
	raw, err := os.ReadFile(snapshot)
	if err != nil {
		return nil, err
	}
	var list []control.Emitter
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	c := &Credentials{snapshot: snapshot, log: log}
	c.set(list)
	return c, nil
}

func (c *Credentials) set(list []control.Emitter) {
	byHash := make(map[string]control.Emitter, len(list))
	for _, e := range list {
		byHash[e.TokenHash] = e
	}
	c.mu.Lock()
	c.byHash, c.loadedAt = byHash, time.Now()
	c.mu.Unlock()
}

// Refresh reloads from the database and saves a snapshot. On failure the
// credentials already held stay in use.
func (c *Credentials) Refresh(ctx context.Context) error {
	if c.db == nil {
		return errors.New("no database connection")
	}
	list, err := control.Emitters(ctx, c.db)
	if err != nil {
		return err
	}
	c.set(list)
	if c.snapshot == "" {
		return nil
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.snapshot), 0o700); err != nil {
		return err
	}
	tmp := c.snapshot + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.snapshot)
}

// Run refreshes on each tick until the context ends.
func (c *Credentials) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			err := c.Refresh(ctx)
			if err != nil && !failing && ctx.Err() == nil {
				c.log.Warn("emitter credentials not refreshed; keeping the ones held", "error", err)
			}
			failing = err != nil
		}
	}
}

// Lookup returns the emitter a bearer token belongs to.
func (c *Credentials) Lookup(token string) (control.Emitter, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.byHash[control.HashToken(token)]
	return e, ok
}
