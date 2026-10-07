// Package connect runs pull connectors: it reads a third party's audit log
// and writes what it finds to the evidence log as attested events. It gives
// coverage on day one with no instrumentation by anybody.
package connect

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// Config is one configured connector.
type Config struct {
	Tenant   string
	Name     string
	Kind     string
	Settings map[string]string
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// Find returns the connector of a kind, from whichever pack has it.
func Find(kind string) (pack.Connector, bool) {
	for _, p := range pack.All() {
		for _, c := range p.Connectors() {
			if c.Manifest().Kind == kind {
				return c, true
			}
		}
	}
	return nil, false
}

// Kinds lists the connector kinds this binary has.
func Kinds() []string {
	var out []string
	for _, p := range pack.All() {
		for _, c := range p.Connectors() {
			out = append(out, c.Manifest().Kind)
		}
	}
	sort.Strings(out)
	return out
}

// Add configures a connector for a tenant and lists it in the tenant's
// coverage manifest, with what its kind emits and cannot see.
func Add(ctx context.Context, d *db.DB, c Config) error {
	if err := add(ctx, d, c); err != nil {
		return err
	}
	conn, _ := Find(c.Kind)
	m := conn.Manifest()
	return d.TenantTx(ctx, c.Tenant, func(tx *db.Tx) error {
		_, err := coverage.Declare(ctx, tx, c.Tenant, coverage.Source{
			SourceID: c.Name, Arrives: coverage.ArrivesConnector, Emits: m.Emits, CannotSee: m.CannotSee,
		}, "connector add", "connector "+c.Name+" of kind "+c.Kind+" was added", time.Now())
		return err
	})
}

func add(ctx context.Context, d *db.DB, c Config) error {
	if !nameRe.MatchString(c.Name) {
		return fmt.Errorf("connector name %q must be lowercase letters, digits, dot, dash or underscore", c.Name)
	}
	if _, ok := Find(c.Kind); !ok {
		return fmt.Errorf("there is no connector of kind %q (have %v)", c.Kind, Kinds())
	}
	if c.Settings["url"] == "" {
		return errors.New("a connector needs the url of the system it reads")
	}
	raw, err := json.Marshal(c.Settings)
	if err != nil {
		return err
	}
	return d.ControlTx(ctx, func(tx *db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `select count(*) from tenants where id = ?`, c.Tenant).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("tenant %q: %w", c.Tenant, control.ErrNotFound)
		}
		if err := tx.QueryRow(ctx, `select count(*) from connectors where tenant_id = ? and name = ?`, c.Tenant, c.Name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("connector %q already exists for this tenant", c.Name)
		}
		_, err := tx.Exec(ctx, `insert into connectors (tenant_id, name, kind, config, created_at) values (?, ?, ?, ?, ?)`,
			c.Tenant, c.Name, c.Kind, string(raw), contract.FormatSortable(time.Now()))
		return err
	})
}

// List returns the configured connectors, for one tenant or, with an empty
// tenant, for all.
func List(ctx context.Context, d *db.DB, tenant string) ([]Config, error) {
	var out []Config
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		q, args := `select tenant_id, name, kind, config from connectors`, []any{}
		if tenant != "" {
			q += ` where tenant_id = ?`
			args = append(args, tenant)
		}
		rows, err := tx.Query(ctx, q+` order by tenant_id, name`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Config
			var raw string
			if err := rows.Scan(&c.Tenant, &c.Name, &c.Kind, &raw); err != nil {
				return err
			}
			json.Unmarshal([]byte(raw), &c.Settings)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Recorder stores attested events. It returns only once they are stored.
type Recorder interface {
	RecordAttested(ctx context.Context, tenant string, events []map[string]any) error
}

// Checks stores the service's own record that a source was read to its end.
type Checks interface {
	Record(ctx context.Context, tenant string, drafts ...audit.Draft) error
}

// Runner pulls every configured connector.
type Runner struct {
	DB       *db.DB
	Recorder Recorder
	Log      *slog.Logger
	// Checks, when set, receives a source.checked event after a pull that
	// reached the end of a source's log, at most once every CheckEvery.
	// It is how the service knows a source is reachable and has nothing
	// newer, which is different from not having been able to ask.
	Checks     Checks
	CheckEvery time.Duration
	Now        func() time.Time

	failing   map[string]bool
	atEnd     map[string]bool
	checked   map[string]time.Time
	unchecked map[string]int
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// check records that a source was read to its end.
func (r *Runner) check(ctx context.Context, c Config, n int) {
	if r.Checks == nil {
		return
	}
	if r.checked == nil {
		r.checked, r.unchecked = map[string]time.Time{}, map[string]int{}
	}
	key := c.Tenant + "/" + c.Name
	r.unchecked[key] += n
	if last, ok := r.checked[key]; ok && r.now().Sub(last) < r.CheckEvery {
		return
	}
	st, err := StatusOf(ctx, r.DB, c)
	if err != nil {
		return
	}
	d, err := audit.SourceChecked(audit.SourceCheckedParams{
		Core:      audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "audit-connectors"}}, Outcome: "succeeded", Resource: c.Name},
		Connector: c.Name, Kind: c.Kind, Position: st.Position, Records: int64(r.unchecked[key]),
	})
	if err == nil {
		err = r.Checks.Record(ctx, c.Tenant, d)
	}
	if err != nil {
		// Not fatal: the source will read as unheard until a check is stored.
		r.Log.Warn("a source check could not be recorded", "tenant", c.Tenant, "connector", c.Name, "error", err)
		return
	}
	r.checked[key], r.unchecked[key] = r.now(), 0
}

// Run pulls on each tick until the context ends.
func (r *Runner) Run(ctx context.Context, interval time.Duration) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		r.Pass(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Pass pulls every connector once. A failure of one is logged, once, and
// does not stop the others.
func (r *Runner) Pass(ctx context.Context) {
	if r.failing == nil {
		r.failing = map[string]bool{}
	}
	configs, err := List(ctx, r.DB, "")
	if err != nil {
		if !r.failing["list"] && ctx.Err() == nil {
			r.Log.Error("connectors cannot be listed; pulling is paused", "error", err)
		}
		r.failing["list"] = true
		return
	}
	r.failing["list"] = false
	for _, c := range configs {
		if ctx.Err() != nil {
			return
		}
		key := c.Tenant + "/" + c.Name
		n, err := r.Pull(ctx, c)
		switch {
		case err != nil && !r.failing[key]:
			r.Log.Error("connector failed; it will be retried", "tenant", c.Tenant, "connector", c.Name, "error", err)
		case err == nil && r.failing[key]:
			r.Log.Info("connector recovered", "tenant", c.Tenant, "connector", c.Name)
		}
		r.failing[key] = err != nil
		if err == nil && r.atEnd[key] {
			r.check(ctx, c, n)
		}
		if n > 0 {
			r.Log.Info("connector pulled", "tenant", c.Tenant, "connector", c.Name, "events", n)
		}
	}
}

type cursor struct {
	position string
	nextSeq  map[string]int64
}

func (r *Runner) loadCursor(ctx context.Context, c Config) (cursor, error) {
	cur := cursor{nextSeq: map[string]int64{}}
	err := r.DB.ControlTx(ctx, func(tx *db.Tx) error {
		var seq string
		err := tx.QueryRow(ctx, `select position, next_seq from connector_cursors where tenant_id = ? and name = ?`, c.Tenant, c.Name).Scan(&cur.position, &seq)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal([]byte(seq), &cur.nextSeq)
	})
	return cur, err
}

func (r *Runner) saveCursor(ctx context.Context, c Config, cur cursor) error {
	seq, err := json.Marshal(cur.nextSeq)
	if err != nil {
		return err
	}
	return r.DB.ControlTx(ctx, func(tx *db.Tx) error {
		if _, err := tx.Exec(ctx, `delete from connector_cursors where tenant_id = ? and name = ?`, c.Tenant, c.Name); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into connector_cursors (tenant_id, name, position, next_seq, updated_at) values (?, ?, ?, ?, ?)`,
			c.Tenant, c.Name, cur.position, string(seq), contract.FormatSortable(time.Now()))
		return err
	})
}

// maxRounds bounds one pull, so one busy source cannot starve the others.
const maxRounds = 20

// Pull reads everything new from one connector and returns how many events
// it stored. Events are stored first and the position saved after, so a
// crash in between re-reads the same records; they come back with the same
// ids and sequence numbers, and sealing drops the second copy.
func (r *Runner) Pull(ctx context.Context, c Config) (int, error) {
	conn, ok := Find(c.Kind)
	if !ok {
		return 0, fmt.Errorf("there is no connector of kind %q", c.Kind)
	}
	cur, err := r.loadCursor(ctx, c)
	if err != nil {
		return 0, err
	}
	total := 0
	if r.atEnd == nil {
		r.atEnd = map[string]bool{}
	}
	r.atEnd[c.Tenant+"/"+c.Name] = false
	for round := 0; round < maxRounds; round++ {
		records, next, err := conn.Pull(ctx, c.Settings, cur.position)
		if err != nil {
			return total, err
		}
		if len(records) == 0 {
			// The end of the source's log: nothing newer exists right now.
			r.atEnd[c.Tenant+"/"+c.Name] = true
			return total, nil
		}
		events := make([]map[string]any, 0, len(records))
		for _, rec := range records {
			seq := cur.nextSeq[rec.Class] + 1
			cur.nextSeq[rec.Class] = seq
			ev := map[string]any{
				contract.FieldID:              contract.DeterministicUUIDv7(rec.Time, c.Tenant+"\x00"+c.Name+"\x00"+rec.SourceID),
				contract.FieldClass:           rec.Class,
				contract.FieldClassVersion:    1,
				contract.FieldTenant:          c.Tenant,
				contract.FieldSourceID:        c.Name,
				contract.FieldEmitterInstance: "connector/" + c.Name,
				contract.FieldEmitterSeq:      seq,
				contract.FieldEventTime:       contract.FormatTime(rec.Time),
				contract.FieldPrincipal:       toAny(rec.Principal),
				contract.FieldAction:          rec.Action,
				contract.FieldOutcome:         rec.Outcome,
				contract.FieldExtension:       rec.Extension,
			}
			if rec.Resource != "" {
				ev[contract.FieldResource] = rec.Resource
			}
			if rec.Authority != "" {
				ev[contract.FieldAuthority] = rec.Authority
			}
			events = append(events, ev)
		}
		if err := r.Recorder.RecordAttested(ctx, c.Tenant, events); err != nil {
			return total, err
		}
		cur.position = next
		if err := r.saveCursor(ctx, c, cur); err != nil {
			return total, err
		}
		total += len(events)
	}
	return total, nil
}

func toAny(list []map[string]any) []any {
	out := make([]any, len(list))
	for i, m := range list {
		out[i] = m
	}
	return out
}

// Status is how far a connector has read.
type Status struct {
	Position string
	Events   int64
}

// StatusOf returns how far a connector has read and how many events it has
// written.
func StatusOf(ctx context.Context, d *db.DB, c Config) (Status, error) {
	var st Status
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		var seq string
		err := tx.QueryRow(ctx, `select position, next_seq from connector_cursors where tenant_id = ? and name = ?`, c.Tenant, c.Name).Scan(&st.Position, &seq)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		counts := map[string]int64{}
		if err := json.Unmarshal([]byte(seq), &counts); err != nil {
			return err
		}
		for _, n := range counts {
			st.Events += n
		}
		return nil
	})
	return st, err
}
