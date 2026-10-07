// Package auditoutbox is the collector's outbox relay. A service that must
// never lose the record of a change writes the audit event into its own
// database in the same transaction as the change: both commit or neither
// does. This receiver reads that table and hands each row to the pipeline.
// A row is marked sent only after the pipeline has taken it, which for the
// audit collector means it is in the durable queue.
//
// The table, in the service's database:
//
//	create table audit_outbox (
//	  id      integer primary key autoincrement,
//	  class   text not null,
//	  seq     integer not null,   -- 1, 2, 3... per class, assigned in the transaction
//	  event   text not null,      -- the event as JSON, without emitter fields
//	  sent_at text
//	);
package auditoutbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/receiver"
	"go.uber.org/zap"
	_ "modernc.org/sqlite"
)

// Type is the component type.
const Type = "auditoutbox"

// Config configures the relay.
type Config struct {
	// Driver is "sqlite" or "pgx".
	Driver string `mapstructure:"driver"`
	// DSN locates the service's database: a file path for sqlite.
	DSN string `mapstructure:"dsn"`
	// Table is the outbox table.
	Table string `mapstructure:"table"`
	// Instance is the emitter instance the rows are sent as. It must stay
	// the same for the life of the table, because the rows' sequence
	// numbers are counted under it.
	Instance     string        `mapstructure:"instance"`
	PollInterval time.Duration `mapstructure:"poll_interval"`
}

var tableRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

func (c *Config) Validate() error {
	if c.DSN == "" {
		// No outbox configured: the receiver stays idle.
		return nil
	}
	switch {
	case c.Driver != "sqlite" && c.Driver != "pgx":
		return errors.New("driver must be sqlite or pgx")
	case !tableRe.MatchString(c.Table):
		return errors.New("table must be a plain table name")
	case c.Instance == "":
		return errors.New("instance is required: the emitter instance the outbox is sent as")
	case c.PollInterval <= 0:
		return errors.New("poll_interval must be positive")
	}
	return nil
}

// NewFactory returns the receiver factory.
func NewFactory() receiver.Factory {
	return receiver.NewFactory(
		component.MustNewType(Type),
		func() component.Config {
			return &Config{Driver: "sqlite", Table: "audit_outbox", PollInterval: 500 * time.Millisecond}
		},
		receiver.WithLogs(create, component.StabilityLevelBeta),
	)
}

func create(_ context.Context, set receiver.Settings, cfg component.Config, next consumer.Logs) (receiver.Logs, error) {
	return &relay{cfg: cfg.(*Config), next: next, log: set.Logger}, nil
}

type relay struct {
	cfg    *Config
	next   consumer.Logs
	log    *zap.Logger
	db     *sql.DB
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (r *relay) Start(_ context.Context, _ component.Host) error {
	if r.cfg.DSN == "" {
		r.log.Info("no outbox is configured; set AUDITCOL_OUTBOX_DB to relay one")
		return nil
	}
	db, err := sql.Open(r.cfg.Driver, r.cfg.DSN)
	if err != nil {
		return err
	}
	r.db = db
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		tick := time.NewTicker(r.cfg.PollInterval)
		defer tick.Stop()
		failing := false
		for {
			err := r.Relay(ctx)
			if err != nil && !failing && ctx.Err() == nil {
				// The service may not have made its table yet. Say so once.
				r.log.Warn("the outbox cannot be read; it will be retried", zap.Error(err))
			} else if err == nil && failing {
				r.log.Info("the outbox is being read again")
			}
			failing = err != nil
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return nil
}

func (r *relay) Shutdown(context.Context) error {
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
	if r.db != nil {
		return r.db.Close()
	}
	return nil
}

type row struct {
	id, seq int64
	class   string
	event   string
}

// Relay forwards the rows not yet sent, oldest first. A row is marked sent
// only after the pipeline has accepted it; a row the pipeline will not take
// is tried again, and nothing after it overtakes it.
func (r *relay) Relay(ctx context.Context) error {
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`select id, class, seq, event from %s where sent_at is null order by id limit 200`, r.cfg.Table))
	if err != nil {
		return err
	}
	var batch []row
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.id, &x.class, &x.seq, &x.event); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, x := range batch {
		var ev map[string]any
		if err := json.Unmarshal([]byte(x.event), &ev); err != nil || ev == nil {
			return fmt.Errorf("outbox row %d is not an event: %v", x.id, err)
		}
		// The relay supplies what only it knows: which outbox, and the
		// row's place in it. The number was assigned inside the service's
		// transaction, so a rollback leaves no hole.
		ev["class"] = x.class
		ev["emitter_instance"] = r.cfg.Instance
		ev["emitter_seq"] = x.seq
		line, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		ld := plog.NewLogs()
		ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr(string(line))
		if err := r.next.ConsumeLogs(ctx, ld); err != nil {
			return fmt.Errorf("outbox row %d was not taken: %w", x.id, err)
		}
		if _, err := r.db.ExecContext(ctx, fmt.Sprintf(`update %s set sent_at = '%s' where id = %d`, r.cfg.Table, time.Now().UTC().Format(time.RFC3339Nano), x.id)); err != nil {
			// Sent but not marked: it will be sent again with the same id,
			// and sealing sets the second copy aside.
			return err
		}
	}
	return nil
}
