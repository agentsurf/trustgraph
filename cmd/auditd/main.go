// auditd is the audit service. One binary holds every role; with no settings
// it keeps everything in one data directory, so it runs with nothing else
// installed.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/api"
	"github.com/agentsurf/trustgraph/internal/app"
	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/connect"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/agent"
	"github.com/agentsurf/trustgraph/internal/pack/iam"
	"github.com/agentsurf/trustgraph/internal/pack/platform"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/view"
)

const usage = `usage: auditd <command> [flags]

Run the service
  all              every role in one process (the default for testing)
  ingest           accept events and write them to the evidence log
  sealer           seal accepted segments into signed checkpoints
  worker           build the index, aliases and edges from sealed checkpoints
  connector        pull third parties' audit logs into the evidence log
  api              serve reads, each under a grant and each recorded

Reports
  completeness     --tenant <id or name> [--json]   what arrived, and what is missing
  findings         --tenant <id or name> [--all] [--json]

Read access
  grant create     --tenant <id or name> --grantee <who> --ttl <duration>
                   [--source a,b] [--class a,b] [--from <time>] [--to <time>]
                   [--staff --reason <why>] [--operator --reason <why>]
  grant list       --tenant <id or name>
  grant revoke     --id <grant id>

Pull connectors
  connector add    --tenant <id or name> --name <name> --kind <kind> --url <url> [--token <token>]
  connector list   [--tenant <id or name>]
  connector kinds                    the kinds this binary has, and what each cannot see

Views
  rebuild          --tenant <id or name>    empty the index and refill it from the evidence log

Control plane
  tenant create    --name <name>
  tenant list
  emitter create   --tenant <id or name> --name <name> [--public-key <hex>]
  emitter revoke   --id <emitter id>
  keygen           --out <file>      make a collector signing key

Run "auditd <command> -h" for a command's flags.
`

func main() {
	// The packs compiled into this binary.
	pack.Register(agent.Pack{})
	pack.Register(iam.Pack{})
	pack.Register(platform.Pack{})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch cmd := args[0]; {
	case cmd == "connector" && len(args) > 1 && args[1] == "add":
		err = connectorAdd(ctx, args[2:], stdout, stderr)
	case cmd == "connector" && len(args) > 1 && args[1] == "list":
		err = connectorList(ctx, args[2:], stdout, stderr)
	case cmd == "connector" && len(args) > 1 && args[1] == "kinds":
		err = connectorKinds(stdout)
	case cmd == "all" || cmd == "ingest" || cmd == "sealer" || cmd == "worker" || cmd == "api" || cmd == "connector":
		err = serve(ctx, cmd, args[1:], stderr)
	case cmd == "tenant" && len(args) > 1 && args[1] == "create":
		err = tenantCreate(ctx, args[2:], stdout, stderr)
	case cmd == "tenant" && len(args) > 1 && args[1] == "list":
		err = tenantList(ctx, args[2:], stdout, stderr)
	case cmd == "emitter" && len(args) > 1 && args[1] == "create":
		err = emitterCreate(ctx, args[2:], stdout, stderr)
	case cmd == "emitter" && len(args) > 1 && args[1] == "revoke":
		err = emitterRevoke(ctx, args[2:], stdout, stderr)
	case cmd == "grant" && len(args) > 1 && args[1] == "create":
		err = grantCreate(ctx, args[2:], stdout, stderr)
	case cmd == "grant" && len(args) > 1 && args[1] == "list":
		err = grantList(ctx, args[2:], stdout, stderr)
	case cmd == "grant" && len(args) > 1 && args[1] == "revoke":
		err = grantRevoke(ctx, args[2:], stdout, stderr)
	case cmd == "rebuild":
		err = rebuild(ctx, args[1:], stdout, stderr)
	case cmd == "completeness":
		err = completenessReport(ctx, args[1:], stdout, stderr)
	case cmd == "findings":
		err = findingsReport(ctx, args[1:], stdout, stderr)
	case cmd == "keygen":
		err = keygen(args[1:], stdout, stderr)
	case cmd == "-h" || cmd == "--help" || cmd == "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var usageErr *usageError
	if errors.As(err, &usageErr) {
		fmt.Fprintln(stderr, "auditd:", err)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "auditd:", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (u *usageError) Error() string { return u.msg }

func newFlags(name string, stderr io.Writer, cfg *app.Config) *flag.FlagSet {
	fs := flag.NewFlagSet("auditd "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg.Bind(fs)
	return fs
}

func parse(fs *flag.FlagSet, args []string, cfg *app.Config) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err.Error()}
	}
	if fs.NArg() > 0 {
		return &usageError{fmt.Sprintf("unexpected argument %q", fs.Arg(0))}
	}
	return cfg.Resolve()
}

func serve(ctx context.Context, role string, args []string, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags(role, stderr, &cfg)
	listen := fs.String("listen", envOr("TRUSTGRAPH_LISTEN", "127.0.0.1:4318"), "address the ingest gateway listens on [TRUSTGRAPH_LISTEN]")
	apiListen := fs.String("api-listen", envOr("TRUSTGRAPH_API_LISTEN", "127.0.0.1:8080"), "address the read API listens on [TRUSTGRAPH_API_LISTEN]")
	indexInterval := fs.Duration("index-interval", envDuration("TRUSTGRAPH_INDEX_INTERVAL", time.Second), "how often the worker looks for new checkpoints [TRUSTGRAPH_INDEX_INTERVAL]")
	refresh := fs.Duration("credential-refresh", envDuration("TRUSTGRAPH_CREDENTIAL_REFRESH", 15*time.Second), "how often ingest reloads emitter credentials [TRUSTGRAPH_CREDENTIAL_REFRESH]")
	settle := fs.Duration("settle", envDuration("TRUSTGRAPH_SETTLE", 5*time.Second), "how old a segment must be before it is sealed [TRUSTGRAPH_SETTLE]")
	interval := fs.Duration("seal-interval", envDuration("TRUSTGRAPH_SEAL_INTERVAL", 2*time.Second), "how often the sealer looks for segments [TRUSTGRAPH_SEAL_INTERVAL]")
	lookback := fs.Duration("lookback", 2*time.Hour, "how far back each sealing pass lists; a full scan runs every 300 passes")
	grace := fs.Duration("grace", envDuration("TRUSTGRAPH_GRACE", 5*time.Minute), "how long a sequence hole may stay unexplained before it is a loss finding [TRUSTGRAPH_GRACE]")
	pullInterval := fs.Duration("pull-interval", envDuration("TRUSTGRAPH_PULL_INTERVAL", 30*time.Second), "how often each connector is pulled [TRUSTGRAPH_PULL_INTERVAL]")
	silentAfter := fs.Duration("silent-after", envDuration("TRUSTGRAPH_SILENT_AFTER", 2*time.Minute), "how long after its last heartbeat a running emitter is taken to be dead [TRUSTGRAPH_SILENT_AFTER]")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))

	// Take the port before touching storage, so a start that cannot succeed
	// leaves nothing behind.
	var ln net.Listener
	if role == "all" || role == "ingest" {
		var err error
		if ln, err = net.Listen("tcp", *listen); err != nil {
			return fmt.Errorf("ingest cannot listen on %s: %w", *listen, err)
		}
		defer ln.Close()
	}
	var apiLn net.Listener
	if role == "all" || role == "api" {
		var err error
		if apiLn, err = net.Listen("tcp", *apiListen); err != nil {
			return fmt.Errorf("the read API cannot listen on %s: %w", *apiListen, err)
		}
		defer apiLn.Close()
	}
	evidence, err := cfg.OpenEvidence(ctx)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	stopHTTP := func() {}
	stopAPI := func() {}
	errs := make(chan error, 5)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	database, dbErr := cfg.OpenDB(ctx)
	if dbErr != nil && role != "ingest" {
		return dbErr
	}
	if database != nil {
		defer database.Close()
	}

	if role == "all" || role == "ingest" {
		reg, err := cfg.OpenRegistry()
		if err != nil {
			return err
		}
		creds, err := openCredentials(ctx, database, dbErr, &cfg, log)
		if err != nil {
			return err
		}
		srv := &ingest.Server{
			Registry: reg, Store: evidence, Auth: creds, Log: log,
			Instance: "ingest-" + contract.NewUUIDv7(time.Now()),
		}
		httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
		log.Info("ingest is listening", "address", ln.Addr().String(), "evidence", evidence.Describe(), "classes", len(reg.All()))
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			creds.run(ctx, &cfg, *refresh)
		}()
		// On the way out, stop taking requests and let those in flight
		// finish: an acknowledged batch is always a stored batch.
		stopHTTP = func() {
			shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			httpSrv.Shutdown(shutdown)
		}
	}

	if role == "all" || role == "sealer" {
		anchor, err := cfg.OpenAnchor(ctx)
		if err != nil {
			return err
		}
		signer, err := cfg.OpenSigner()
		if err != nil {
			return err
		}
		s := &seal.Sealer{
			Evidence: evidence, Anchor: anchor, DB: database, Signer: signer, Log: log,
			Settle: *settle, Lookback: *lookback, FullScanEvery: 300,
			Grace: *grace, SilentAfter: *silentAfter,
		}
		log.Info("sealer is running", "settle", settle.String(), "interval", interval.String(), "anchor", anchor.Describe())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Run(ctx, *interval); err != nil {
				errs <- err
			}
		}()
	}

	if role == "all" || role == "worker" {
		ix := &view.Indexer{Evidence: evidence, DB: database, Log: log}
		log.Info("worker is running", "interval", indexInterval.String())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ix.Run(ctx, *indexInterval); err != nil {
				errs <- err
			}
		}()
	}

	if role == "all" || role == "connector" {
		reg, err := cfg.OpenRegistry()
		if err != nil {
			return err
		}
		// A connector writes straight to the evidence log, as ingest does.
		runner := &connect.Runner{DB: database, Log: log, Recorder: &ingest.Local{Registry: reg, Store: evidence}}
		log.Info("connectors are running", "interval", pullInterval.String(), "kinds", strings.Join(connect.Kinds(), ","))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runner.Run(ctx, *pullInterval); err != nil {
				errs <- err
			}
		}()
	}

	if role == "all" || role == "api" {
		reg, err := cfg.OpenRegistry()
		if err != nil {
			return err
		}
		// Every read is written to the evidence log before it is served.
		recorder := &ingest.Local{Registry: reg, Store: evidence, SourceID: "audit-api", Instance: "api-" + contract.NewUUIDv7(time.Now())}
		srv := &api.Server{DB: database, Evidence: evidence, Recorder: recorder, Log: log}
		httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
		log.Info("the read API is listening", "address", apiLn.Addr().String())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := httpSrv.Serve(apiLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
		stopAPI = func() {
			shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			httpSrv.Shutdown(shutdown)
		}
	}

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	stopAPI()
	stopHTTP()
	cancel()
	wg.Wait()
	log.Info("stopped")
	return err
}

// credentials wraps the ingest credential cache with a database that may not
// be reachable yet.
type credentials struct {
	*ingest.Credentials
	hasDB bool
	log   *slog.Logger
	mu    sync.Mutex
}

func (c *credentials) Lookup(token string) (control.Emitter, bool) {
	c.mu.Lock()
	inner := c.Credentials
	c.mu.Unlock()
	return inner.Lookup(token)
}

func openCredentials(ctx context.Context, database *db.DB, dbErr error, cfg *app.Config, log *slog.Logger) (*credentials, error) {
	snapshot := cfg.StatePath("emitters.json")
	if database != nil {
		inner, err := ingest.NewCredentials(ctx, database, snapshot, log)
		if err != nil {
			return nil, err
		}
		return &credentials{Credentials: inner, hasDB: true, log: log}, nil
	}
	// The database is down. Ingest must still start: accepting events
	// depends on object storage and nothing else.
	inner, err := ingest.OpenCredentials(snapshot, log)
	if err != nil {
		return nil, fmt.Errorf("the database is not reachable (%v) and there are no saved emitter credentials to start from", dbErr)
	}
	log.Warn("database is not reachable; ingest is running on saved emitter credentials", "error", dbErr)
	return &credentials{Credentials: inner, log: log}, nil
}

func (c *credentials) run(ctx context.Context, cfg *app.Config, every time.Duration) {
	if c.hasDB {
		c.Credentials.Run(ctx, every)
		return
	}
	// Keep trying the database; once it is back, load from it again.
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			database, err := cfg.OpenDB(ctx)
			if err != nil {
				continue
			}
			inner, err := ingest.NewCredentials(ctx, database, cfg.StatePath("emitters.json"), c.log)
			if err != nil {
				database.Close()
				continue
			}
			c.log.Info("database is reachable again; emitter credentials reloaded")
			c.mu.Lock()
			c.Credentials = inner
			c.mu.Unlock()
			inner.Run(ctx, every)
			database.Close()
			return
		}
	}
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func envDuration(name string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(name)); err == nil {
		return d
	}
	return fallback
}

func tenantCreate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("tenant create", stderr, &cfg)
	name := fs.String("name", "", "tenant name")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *name == "" {
		return &usageError{"tenant create needs --name"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	signer, err := cfg.OpenSigner()
	if err != nil {
		return err
	}
	anchor, err := cfg.OpenAnchor(ctx)
	if err != nil {
		return err
	}
	t, err := control.CreateTenant(ctx, database, *name)
	if err != nil {
		return err
	}
	pub, err := seal.CreateTenantKey(ctx, signer, anchor, t.ID)
	if err != nil {
		return err
	}
	keyID := seal.KeyID(pub)
	// The key collectors encrypt sensitive fields to. The private half stays
	// with the service and is used only under a re-identification grant.
	reid, err := redact.CreateKeyFile(cfg.KeysDir, t.ID)
	if err != nil {
		return err
	}
	if err := control.SetReidentifyKey(ctx, database, t.ID, redact.EncodeKey(reid)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "tenant_id=%s\ntenant_name=%s\nkey_id=%s\npublic_key=%x\nreidentify_public_key=%s\n", t.ID, t.Name, keyID, []byte(pub), redact.EncodeKey(reid))
	return nil
}

func tenantList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("tenant list", stderr, &cfg)
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	tenants, err := control.Tenants(ctx, database)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		fmt.Fprintf(stdout, "%s\t%s\n", t.ID, t.Name)
	}
	return nil
}

func emitterCreate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("emitter create", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	name := fs.String("name", "", "emitter name")
	publicKey := fs.String("public-key", "", "enrol this Ed25519 signing key (hex, from auditd keygen); ingest then refuses anything the emitter did not sign")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || *name == "" {
		return &usageError{"emitter create needs --tenant and --name"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	e, token, err := control.CreateEmitter(ctx, database, t.ID, *name, *publicKey)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "emitter_id=%s\ntenant_id=%s\ntoken=%s\n", e.ID, e.Tenant, token)
	fmt.Fprintln(stderr, "The token is shown once and cannot be recovered.")
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// grantCreate issues a read grant. Every grant has a time limit.
func grantCreate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("grant create", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	grantee := fs.String("grantee", "", "who will read: a person, or service:<name>")
	ttl := fs.Duration("ttl", 0, "how long the grant lasts, such as 1h; at most 90 days")
	sources := fs.String("source", "", "limit to these source ids, comma separated (default: any)")
	classes := fs.String("class", "", "limit to these classes, comma separated (default: any)")
	from := fs.String("from", "", "limit to events received at or after this time")
	to := fs.String("to", "", "limit to events received before this time")
	staff := fs.Bool("staff", false, "the grantee is the service's own staff; every use is shown to the tenant")
	operator := fs.Bool("operator", false, "the grantee may also override how identifiers resolve")
	reason := fs.String("reason", "", "why the access is needed; required for staff and operator")
	by := fs.String("granted-by", envOr("USER", "operator"), "who is giving the grant")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || *grantee == "" || *ttl == 0 {
		return &usageError{"grant create needs --tenant, --grantee and --ttl"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	kind := access.KindRead
	switch {
	case *staff && *operator:
		return &usageError{"a grant is --staff or --operator, not both"}
	case *staff:
		kind = access.KindStaff
	case *operator:
		kind = access.KindOperator
	}
	g, token, err := access.Create(ctx, database, access.New{
		Tenant: t.ID, Grantee: *grantee, Kind: kind, TTL: *ttl, GrantedBy: *by, Reason: *reason,
		Scope: access.Scope{Sources: splitList(*sources), Classes: splitList(*classes), From: *from, To: *to},
	}, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "grant_id=%s\ntenant_id=%s\nkind=%s\nexpires_at=%s\ntoken=%s\n", g.ID, g.Tenant, g.Kind, g.ExpiresAt, token)
	fmt.Fprintln(stderr, "The token is shown once and cannot be recovered.")
	return nil
}

func grantList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("grant list", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"grant list needs --tenant"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	grants, err := access.List(ctx, database, t.ID)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, g := range grants {
		state := "active"
		if err := g.Check(now); err != nil {
			state = err.Error()
		}
		scope, _ := json.Marshal(g.Scope)
		fmt.Fprintf(stdout, "%s  %s  %s  until %s  scope %s  [%s]\n", g.ID, g.Kind, g.Grantee, g.ExpiresAt, scope, state)
	}
	fmt.Fprintf(stdout, "%d grants\n", len(grants))
	return nil
}

func grantRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("grant revoke", stderr, &cfg)
	id := fs.String("id", "", "grant id")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *id == "" {
		return &usageError{"grant revoke needs --id"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := access.Revoke(ctx, database, *id, time.Now()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %s\n", *id)
	return nil
}

// rebuild empties a tenant's index and refills it from the evidence log.
// The index is a view: nothing is lost by dropping it.
func rebuild(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("rebuild", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"rebuild needs --tenant"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	evidence, err := cfg.OpenEvidence(ctx)
	if err != nil {
		return err
	}
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	ix := &view.Indexer{Evidence: evidence, DB: database, Log: slog.New(slog.NewTextHandler(stderr, nil))}
	n, err := ix.Rebuild(ctx, t.ID)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "index rebuilt for tenant %s from %d checkpoints\n", t.ID, n)
	return nil
}

// completenessReport prints, for each emitter and class, what arrived, what a
// record accounts for, and what is missing. It changes nothing.
func completenessReport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("completeness", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	silentAfter := fs.Duration("silent-after", envDuration("TRUSTGRAPH_SILENT_AFTER", 2*time.Minute), "how long after its last heartbeat a running emitter is shown as silent [TRUSTGRAPH_SILENT_AFTER]")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"completeness needs --tenant"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	var res *completeness.Result
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		res, err = completeness.Evaluate(ctx, tx, t.ID, completeness.Options{SilentAfter: *silentAfter, Now: time.Now(), ReadOnly: true})
		return err
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res.Emitters)
	}
	var seen, refused, dropped, missing int64
	for _, e := range res.Emitters {
		fmt.Fprintf(stdout, "emitter %s  (source %s)  state %s", e.Instance, e.SourceID, e.State)
		if e.LastHeartbeat != "" {
			fmt.Fprintf(stdout, "  last heartbeat %s", e.LastHeartbeat)
		}
		fmt.Fprintln(stdout)
		w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "  class\tseen\tissued\trefused\tdropped\tmissing\tcomplete through")
		for _, c := range e.Classes {
			fmt.Fprintf(w, "  %s\t%d\t%d\t%d\t%d\t%d\t%d\n", c.Class, c.Seen, c.Expected, c.Refused, c.Dropped, c.Missing(), c.ContiguousThrough)
			seen, refused, dropped, missing = seen+c.Seen, refused+c.Refused, dropped+c.Dropped, missing+c.Missing()
		}
		w.Flush()
		for _, c := range e.Classes {
			for _, x := range c.Explained {
				fmt.Fprintf(stdout, "    %s %s %s: %s\n", c.Class, span(x.Range), x.Reason, x.Detail)
			}
			for _, h := range c.Holes {
				fmt.Fprintf(stdout, "    %s %s MISSING, nothing accounts for it; noticed %s", c.Class, span(h.Range), h.NoticedAt)
				if h.FindingID != "" {
					fmt.Fprintf(stdout, "; finding %s", h.FindingID)
				}
				fmt.Fprintln(stdout)
			}
		}
	}
	fmt.Fprintf(stdout, "\n%d emitters: %d events seen, %d refused, %d dropped, %d missing\n", len(res.Emitters), seen, refused, dropped, missing)
	if missing == 0 {
		fmt.Fprintln(stdout, "every sequence is complete: each number issued was seen, refused or reported dropped")
	} else {
		fmt.Fprintf(stdout, "%d sequence numbers are unaccounted for\n", missing)
	}
	return nil
}

func span(r completeness.Range) string {
	if r.First == r.Last {
		return fmt.Sprintf("%d", r.First)
	}
	return fmt.Sprintf("%d-%d (%d)", r.First, r.Last, r.Count())
}

// findingsReport prints what the service raised unprompted.
func findingsReport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("findings", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	all := fs.Bool("all", false, "include resolved findings")
	asJSON := fs.Bool("json", false, "print the findings as JSON")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"findings needs --tenant"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	var list []completeness.Finding
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		list, err = completeness.Findings(ctx, tx, t.ID, !*all)
		return err
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if list == nil {
			list = []completeness.Finding{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	for _, f := range list {
		state := "open"
		if f.ResolvedAt != "" {
			state = "resolved " + f.ResolvedAt + ": " + f.Resolution
		}
		switch f.Kind {
		case completeness.KindLoss:
			fmt.Fprintf(stdout, "%s  loss  %v events of %v from %v, sequence %v to %v, never arrived and nothing accounts for them  [%s]\n",
				f.ID, f.Body["count"], f.Body["class"], f.Body["emitter_instance"], f.Body["first_seq"], f.Body["last_seq"], state)
		case completeness.KindSilent:
			fmt.Fprintf(stdout, "%s  silent_emitter  %v stopped reporting with no final heartbeat; last heard %v  [%s]\n",
				f.ID, f.Body["emitter_instance"], f.Body["last_heartbeat"], state)
		case identity.KindOrphan:
			why := map[string]string{
				"no_owner":       "the registry names no owner",
				"owner_unknown":  fmt.Sprintf("its owner %v is not known to the identity provider", f.Body["owner"]),
				"owner_departed": fmt.Sprintf("its owner %v has left", f.Body["owner"]),
			}[fmt.Sprint(f.Body["reason"])]
			fmt.Fprintf(stdout, "%s  orphan_agent  nobody answers for agent %s: %s (%v)  [%s]\n", f.ID, f.Subject, why, f.Body["reason"], state)
		default:
			fmt.Fprintf(stdout, "%s  %s  %s  [%s]\n", f.ID, f.Kind, f.Subject, state)
		}
		if f.Corrects != "" {
			fmt.Fprintf(stdout, "    corrects %s\n", f.Corrects)
		}
	}
	what := "open findings"
	if *all {
		what = "findings"
	}
	fmt.Fprintf(stdout, "%d %s\n", len(list), what)
	return nil
}

// keygen makes the signing key a collector keeps. It touches no database:
// the collector's operator runs it and enrols only the public half.
func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("auditd keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "file to write the private key to")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err.Error()}
	}
	if *out == "" {
		return &usageError{"keygen needs --out"}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("the key file must not exist yet: %w", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "%x\n", priv.Seed()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "public_key=%x\nkey_id=%s\n", []byte(pub), contract.SigningKeyID(pub))
	return f.Sync()
}

func emitterRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("emitter revoke", stderr, &cfg)
	id := fs.String("id", "", "emitter id")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *id == "" {
		return &usageError{"emitter revoke needs --id"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := control.RevokeEmitter(ctx, database, *id); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %s\n", *id)
	return nil
}

func connectorAdd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("connector add", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	name := fs.String("name", "", "a name for this connector; it becomes the source id of its events")
	kind := fs.String("kind", "", "which connector: "+strings.Join(connect.Kinds(), ", "))
	url := fs.String("url", "", "where the audit log is read from")
	token := fs.String("token", "", "bearer token for the audit log, if it needs one")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || *name == "" || *kind == "" || *url == "" {
		return &usageError{"connector add needs --tenant, --name, --kind and --url"}
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	t, err := control.FindTenant(ctx, database, *tenant)
	if err != nil {
		return err
	}
	settings := map[string]string{"url": *url}
	if *token != "" {
		settings["token"] = *token
	}
	if err := connect.Add(ctx, database, connect.Config{Tenant: t.ID, Name: *name, Kind: *kind, Settings: settings}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "connector=%s\ntenant_id=%s\nkind=%s\nsource_id=%s\n", *name, t.ID, *kind, *name)
	return nil
}

func connectorList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("connector list", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name (default: all)")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	database, err := cfg.OpenDB(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	id := ""
	if *tenant != "" {
		t, err := control.FindTenant(ctx, database, *tenant)
		if err != nil {
			return err
		}
		id = t.ID
	}
	list, err := connect.List(ctx, database, id)
	if err != nil {
		return err
	}
	for _, c := range list {
		st, err := connect.StatusOf(ctx, database, c)
		if err != nil {
			return err
		}
		// The token is a secret and is never printed.
		fmt.Fprintf(stdout, "%s  %s  %s  %s  position=%q  events=%d\n", c.Tenant, c.Name, c.Kind, c.Settings["url"], st.Position, st.Events)
	}
	return nil
}

func connectorKinds(stdout io.Writer) error {
	for _, kind := range connect.Kinds() {
		c, _ := connect.Find(kind)
		m := c.Manifest()
		fmt.Fprintf(stdout, "%s\n  %s\n  emits: %s\n", m.Kind, m.Description, strings.Join(m.Emits, ", "))
		for _, blind := range m.CannotSee {
			fmt.Fprintf(stdout, "  cannot see: %s\n", blind)
		}
	}
	return nil
}
