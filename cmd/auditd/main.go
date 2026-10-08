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
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/api"
	"github.com/agentsurf/trustgraph/internal/app"
	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/columnar"
	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/connect"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/agent"
	"github.com/agentsurf/trustgraph/internal/pack/iam"
	"github.com/agentsurf/trustgraph/internal/pack/platform"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/retention"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/ui"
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
                   [--staff --reason <why>] [--operator --reason <why>] [--reidentify --reason <why>]
  two-person       --tenant <id or name> --class <class> --field <field>   decrypting this field takes a second person
  grant list       --tenant <id or name>
  grant revoke     --id <grant id>

Pull connectors
  connector add    --tenant <id or name> --name <name> --kind <kind> --url <url> [--token <token>]
  connector list   [--tenant <id or name>]
  connector kinds                    the kinds this binary has, and what each cannot see

Coverage
  coverage show     --tenant <id or name> [--version <n>] [--json]   what the log can see, and what it cannot
  coverage declare  --tenant <id or name> --source <id> --arrives sdk|collector|connector|none
                    [--systems a,b] [--emits a,b] [--cannot-see "one; two"] [--gap-reason <reason>]
                    [--expected-per-hour <n>] [--horizon <duration>] [--intermittent] [--note <why>]
  coverage remove   --tenant <id or name> --source <id> [--note <why>]
  coverage versions --tenant <id or name>

Retention
  retention set     --tenant <id or name> --class execution|payload|derived --keep <duration>
  retention show    --tenant <id or name>
  retention run     --tenant <id or name>      remove what the rules no longer keep, leaving signed tombstones
  hold place        --tenant <id or name> --from <time> --to <time> --reason <why>
  hold release      --tenant <id or name> --id <hold id>
  hold list         --tenant <id or name>

Join quality
  calibration       --tenant <id or name>   how often each inferred join was right, where an exact join settled it

Views
  rebuild          --tenant <id or name>    empty the index and refill it from the evidence log
  project          --tenant <id or name>    write the columnar projection (Parquet) and check it against the index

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
	pack.MustRegister(agent.Pack{}, iam.Pack{}, platform.Pack{})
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
	case cmd == "retention" && len(args) > 1:
		err = retentionCommand(ctx, args[1], args[2:], stdout, stderr)
	case cmd == "hold" && len(args) > 1:
		err = holdCommand(ctx, args[1], args[2:], stdout, stderr)
	case cmd == "two-person":
		err = twoPerson(ctx, args[1:], stdout, stderr)
	case cmd == "project":
		err = project(ctx, args[1:], stdout, stderr)
	case cmd == "calibration":
		err = calibrationReport(ctx, args[1:], stdout, stderr)
	case cmd == "coverage" && len(args) > 1 && args[1] == "show":
		err = coverageShow(ctx, args[2:], stdout, stderr)
	case cmd == "coverage" && len(args) > 1 && args[1] == "declare":
		err = coverageDeclare(ctx, args[2:], stdout, stderr)
	case cmd == "coverage" && len(args) > 1 && args[1] == "remove":
		err = coverageRemove(ctx, args[2:], stdout, stderr)
	case cmd == "coverage" && len(args) > 1 && args[1] == "versions":
		err = coverageVersions(ctx, args[2:], stdout, stderr)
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
	checkEvery := fs.Duration("check-every", envDuration("TRUSTGRAPH_CHECK_EVERY", 30*time.Second), "how often a connector records that it read a source to its end [TRUSTGRAPH_CHECK_EVERY]")
	coverageFlags(fs)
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
			Grace: *grace, SilentAfter: *silentAfter, Sampled: map[string]bool{},
		}
		if reg, err := cfg.OpenRegistry(); err == nil {
			for _, c := range reg.All() {
				if !c.Sampling.None && c.Sampling.Rate < 1 {
					s.Sampled[c.Name] = true
				}
			}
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
		local := &ingest.Local{Registry: reg, Store: evidence, SourceID: "audit-connectors", Instance: "connectors-" + contract.NewUUIDv7(time.Now())}
		runner := &connect.Runner{DB: database, Log: log, Recorder: local, Checks: local, CheckEvery: *checkEvery}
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
		srv := &api.Server{DB: database, Evidence: evidence, Recorder: recorder, Log: log, Registry: reg}
		srv.ReidentifyKey = func(tenant string) (*[redact.KeySize]byte, *[redact.KeySize]byte, error) {
			return redact.LoadKeyFile(cfg.KeysDir, tenant)
		}
		// Evidence packs are signed with the tenant's key. An API that
		// cannot reach the keys still serves every other read.
		// The console: pages for people, served beside the API. It reaches
		// the data only through the API's own grant check and record.
		console := &ui.Console{API: srv, DB: database, Registry: reg}
		if signer, err := cfg.OpenSigner(); err == nil {
			srv.Signer = signer
			console.PublicKey = signer.PublicKey
		} else {
			log.Warn("evidence packs cannot be signed by this process", "error", err)
		}
		mux := http.NewServeMux()
		mux.Handle("/console", console.Handler())
		mux.Handle("/console/", console.Handler())
		mux.Handle("/", srv.Handler())
		httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		log.Info("the read API is listening", "address", apiLn.Addr().String(), "console", "http://"+apiLn.Addr().String()+"/console/")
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
	reidentify := fs.Bool("reidentify", false, "the grantee may also decrypt sensitive fields, one at a time, each recorded")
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
	case (*staff && *operator) || (*staff && *reidentify) || (*operator && *reidentify):
		return &usageError{"a grant is one of --staff, --operator or --reidentify, not both"}
	case *reidentify:
		kind = access.KindReidentify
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
		case coverage.KindSilent:
			why := fmt.Sprintf("it has not been heard from since %v", f.Body["last_heard"])
			if f.Body["reason"] == "below_expected_volume" {
				why = fmt.Sprintf("it is heard from, but sent %v events where it normally sends %v an hour", f.Body["received_in_window"], f.Body["expected_per_hour"])
			}
			fmt.Fprintf(stdout, "%s  silent_source  source %s has gone quiet: %s (%v)  [%s]\n", f.ID, f.Subject, why, f.Body["reason"], state)
		case view.KindCorrection:
			was, _ := f.Body["was"].(map[string]any)
			is, _ := f.Body["is"].(map[string]any)
			reads, _ := f.Body["reads_answered_with_the_old_edge"].([]any)
			fmt.Fprintf(stdout, "%s  correction  event %s was linked to %v by %v (confidence %.2f) and is now linked to %v by %v: %v; %d earlier reads were answered with the old link  [%s]\n",
				f.ID, f.Subject, was["from"], was["method"], was["confidence"], is["from"], is["method"], f.Body["reason"], len(reads), state)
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

// coverageFlags adds the settings that decide when a source is silent and
// when an answer is final. Every role and report must use the same values,
// so they come from the environment as well as from flags.
func coverageFlags(fs *flag.FlagSet) {
	coverage.Config.SilentAfter = envDuration("TRUSTGRAPH_SOURCE_SILENT_AFTER", time.Hour)
	coverage.Config.DefaultHorizon = envDuration("TRUSTGRAPH_DEFAULT_HORIZON", 5*time.Minute)
	coverage.Config.VolumeWindow = envDuration("TRUSTGRAPH_VOLUME_WINDOW", time.Hour)
	fs.DurationVar(&coverage.Config.SilentAfter, "source-silent-after", coverage.Config.SilentAfter, "how long a source may go unheard before it is a silence finding [TRUSTGRAPH_SOURCE_SILENT_AFTER]")
	fs.DurationVar(&coverage.Config.DefaultHorizon, "default-horizon", coverage.Config.DefaultHorizon, "how long after an event happens it may still be on its way, for a source that declares nothing [TRUSTGRAPH_DEFAULT_HORIZON]")
	fs.DurationVar(&coverage.Config.VolumeWindow, "volume-window", coverage.Config.VolumeWindow, "the window received volume is compared with expected volume over [TRUSTGRAPH_VOLUME_WINDOW]")
}

func coverageShow(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("coverage show", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	version := fs.Int("version", 0, "print this version of the manifest, as it was declared")
	asJSON := fs.Bool("json", false, "print as JSON")
	coverageFlags(fs)
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"coverage show needs --tenant"}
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
	if *version > 0 {
		var m coverage.Manifest
		var found bool
		err := database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
			m, found, err = coverage.Version(ctx, tx, t.ID, *version)
			return err
		})
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("the manifest has no version %d", *version)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(m)
	}
	var res *coverage.Result
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		res, err = coverage.Report(ctx, tx, t.ID, time.Now())
		return err
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res.Map())
	}
	fmt.Fprintf(stdout, "coverage manifest version %d", res.Manifest.Version)
	if res.Manifest.Version == 0 {
		fmt.Fprint(stdout, ": nothing has been declared")
	}
	fmt.Fprintln(stdout)
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "source\tarrives\tstate\tevents\theard through\thorizon\tdelay p95")
	for _, s := range res.Sources {
		name := s.SourceID
		if s.Own {
			name += " (the service's own)"
		} else if !s.Declared {
			name += " (not in the manifest)"
		}
		if s.IsGap() {
			fmt.Fprintf(w, "%s\t%s\tno data: %s\t\t\t\t\n", name, s.Arrives, s.GapReason)
			continue
		}
		delay := "-"
		if s.Samples > 0 {
			delay = time.Duration(s.DelayP95 * float64(time.Second)).Round(time.Millisecond).String()
		}
		heard := s.Watermark
		if heard == "" {
			heard = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", name, s.Arrives, s.State, s.Events, heard,
			time.Duration(s.Horizon*float64(time.Second)).Round(time.Millisecond), delay)
	}
	w.Flush()
	for _, s := range res.Sources {
		for _, blind := range s.CannotSee {
			fmt.Fprintf(stdout, "  %s cannot see: %s\n", s.SourceID, blind)
		}
	}
	return nil
}

func coverageDeclare(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("coverage declare", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	source := fs.String("source", "", "the source id its events carry; for a system nothing arrives from, the system's name")
	arrives := fs.String("arrives", "", "how its events arrive: sdk, collector, connector, or none")
	systems := fs.String("systems", "", "external systems this source reports on, comma separated")
	emits := fs.String("emits", "", "classes it emits, comma separated")
	cannotSee := fs.String("cannot-see", "", "what it cannot tell you, separated by semicolons")
	gapReason := fs.String("gap-reason", "", "with --arrives none, why there is no data: "+strings.Join(coverage.GapReasons, ", "))
	expected := fs.Float64("expected-per-hour", 0, "events an hour it normally sends")
	horizon := fs.Duration("horizon", 0, "how long after an event happens it may still be on its way")
	intermittent := fs.Bool("intermittent", false, "it runs now and then; its silence is not a finding")
	by := fs.String("by", envOr("USER", "operator"), "who is making the change")
	note := fs.String("note", "", "why")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || *source == "" || *arrives == "" {
		return &usageError{"coverage declare needs --tenant, --source and --arrives"}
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
	entry := coverage.Source{
		SourceID: *source, Arrives: *arrives, Systems: splitList(*systems), Emits: splitList(*emits), GapReason: *gapReason,
		ExpectedPerHour: *expected, HorizonSeconds: horizon.Seconds(), Intermittent: *intermittent,
	}
	for _, part := range strings.Split(*cannotSee, ";") {
		if part = strings.TrimSpace(part); part != "" {
			entry.CannotSee = append(entry.CannotSee, part)
		}
	}
	var m coverage.Manifest
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		m, err = coverage.Declare(ctx, tx, t.ID, entry, *by, *note, time.Now())
		return err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "source=%s\nmanifest_version=%d\n", *source, m.Version)
	return nil
}

func coverageRemove(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("coverage remove", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	source := fs.String("source", "", "the source to take out of the manifest")
	by := fs.String("by", envOr("USER", "operator"), "who is making the change")
	note := fs.String("note", "", "why")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || *source == "" {
		return &usageError{"coverage remove needs --tenant and --source"}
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
	var m coverage.Manifest
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		m, err = coverage.Remove(ctx, tx, t.ID, *source, *by, *note, time.Now())
		return err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "removed=%s\nmanifest_version=%d\n", *source, m.Version)
	return nil
}

func coverageVersions(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("coverage versions", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"coverage versions needs --tenant"}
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
	return database.TenantTx(ctx, t.ID, func(tx *db.Tx) error {
		for v := 1; ; v++ {
			m, found, err := coverage.Version(ctx, tx, t.ID, v)
			if err != nil || !found {
				return err
			}
			fmt.Fprintf(stdout, "%d  %s  %s  %d sources  %s\n", m.Version, m.CreatedAt, m.CreatedBy, len(m.Sources), m.Note)
		}
	})
}

// calibrationReport prints how often each inferred join method was right.
func calibrationReport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("calibration", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"calibration needs --tenant"}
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
	var report map[string]any
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		report, err = chain.Calibration(ctx, tx, t.ID, time.Now())
		return err
	})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "method\tlinks made\tsettled by an exact join\tright\taccuracy\tmean confidence stated")
	for _, m := range report["methods"].([]any) {
		row := m.(map[string]any)
		accuracy, stated := "-", "-"
		if a, ok := row["accuracy"].(float64); ok {
			accuracy, stated = fmt.Sprintf("%.2f", a), fmt.Sprintf("%.2f", row["mean_stated_confidence"])
		}
		fmt.Fprintf(w, "%v\t%v\t%v\t%v\t%s\t%s\n", row["method"], row["links"], row["cases"], row["correct"], accuracy, stated)
	}
	w.Flush()
	fmt.Fprintln(stdout, "A link is scored only when an exact join later settled it. A method whose accuracy is below the confidence it states needs retuning.")
	return nil
}

// ownRecorder writes the service's own events for a command that changes
// what is kept.
func ownRecorder(cfg *app.Config, evidence objstore.Store) (*ingest.Local, error) {
	reg, err := cfg.OpenRegistry()
	if err != nil {
		return nil, err
	}
	return &ingest.Local{Registry: reg, Store: evidence, SourceID: "audit-retention", Instance: "retention-" + contract.NewUUIDv7(time.Now())}, nil
}

func retentionCommand(ctx context.Context, what string, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("retention "+what, stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	class := fs.String("class", "", "retention class: execution, payload or derived")
	keep := fs.Duration("keep", 0, "how long to keep it, such as 720h")
	by := fs.String("by", envOr("USER", "operator"), "who is doing this")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || (what != "set" && what != "show" && what != "run") {
		return &usageError{"usage: auditd retention set|show|run --tenant <id or name>"}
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
	switch what {
	case "set":
		if *class == "" || *keep == 0 {
			return &usageError{"retention set needs --class and --keep"}
		}
		r, err := retention.SetRule(ctx, database, t.ID, *class, *keep, *by, time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "class=%s\nkeep=%s\nrule_version=%d\n", r.Class, r.Keep, r.Version)
	case "show":
		rules, err := retention.Rules(ctx, database, t.ID)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, "control    kept whole; never sampled, never removed")
		for _, r := range rules {
			fmt.Fprintf(stdout, "%-10s kept for %s  (rule version %d, set by %s at %s)\n", r.Class, r.Keep, r.Version, r.SetBy, r.SetAt)
		}
	case "run":
		evidence, err := cfg.OpenEvidence(ctx)
		if err != nil {
			return err
		}
		signer, err := cfg.OpenSigner()
		if err != nil {
			return err
		}
		rec, err := ownRecorder(&cfg, evidence)
		if err != nil {
			return err
		}
		job := &retention.Job{DB: database, Evidence: evidence, Signer: signer, Recorder: rec, Now: time.Now}
		res, err := job.Run(ctx, t.ID, *by)
		if res != nil {
			for _, k := range res.Held {
				fmt.Fprintf(stdout, "held      %s  (a legal hold covers it; the refusal is recorded)\n", k)
			}
			for _, k := range res.Deleted {
				fmt.Fprintf(stdout, "removed   %s  (a signed tombstone stands in its place)\n", k)
			}
			fmt.Fprintf(stdout, "retention: removed %d segments holding %d events; %d kept under hold\n", len(res.Deleted), res.Events, len(res.Held))
		}
		return err
	}
	return nil
}

func holdCommand(ctx context.Context, what string, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("hold "+what, stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	from := fs.String("from", "", "the hold covers evidence sealed from this time")
	to := fs.String("to", "", "to this time")
	reason := fs.String("reason", "", "why the hold is placed")
	id := fs.String("id", "", "the hold to release")
	by := fs.String("by", envOr("USER", "operator"), "who is doing this")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || (what != "place" && what != "release" && what != "list") {
		return &usageError{"usage: auditd hold place|release|list --tenant <id or name>"}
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
	if what == "list" {
		holds, err := retention.Holds(ctx, database, t.ID, false)
		for _, h := range holds {
			state := "active"
			if h.ReleasedAt != "" {
				state = "released " + h.ReleasedAt + " by " + h.ReleasedBy
			}
			fmt.Fprintf(stdout, "%s  %s to %s  %q  placed by %s  [%s]\n", h.ID, h.From, h.To, h.Reason, h.PlacedBy, state)
		}
		return err
	}
	evidence, err := cfg.OpenEvidence(ctx)
	if err != nil {
		return err
	}
	rec, err := ownRecorder(&cfg, evidence)
	if err != nil {
		return err
	}
	if what == "release" {
		if *id == "" {
			return &usageError{"hold release needs --id"}
		}
		if err := retention.ReleaseHold(ctx, database, rec, t.ID, *id, *by, time.Now()); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "released=%s\n", *id)
		return nil
	}
	if !contract.IsTimestamp(*from) || !contract.IsTimestamp(*to) {
		return &usageError{"hold place needs --from and --to as RFC 3339 UTC times ending in Z, and --reason"}
	}
	f, _ := time.Parse(time.RFC3339Nano, *from)
	u, _ := time.Parse(time.RFC3339Nano, *to)
	h, err := retention.PlaceHold(ctx, database, rec, t.ID, f, u, *reason, *by, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "hold_id=%s\n", h.ID)
	return nil
}

// twoPerson marks a sensitive field as one that takes two people to decrypt.
func twoPerson(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("two-person", stderr, &cfg)
	tenant := fs.String("tenant", "", "tenant id or name")
	class := fs.String("class", "", "the class")
	field := fs.String("field", "", "the sensitive field")
	by := fs.String("by", envOr("USER", "operator"), "who is setting this")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" || *class == "" || *field == "" {
		return &usageError{"two-person needs --tenant, --class and --field"}
	}
	reg, err := cfg.OpenRegistry()
	if err != nil {
		return err
	}
	sensitive := false
	for _, c := range reg.All() {
		for _, f := range c.Sensitive {
			sensitive = sensitive || (c.Name == *class && f == *field)
		}
	}
	if !sensitive {
		return fmt.Errorf("%s has no sensitive field %q: only a field the registry marks sensitive is encrypted", *class, *field)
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
	err = database.ControlTx(ctx, func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `insert into two_person_fields (tenant_id, class, field, set_by, set_at) values (?, ?, ?, ?, ?) on conflict (tenant_id, class, field) do nothing`,
			t.ID, *class, *field, *by, contract.FormatSortable(time.Now()))
		return err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "class=%s\nfield=%s\ntwo_person=true\n", *class, *field)
	return nil
}

// project writes a tenant's columnar projection and checks it against the
// index on the fixed query set.
func project(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var cfg app.Config
	fs := newFlags("project", stderr, &cfg)
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id or name [TRUSTGRAPH_TENANT]")
	out := fs.String("out", "", "directory for the Parquet files (default: columnar/ in the data directory)")
	if err := parse(fs, args, &cfg); err != nil {
		return err
	}
	if *tenant == "" {
		return &usageError{"project needs --tenant"}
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
	dir := *out
	if dir == "" {
		dir = filepath.Join(cfg.DataDir, "columnar")
	}
	var n int
	var diffs []string
	err = database.TenantTx(ctx, t.ID, func(tx *db.Tx) (err error) {
		if n, err = columnar.Project(ctx, tx, t.ID, dir); err != nil {
			return err
		}
		diffs, err = columnar.Agree(ctx, tx, t.ID, dir)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "file=%s\nevents=%d\n", columnar.File(dir, t.ID), n)
	for _, d := range diffs {
		fmt.Fprintln(stdout, "DIFFERS  "+d)
	}
	if len(diffs) > 0 {
		return fmt.Errorf("the columnar store and the index disagree on %d of %d queries", len(diffs), len(columnar.Queries))
	}
	fmt.Fprintf(stdout, "the columnar store and the index agree on all %d fixed queries\n", len(columnar.Queries))
	return nil
}
