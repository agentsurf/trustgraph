// auditd is the audit service. One binary holds every role; with no settings
// it keeps everything in one data directory, so it runs with nothing else
// installed.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/agentsurf/trustgraph/internal/app"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/seal"
)

const usage = `usage: auditd <command> [flags]

Run the service
  all              every role in one process (the default for testing)
  ingest           accept events and write them to the evidence log
  sealer           seal accepted segments into signed checkpoints

Control plane
  tenant create    --name <name>
  tenant list
  emitter create   --tenant <id or name> --name <name> [--public-key <hex>]
  emitter revoke   --id <emitter id>
  keygen           --out <file>      make a collector signing key

Run "auditd <command> -h" for a command's flags.
`

func main() {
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
	case cmd == "all" || cmd == "ingest" || cmd == "sealer":
		err = serve(ctx, cmd, args[1:], stderr)
	case cmd == "tenant" && len(args) > 1 && args[1] == "create":
		err = tenantCreate(ctx, args[2:], stdout, stderr)
	case cmd == "tenant" && len(args) > 1 && args[1] == "list":
		err = tenantList(ctx, args[2:], stdout, stderr)
	case cmd == "emitter" && len(args) > 1 && args[1] == "create":
		err = emitterCreate(ctx, args[2:], stdout, stderr)
	case cmd == "emitter" && len(args) > 1 && args[1] == "revoke":
		err = emitterRevoke(ctx, args[2:], stdout, stderr)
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
	refresh := fs.Duration("credential-refresh", envDuration("TRUSTGRAPH_CREDENTIAL_REFRESH", 15*time.Second), "how often ingest reloads emitter credentials [TRUSTGRAPH_CREDENTIAL_REFRESH]")
	settle := fs.Duration("settle", envDuration("TRUSTGRAPH_SETTLE", 5*time.Second), "how old a segment must be before it is sealed [TRUSTGRAPH_SETTLE]")
	interval := fs.Duration("seal-interval", envDuration("TRUSTGRAPH_SEAL_INTERVAL", 2*time.Second), "how often the sealer looks for segments [TRUSTGRAPH_SEAL_INTERVAL]")
	lookback := fs.Duration("lookback", 2*time.Hour, "how far back each sealing pass lists; a full scan runs every 300 passes")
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
	evidence, err := cfg.OpenEvidence(ctx)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	stopHTTP := func() {}
	errs := make(chan error, 2)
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

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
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
