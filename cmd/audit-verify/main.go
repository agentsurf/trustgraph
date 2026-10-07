// audit-verify checks the evidence log against signed checkpoints. The
// customer runs it. It needs only segments, checkpoints and a public key.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/agentsurf/trustgraph/internal/app"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/verify"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var cfg app.Config
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.DataDir, "data-dir", envOr("TRUSTGRAPH_DATA_DIR", "trustgraph-data"), "data directory, when the evidence log and anchor are not given [TRUSTGRAPH_DATA_DIR]")
	fs.StringVar(&cfg.Evidence, "evidence", os.Getenv("TRUSTGRAPH_EVIDENCE"), "evidence log: file://<dir> or s3://bucket?... [TRUSTGRAPH_EVIDENCE]")
	fs.StringVar(&cfg.Anchor, "anchor", os.Getenv("TRUSTGRAPH_ANCHOR"), "where to read checkpoints from: storage you own [TRUSTGRAPH_ANCHOR]")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	segmentsDir := fs.String("segments-dir", "", "check a local copy of the segments in place of the evidence log")
	keyFile := fs.String("public-key", "", "file holding the tenant's public key in hex (default: the key published in the anchor)")
	exportFile := fs.String("export", "", "check an export file made with proofs, in place of the evidence log")
	dump := fs.Bool("dump", false, "after verifying, print every sealed event as a line of JSON instead of the summary")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: audit-verify --tenant <id> [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *exportFile != "" {
		return verifyExport(ctx, *exportFile, *keyFile, &cfg, stdout, stderr)
	}
	if *tenant == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if err := cfg.Resolve(); err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}

	opts := verify.Options{Tenant: *tenant, SegmentsDir: *segmentsDir}
	var err error
	if opts.Anchor, err = cfg.OpenAnchor(ctx); err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}
	if *segmentsDir == "" {
		if opts.Evidence, err = cfg.OpenEvidence(ctx); err != nil {
			fmt.Fprintln(stderr, "audit-verify:", err)
			return 2
		}
	}
	if *keyFile != "" {
		raw, err := os.ReadFile(*keyFile)
		if err == nil {
			opts.PublicKey, err = seal.DecodePublicKey(raw)
		}
		if err != nil {
			fmt.Fprintf(stderr, "audit-verify: public key %s: %v\n", *keyFile, err)
			return 2
		}
	}

	var lines [][]byte
	if *dump {
		opts.EachLine = func(_ string, line []byte) { lines = append(lines, append([]byte{}, line...)) }
	}
	report, err := verify.Run(ctx, opts)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify: could not complete:", err)
		return 2
	}
	if !report.OK() {
		for _, p := range report.Problems {
			fmt.Fprintln(stderr, "FAIL ", p)
		}
		fmt.Fprintf(stderr, "verification FAILED for tenant %s: %s\n", report.Tenant, count(len(report.Problems), "problem", "problems"))
		return 1
	}
	if *dump {
		// Only what verified is printed: these lines are what was sealed.
		for _, line := range lines {
			fmt.Fprintf(stdout, "%s\n", line)
		}
		return 0
	}
	fmt.Fprintf(stdout, "tenant       %s\n", report.Tenant)
	fmt.Fprintf(stdout, "checkpoints  %d, each signature valid and chained to the one before\n", report.Checkpoints)
	fmt.Fprintf(stdout, "segments     %d, each matches its checkpoint\n", report.Segments)
	fmt.Fprintf(stdout, "events       %d sealed (%d marked as duplicates)\n", report.Events, report.Duplicates)
	fmt.Fprintf(stdout, "chain root   %s\n", report.ChainRoot)
	if n := len(report.Unsealed); n > 0 {
		fmt.Fprintf(stdout, "not sealed   %s accepted but not yet in a checkpoint\n", count(n, "segment", "segments"))
	}
	fmt.Fprintln(stdout, "verification passed")
	return 0
}

// verifyExport checks an export file against the tenant's public key.
func verifyExport(ctx context.Context, path, keyFile string, cfg *app.Config, stdout, stderr io.Writer) int {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}
	defer f.Close()
	var opts verify.ExportOptions
	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err == nil {
			opts.PublicKey, err = seal.DecodePublicKey(raw)
		}
		if err != nil {
			fmt.Fprintf(stderr, "audit-verify: public key %s: %v\n", keyFile, err)
			return 2
		}
	} else {
		// With no key given, the anchor is trusted for the key and for the
		// checkpoints themselves.
		if err := cfg.Resolve(); err != nil {
			fmt.Fprintln(stderr, "audit-verify:", err)
			return 2
		}
		if opts.Anchor, err = cfg.OpenAnchor(ctx); err != nil {
			fmt.Fprintln(stderr, "audit-verify:", err)
			return 2
		}
	}
	report, err := verify.Export(ctx, f, opts)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify: could not check the export:", err)
		return 2
	}
	if !report.OK() {
		for _, p := range report.Problems {
			fmt.Fprintln(stderr, "FAIL ", p)
		}
		fmt.Fprintf(stderr, "export verification FAILED: %s\n", count(len(report.Problems), "problem", "problems"))
		return 1
	}
	fmt.Fprintf(stdout, "tenant       %s\n", report.Tenant)
	fmt.Fprintf(stdout, "events       %d, each proved to be in a signed checkpoint\n", report.Events)
	fmt.Fprintf(stdout, "checkpoints  %d, each signature valid\n", report.Checkpoints)
	fmt.Fprintln(stdout, "export verification passed")
	return 0
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
