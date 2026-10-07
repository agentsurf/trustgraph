// audit-verify checks the evidence log against signed checkpoints. The
// customer runs it. It needs only segments, checkpoints and a public key.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/agentsurf/trustgraph/internal/app"
	"github.com/agentsurf/trustgraph/internal/evidencepack"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/ocsf"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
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
	ocsfFile := fs.String("ocsf", "", "check an OCSF export: one object per line, each with the attributes its OCSF class requires")
	packFile := fs.String("pack", "", "check a signed evidence pack, in place of the evidence log")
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
	if *ocsfFile != "" {
		return verifyOCSF(*ocsfFile, stdout, stderr)
	}
	if *packFile != "" {
		return verifyPack(ctx, *packFile, *keyFile, &cfg, stdout, stderr)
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
	if report.Tombstoned > 0 {
		fmt.Fprintf(stdout, "tombstones   %s removed under a retention rule, each with a signed tombstone in its place (%d events)\n",
			count(report.Tombstoned, "segment", "segments"), report.TombstonedEvents)
	}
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

// verifyPack checks a signed evidence pack: that it has not been changed
// since it was made, that the tenant's key signed it, and, when the anchor
// can be read, that the checkpoint it cites is the one that was anchored.
func verifyPack(ctx context.Context, path, keyFile string, cfg *app.Config, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}
	var given ed25519.PublicKey
	var anchor objstore.Store
	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err == nil {
			given, err = seal.DecodePublicKey(raw)
		}
		if err != nil {
			fmt.Fprintf(stderr, "audit-verify: public key %s: %v\n", keyFile, err)
			return 2
		}
	} else {
		if err := cfg.Resolve(); err != nil {
			fmt.Fprintln(stderr, "audit-verify:", err)
			return 2
		}
		if anchor, err = cfg.OpenAnchor(ctx); err != nil {
			fmt.Fprintln(stderr, "audit-verify:", err)
			return 2
		}
	}
	c, err := evidencepack.Verify(data, func(tenant, keyID string) (ed25519.PublicKey, error) {
		if given != nil {
			return given, nil
		}
		raw, err := anchor.Get(ctx, segment.PublicKeyKey(tenant, keyID))
		if err != nil {
			return nil, fmt.Errorf("the anchor has no public key %s for tenant %s: %w", keyID, tenant, err)
		}
		return seal.DecodePublicKey(raw)
	})
	if err != nil {
		fmt.Fprintln(stderr, "FAIL ", err)
		fmt.Fprintln(stderr, "pack verification FAILED")
		return 1
	}
	answer, _ := c.Body["answer"].(map[string]any)
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	events, _ := answer["events"].(map[string]any)
	cp, _ := events["checkpoint"].(map[string]any)
	checkpointLine := "none: nothing had been sealed"
	if cp != nil {
		seq, _ := cp["seq"].(float64)
		checkpointLine = fmt.Sprintf("%d, chain root %s", int64(seq), str(cp, "chain_root"))
		if anchor != nil {
			// The pack rests on a checkpoint. It must be the one in the anchor.
			raw, err := anchor.Get(ctx, segment.CheckpointKey(c.Tenant, int64(seq)))
			var anchored *seal.Checkpoint
			if err == nil {
				anchored, err = seal.ParseCheckpoint(raw)
			}
			switch {
			case err != nil:
				fmt.Fprintf(stderr, "FAIL  the pack cites checkpoint %d, which cannot be read from the anchor: %v\n", int64(seq), err)
				fmt.Fprintln(stderr, "pack verification FAILED")
				return 1
			case anchored.ChainRoot.String() != str(cp, "chain_root"):
				fmt.Fprintf(stderr, "FAIL  the pack cites checkpoint %d with chain root %s; the anchor holds %s\n", int64(seq), str(cp, "chain_root"), anchored.ChainRoot)
				fmt.Fprintln(stderr, "pack verification FAILED")
				return 1
			}
			checkpointLine += ", as anchored"
		}
	}
	fmt.Fprintf(stdout, "pack         %s\n", c.ID)
	fmt.Fprintf(stdout, "tenant       %s\n", c.Tenant)
	fmt.Fprintf(stdout, "question     %s\n", c.Question)
	fmt.Fprintf(stdout, "as of        %s\n", c.AsOf)
	if period, _ := answer["period"].(map[string]any); period != nil {
		fmt.Fprintf(stdout, "period       %s to %s\n", str(period, "from"), str(period, "to"))
	}
	if cov, _ := answer["coverage"].(map[string]any); cov != nil {
		fmt.Fprintf(stdout, "manifest     version %v\n", cov["manifest_version"])
		sources, _ := cov["sources"].([]any)
		for _, s := range sources {
			m, _ := s.(map[string]any)
			switch {
			case m["state"] == "gap":
				fmt.Fprintf(stdout, "  %-22s no data: %s\n", str(m, "source_id"), str(m, "gap_reason"))
			case str(m, "heard_through") == "":
				fmt.Fprintf(stdout, "  %-22s %s\n", str(m, "source_id"), str(m, "state"))
			default:
				fmt.Fprintf(stdout, "  %-22s %s, heard through %s\n", str(m, "source_id"), str(m, "state"), str(m, "heard_through"))
			}
		}
	}
	if events != nil {
		fmt.Fprintf(stdout, "events       %v in the period\n", events["total"])
	}
	fmt.Fprintf(stdout, "checkpoint   %s\n", checkpointLine)
	if answer["provisional"] == true {
		behind, _ := answer["behind"].([]any)
		var names []string
		for _, b := range behind {
			m, _ := b.(map[string]any)
			names = append(names, str(m, "source_id"))
		}
		fmt.Fprintf(stdout, "PROVISIONAL  not yet final: still waiting on %s\n", strings.Join(names, ", "))
	} else if _, has := answer["provisional"]; has {
		fmt.Fprintln(stdout, "final        every source was complete through the end of the period")
	}
	fmt.Fprintf(stdout, "signature    valid, key %s\n", c.KeyID)
	fmt.Fprintln(stdout, "pack verification passed")
	return 0
}

// verifyOCSF checks an OCSF export line by line.
func verifyOCSF(path string, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}
	perClass := map[string]int{}
	bad, total := 0, 0
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		total++
		var o map[string]any
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			fmt.Fprintf(stderr, "FAIL  line %d is not a JSON object: %v\n", i+1, err)
			bad++
			continue
		}
		if problems := ocsf.Validate(o); len(problems) > 0 {
			fmt.Fprintf(stderr, "FAIL  line %d: %s\n", i+1, strings.Join(problems, "; "))
			bad++
			continue
		}
		name, _ := o["class_name"].(string)
		perClass[name]++
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "OCSF validation FAILED: %d of %d objects\n", bad, total)
		return 1
	}
	names := make([]string, 0, len(perClass))
	for n := range perClass {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(stdout, "%-24s %d\n", n, perClass[n])
	}
	fmt.Fprintf(stdout, "OCSF %s: %d objects, each has the attributes its class requires\nOCSF validation passed\n", ocsf.Version, total)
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
