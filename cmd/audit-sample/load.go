package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/agentsurf/trustgraph/internal/app"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/verify"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// seqSpan is an inclusive run of sequence numbers given on the command line.
type seqSpan struct{ first, last int64 }

func (s seqSpan) has(n int64) bool { return s.first > 0 && n >= s.first && n <= s.last }

func parseSpan(text string) (seqSpan, error) {
	if text == "" {
		return seqSpan{}, nil
	}
	a, b, ok := strings.Cut(text, "-")
	if !ok {
		b = a
	}
	first, err1 := strconv.ParseInt(a, 10, 64)
	last, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || first < 1 || last < first {
		return seqSpan{}, fmt.Errorf("%q is not a sequence range such as 41-45", text)
	}
	return seqSpan{first, last}, nil
}

// ledgerLine is one line of the emitter's own account of what it did. The
// accounting check compares it with what the service sealed.
type ledgerLine struct {
	// The first line names the run.
	Instance string `json:"instance,omitempty"`
	Tenant   string `json:"tenant,omitempty"`
	// Every other line is one event.
	Class string `json:"class,omitempty"`
	Seq   int64  `json:"seq,omitempty"`
	// Recorded is true when the collector took the event.
	Recorded bool   `json:"recorded,omitempty"`
	Error    string `json:"error,omitempty"`
	// Withheld marks an event the run deliberately lost or had refused.
	Withheld string `json:"withheld,omitempty"`
	// The last line of a run that ended cleanly.
	Finished bool `json:"finished,omitempty"`
}

type ledger struct {
	mu sync.Mutex
	f  *os.File
}

func (l *ledger) write(line ledgerLine) {
	if l == nil || l.f == nil {
		return
	}
	raw, _ := json.Marshal(line)
	l.mu.Lock()
	l.f.Write(append(raw, '\n'))
	l.mu.Unlock()
}

// load runs a steady stream of events through the SDK and the collector, and
// keeps a ledger of what the emitter itself saw happen to each.
func load(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample load", flag.ContinueOnError)
	fs.SetOutput(stderr)
	count := fs.Int("count", 100, "events to emit, alternating sample.action (fail-closed) and sample.view (fail-open)")
	collector := fs.String("collector", envOr("TRUSTGRAPH_COLLECTOR", "http://127.0.0.1:4318"), "the local collector [TRUSTGRAPH_COLLECTOR]")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	instance := fs.String("instance", "", "emitter instance name (default: a new one per run)")
	rate := fs.Int("rate", 0, "events per second (default: as fast as the collector answers)")
	heartbeat := fs.Duration("heartbeat", time.Second, "how often to send a heartbeat")
	ledgerPath := fs.String("ledger", "", "file to record what happened to each event, for audit-sample account")
	withhold := fs.String("withhold", "", "sample.action sequence numbers to lose silently, such as 41-45: a loss the service should find")
	refuse := fs.String("refuse", "", "sample.view sequence numbers to send to ingest in a form it must refuse, such as 21-25 (needs TRUSTGRAPH_ENDPOINT and TRUSTGRAPH_TOKEN)")
	noClose := fs.Bool("no-close", false, "end without the final heartbeat, as a killed process would")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	lost, err1 := parseSpan(*withhold)
	refused, err2 := parseSpan(*refuse)
	if err := errors.Join(err1, err2); err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	if *count < 1 {
		fmt.Fprintln(stderr, "audit-sample: --count must be at least 1")
		return 2
	}
	endpoint, token := envOr("TRUSTGRAPH_ENDPOINT", ""), os.Getenv("TRUSTGRAPH_TOKEN")
	if refused.first > 0 && (endpoint == "" || token == "") {
		fmt.Fprintln(stderr, "audit-sample: --refuse posts to ingest and needs TRUSTGRAPH_ENDPOINT and TRUSTGRAPH_TOKEN")
		return 2
	}

	var book *ledger
	if *ledgerPath != "" {
		f, err := os.OpenFile(*ledgerPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintln(stderr, "audit-sample: the ledger file must not exist yet:", err)
			return 2
		}
		defer f.Close()
		book = &ledger{f: f}
	}
	var mu sync.Mutex
	recorded := map[string]int{}
	failed := map[string]int{}
	em, err := audit.NewEmitter(audit.Config{
		Tenant: *tenant, SourceID: "audit-sample", Endpoint: *collector, Instance: *instance, HeartbeatInterval: *heartbeat,
		FaultWithhold: func(class string, seq int64) bool {
			which := ""
			switch {
			case class == "sample.action" && lost.has(seq):
				which = "lost"
			case class == "sample.view" && refused.has(seq):
				which = "refused"
			default:
				return false
			}
			book.write(ledgerLine{Class: class, Seq: seq, Withheld: which})
			return true
		},
		Trace: func(class string, seq int64, _ string, err error) {
			if class != "sample.action" && class != "sample.view" {
				return
			}
			line := ledgerLine{Class: class, Seq: seq, Recorded: err == nil}
			mu.Lock()
			if err != nil {
				line.Error = err.Error()
				failed[class]++
			} else {
				recorded[class]++
			}
			mu.Unlock()
			book.write(line)
		},
	})
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	book.write(ledgerLine{Instance: em.Instance(), Tenant: *tenant})
	fmt.Fprintf(stdout, "instance %s\n", em.Instance())

	who := []audit.Principal{{Kind: "human", ID: "alice@example.test", System: "okta"}, {Kind: "service", ID: "audit-sample"}}
	ctx = audit.WithCorrelation(ctx, audit.NewChain())
	var pause time.Duration
	if *rate > 0 {
		pause = time.Second / time.Duration(*rate)
	}
	issued := map[string]int64{}
	for i := 0; i < *count && ctx.Err() == nil; i++ {
		if i%2 == 0 {
			issued["sample.action"]++
			// Fail-closed: a failure means the action does not run. The load
			// carries on to the next one.
			em.SampleAction(ctx, audit.SampleActionParams{
				Core:      audit.Core{Principal: who, Outcome: "attempted", Resource: fmt.Sprintf("account-%d", i), Authority: "grant-sample"},
				Operation: "transfer",
			})
		} else {
			issued["sample.view"]++
			seq := issued["sample.view"]
			em.SampleView(ctx, audit.SampleViewParams{Core: audit.Core{Principal: who, Outcome: "succeeded"}, Page: fmt.Sprintf("/accounts/%d", i)})
			if refused.has(seq) {
				// The same instance, class and number, in a form ingest must
				// refuse, so its refusal record accounts for the number.
				if err := sendRefusable(ctx, endpoint, token, *tenant, em.Instance(), seq); err != nil {
					fmt.Fprintln(stderr, "audit-sample:", err)
				}
			}
		}
		if pause > 0 {
			time.Sleep(pause)
		}
	}
	if *noClose {
		// Let what is queued go out, then leave without saying goodbye.
		time.Sleep(300 * time.Millisecond)
	} else {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := em.Close(closeCtx); err != nil {
			fmt.Fprintln(stderr, "audit-sample:", err)
		}
		cancel()
		book.write(ledgerLine{Finished: true})
	}
	mu.Lock()
	defer mu.Unlock()
	fmt.Fprintf(stdout, "sample.action (fail-closed): issued %d, recorded %d, not recorded %d\n", issued["sample.action"], recorded["sample.action"], failed["sample.action"])
	fmt.Fprintf(stdout, "sample.view (fail-open): issued %d, handed off %d, dropped %d\n", issued["sample.view"], recorded["sample.view"], em.Dropped())
	if lost.first > 0 {
		fmt.Fprintf(stdout, "deliberately lost: sample.action %d-%d\n", lost.first, lost.last)
	}
	if refused.first > 0 {
		fmt.Fprintf(stdout, "deliberately sent to be refused: sample.view %d-%d\n", refused.first, refused.last)
	}
	return 0
}

// sendRefusable posts, straight to ingest, a sample.view event that carries a
// field its class does not have.
func sendRefusable(ctx context.Context, endpoint, token, tenant, instance string, seq int64) error {
	d, err := audit.SampleView(audit.SampleViewParams{
		Core: audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "audit-sample"}}, Outcome: "succeeded"}, Page: "/refused",
	})
	if err != nil {
		return err
	}
	ev := d.Map()
	now := time.Now()
	ev[contract.FieldID] = contract.NewUUIDv7(now)
	ev[contract.FieldTenant] = tenant
	ev[contract.FieldSourceID] = "audit-sample"
	ev[contract.FieldEmitterInstance] = instance
	ev[contract.FieldEmitterSeq] = seq
	ev[contract.FieldEventTime] = contract.FormatTime(now)
	ev[contract.FieldExtension].(map[string]any)["not_in_the_class"] = "x"
	_, rejected, _, err := post(ctx, endpoint, token, []map[string]any{ev}, false)
	if err == nil && rejected != 1 {
		err = errors.New("ingest accepted an event it should have refused")
	}
	return err
}

// account checks the accounting identity for one run: every sequence number
// the emitter issued for a fail-closed class is either sealed, or named in a
// refusal or drop record. It compares the emitter's own ledger with the
// verified evidence log.
func account(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var cfg app.Config
	fs := flag.NewFlagSet("audit-sample account", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.DataDir, "data-dir", envOr("TRUSTGRAPH_DATA_DIR", "trustgraph-data"), "data directory [TRUSTGRAPH_DATA_DIR]")
	fs.StringVar(&cfg.Evidence, "evidence", os.Getenv("TRUSTGRAPH_EVIDENCE"), "evidence log [TRUSTGRAPH_EVIDENCE]")
	fs.StringVar(&cfg.Anchor, "anchor", os.Getenv("TRUSTGRAPH_ANCHOR"), "anchor [TRUSTGRAPH_ANCHOR]")
	ledgerPath := fs.String("ledger", "", "the ledger written by audit-sample load")
	wait := fs.Duration("wait", 30*time.Second, "how long to wait for events still on their way to be sealed")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *ledgerPath == "" {
		fmt.Fprintln(stderr, "audit-sample: account needs --ledger")
		return 2
	}
	f, err := os.Open(*ledgerPath)
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	defer f.Close()

	var head ledgerLine
	finished := false
	type fate struct {
		recorded bool
		withheld string
		seen     bool
	}
	issued := map[string]map[int64]*fate{}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		var line ledgerLine
		if err := json.Unmarshal(scan.Bytes(), &line); err != nil {
			continue // a line cut short by a kill
		}
		switch {
		case line.Instance != "":
			head = line
		case line.Finished:
			finished = true
		case line.Class != "":
			if issued[line.Class] == nil {
				issued[line.Class] = map[int64]*fate{}
			}
			issued[line.Class][line.Seq] = &fate{recorded: line.Recorded, withheld: line.Withheld}
		}
	}
	if head.Instance == "" {
		fmt.Fprintln(stderr, "audit-sample: the ledger does not name its run")
		return 2
	}

	if err := cfg.Resolve(); err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	opts := verify.Options{Tenant: head.Tenant}
	if opts.Anchor, err = cfg.OpenAnchor(ctx); err == nil {
		opts.Evidence, err = cfg.OpenEvidence(ctx)
	}
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	// What the service sealed for this instance, and what its records say
	// was refused or dropped.
	sealed := map[string]map[int64]bool{}
	explained := map[string]map[int64]string{}
	mark := func(class string, first, last int64, why string) {
		if explained[class] == nil {
			explained[class] = map[int64]string{}
		}
		for n := first; n <= last && n-first < 1_000_000; n++ {
			explained[class][n] = why
		}
	}
	opts.EachLine = func(_ string, raw []byte) {
		v, err := contract.ParseJSON(raw)
		ev, _ := v.(map[string]any)
		if err != nil || ev == nil {
			return
		}
		class, _ := ev[contract.FieldClass].(string)
		ext, _ := ev[contract.FieldExtension].(map[string]any)
		num := func(k string) int64 { n, _ := ext[k].(float64); return int64(n) }
		switch {
		case class == "audit.refusal" && ext["emitter_instance"] == head.Instance:
			c, _ := ext["refused_class"].(string)
			mark(c, num("refused_seq"), num("refused_seq"), "refused")
		case class == "audit.drop" && ext["emitter_instance"] == head.Instance:
			c, _ := ext["dropped_class"].(string)
			mark(c, num("first_seq"), num("last_seq"), "dropped")
		case ev[contract.FieldEmitterInstance] == head.Instance:
			if sealed[class] == nil {
				sealed[class] = map[int64]bool{}
			}
			seq, _ := ev[contract.FieldEmitterSeq].(float64)
			sealed[class][int64(seq)] = true
		}
	}
	// Events may still be in the collector's spool or waiting to be sealed.
	// Read the evidence log again until everything is accounted for, or the
	// wait is over.
	deadline := time.Now().Add(*wait)
	for {
		sealed, explained = map[string]map[int64]bool{}, map[string]map[int64]string{}
		report, err := verify.Run(ctx, opts)
		if err != nil {
			fmt.Fprintln(stderr, "audit-sample: could not read the evidence log:", err)
			return 2
		}
		if !report.OK() && !strings.Contains(report.Problems[0], "no checkpoints") {
			fmt.Fprintf(stderr, "audit-sample: the evidence log does not verify: %s\n", report.Problems[0])
			return 1
		}
		// Other emitters, such as the connectors, keep writing, so there
		// is always something waiting to be sealed. Only this run's own
		// events are waited for.
		pending := false
		for class, seqs := range issued {
			for seq, f := range seqs {
				if f.withheld != "lost" && !sealed[class][seq] && explained[class][seq] == "" {
					pending = true
				}
			}
		}
		if !pending || time.Now().After(deadline) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}

	fmt.Fprintf(stdout, "instance %s", head.Instance)
	if !finished {
		fmt.Fprint(stdout, "  (the run did not end cleanly: it was killed)")
	}
	fmt.Fprintln(stdout)
	classes := make([]string, 0, len(issued))
	for c := range issued {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "class\tissued\tsealed\trefused\tdropped\tunaccounted\tacknowledged but not sealed")
	problems := 0
	var notes []string
	for _, class := range classes {
		failClosed := class == "sample.action"
		var nSealed, nRefused, nDropped, nMissing, nBroken int
		var missing []int64
		for seq, f := range issued[class] {
			switch {
			case sealed[class][seq]:
				nSealed++
			case explained[class][seq] == "refused":
				nRefused++
			case explained[class][seq] == "dropped":
				nDropped++
			default:
				nMissing++
				missing = append(missing, seq)
				if f.recorded {
					nBroken++
				}
			}
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", class, len(issued[class]), nSealed, nRefused, nDropped, nMissing, nBroken)
		sort.Slice(missing, func(i, j int) bool { return missing[i] < missing[j] })
		deliberate := 0
		for _, seq := range missing {
			if issued[class][seq].withheld != "" {
				deliberate++
			}
		}
		switch {
		case nBroken > 0:
			problems++
			notes = append(notes, fmt.Sprintf("%s: %d events were acknowledged and are not in the evidence log. This must never happen.", class, nBroken))
		case nMissing > 0 && deliberate == nMissing:
			notes = append(notes, fmt.Sprintf("%s: %s unaccounted for, all deliberately withheld by this run (%s). The service should raise a loss finding.", class, plural(nMissing, "number is", "numbers are"), spans(missing)))
		case nMissing > 0 && failClosed:
			problems++
			notes = append(notes, fmt.Sprintf("%s: %s unaccounted for (%s).", class, plural(nMissing, "number is", "numbers are"), spans(missing)))
		case nMissing > 0:
			notes = append(notes, fmt.Sprintf("%s: %s unaccounted for (%s). It is fail-open: events not yet handed off when a process dies are lost without trace, and that is accepted.", class, plural(nMissing, "number is", "numbers are"), spans(missing)))
		}
	}
	w.Flush()
	for _, n := range notes {
		fmt.Fprintln(stdout, n)
	}
	if problems > 0 {
		fmt.Fprintln(stdout, "the accounting identity does NOT hold")
		return 1
	}
	fmt.Fprintln(stdout, "the accounting identity holds: every fail-closed event issued is sealed, refused or reported dropped")
	return 0
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// spans renders sorted numbers as runs, such as "41-45, 60".
func spans(sorted []int64) string {
	var parts []string
	for i := 0; i < len(sorted); {
		j := i
		for j+1 < len(sorted) && sorted[j+1] == sorted[j]+1 {
			j++
		}
		if i == j {
			parts = append(parts, strconv.FormatInt(sorted[i], 10))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", sorted[i], sorted[j]))
		}
		i = j + 1
	}
	if len(parts) > 6 {
		parts = append(parts[:6], "…")
	}
	return strings.Join(parts, ", ")
}
