package completeness

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Finding kinds this package raises.
const (
	KindLoss   = "loss"           // sequence numbers that nothing accounts for
	KindSilent = "silent_emitter" // an emitter stopped reporting without saying goodbye
)

// Range is an inclusive run of sequence numbers.
type Range struct {
	First int64 `json:"first"`
	Last  int64 `json:"last"`
}

// Count is how many numbers the range holds.
func (r Range) Count() int64 { return r.Last - r.First + 1 }

// Explained is a run of missing numbers that a record accounts for.
type Explained struct {
	Range
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// Hole is a run of missing numbers that nothing accounts for.
type Hole struct {
	Range
	NoticedAt string `json:"noticed_at"`
	FindingID string `json:"finding_id,omitempty"`
}

// ClassReport is the state of one class's sequence from one emitter.
type ClassReport struct {
	Class string `json:"class"`
	// Seen is how many distinct sequence numbers arrived.
	Seen int64 `json:"seen"`
	// Expected is the highest number known to have been issued: the highest
	// seen, or the one the emitter's last heartbeat named, if that is higher.
	Expected int64 `json:"expected"`
	// ContiguousThrough is the highest number N such that 1..N are all seen
	// or accounted for.
	ContiguousThrough int64       `json:"contiguous_through"`
	Refused           int64       `json:"refused"`
	Dropped           int64       `json:"dropped"`
	Explained         []Explained `json:"explained,omitempty"`
	Holes             []Hole      `json:"holes,omitempty"`
}

// Missing is how many numbers nothing accounts for.
func (c ClassReport) Missing() int64 {
	var n int64
	for _, h := range c.Holes {
		n += h.Count()
	}
	return n
}

// Emitter states.
const (
	StateRunning = "running" // heartbeats are arriving
	StateQuiet   = "quiet"   // it stopped cleanly, with a final heartbeat
	StateSilent  = "silent"  // it stopped reporting with no final heartbeat
	StateUnknown = "unknown" // it has never sent a heartbeat
)

// EmitterReport is the state of one emitter instance.
type EmitterReport struct {
	Instance      string        `json:"emitter_instance"`
	SourceID      string        `json:"source_id"`
	State         string        `json:"state"`
	LastHeartbeat string        `json:"last_heartbeat,omitempty"`
	LastSeen      string        `json:"last_seen"`
	Classes       []ClassReport `json:"classes"`
}

// Finding is something the service raises unprompted.
type Finding struct {
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`
	Subject    string         `json:"subject"`
	Body       map[string]any `json:"body"`
	AsOf       string         `json:"as_of"`
	ResolvedAt string         `json:"resolved_at,omitempty"`
	Resolution string         `json:"resolution,omitempty"`
	Corrects   string         `json:"corrects,omitempty"`
}

// Options set how patient the accounting is.
type Options struct {
	// Grace is how long a hole may stay unexplained before it is a loss
	// finding. Events and the records that account for them can arrive late.
	Grace time.Duration
	// SilentAfter is how long after its last heartbeat a running emitter is
	// taken to be dead.
	SilentAfter time.Duration
	// Sampled names the classes whose published rule keeps only a share.
	Sampled map[string]bool
	Now     time.Time
	// ReadOnly computes the report without raising, resolving or recording
	// anything. A report asked for by a person must not change the state.
	ReadOnly bool
}

// Result is what one evaluation found.
type Result struct {
	Emitters []EmitterReport
	// Raised lists the findings this evaluation raised.
	Raised []Finding
}

// subtract removes the explained runs from the gap and returns what is left.
func subtract(gap Range, explained []Explained) []Range {
	out := []Range{gap}
	for _, e := range explained {
		var next []Range
		for _, r := range out {
			if e.Last < r.First || e.First > r.Last {
				next = append(next, r)
				continue
			}
			if e.First > r.First {
				next = append(next, Range{r.First, e.First - 1})
			}
			if e.Last < r.Last {
				next = append(next, Range{e.Last + 1, r.Last})
			}
		}
		out = next
	}
	return out
}

// Evaluate brings the holes and findings of one tenant up to date, and
// returns the report. The sealer calls it after each pass.
func Evaluate(ctx context.Context, tx *db.Tx, tenant string, o Options) (*Result, error) {
	now := contract.FormatSortable(o.Now) // compared as text with stored times
	res := &Result{}
	// write runs a statement unless the evaluation is read-only.
	write := func(query string, args ...any) error {
		if o.ReadOnly {
			return nil
		}
		_, err := tx.Exec(ctx, query, args...)
		return err
	}
	type instance struct {
		report   EmitterReport
		hbState  string
		hbLast   map[string]float64
		ranges   map[string][]Range
		explains map[string][]Explained
	}
	instances := map[string]*instance{}
	var order []string

	rows, err := tx.Query(ctx, `select emitter_instance, source_id, last_seen, coalesce(last_heartbeat, ''), coalesce(heartbeat_state, ''), coalesce(heartbeat_last_seq, '')
		from emitter_instances where tenant_id = ? order by emitter_instance`, tenant)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		in := &instance{ranges: map[string][]Range{}, explains: map[string][]Explained{}, hbLast: map[string]float64{}}
		var last string
		if err := rows.Scan(&in.report.Instance, &in.report.SourceID, &in.report.LastSeen, &in.report.LastHeartbeat, &in.hbState, &last); err != nil {
			rows.Close()
			return nil, err
		}
		if last != "" {
			json.Unmarshal([]byte(last), &in.hbLast)
		}
		instances[in.report.Instance] = in
		order = append(order, in.report.Instance)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.Query(ctx, `select emitter_instance, class, first_seq, last_seq from seq_ranges where tenant_id = ? order by emitter_instance, class, first_seq`, tenant)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name, class string
		var r Range
		if err := rows.Scan(&name, &class, &r.First, &r.Last); err != nil {
			rows.Close()
			return nil, err
		}
		if in := instances[name]; in != nil {
			in.ranges[class] = append(in.ranges[class], r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// A refusal or a drop can name an emitter and class from which nothing
	// else has arrived, so explanations are read for every pair.
	rows, err = tx.Query(ctx, `select emitter_instance, class, first_seq, last_seq, reason, detail from seq_explained where tenant_id = ? order by emitter_instance, class, first_seq, last_seq`, tenant)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name, class string
		var e Explained
		if err := rows.Scan(&name, &class, &e.First, &e.Last, &e.Reason, &e.Detail); err != nil {
			rows.Close()
			return nil, err
		}
		if in := instances[name]; in != nil {
			in.explains[class] = append(in.explains[class], e)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	existing, err := readHoles(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}

	var reports []EmitterReport
	for _, name := range order {
		in := instances[name]
		classes := map[string]bool{}
		for c := range in.ranges {
			classes[c] = true
		}
		for c := range in.hbLast {
			classes[c] = true
		}
		var names []string
		for c := range classes {
			names = append(names, c)
		}
		sort.Strings(names)

		for _, class := range names {
			cr := ClassReport{Class: class}
			ranges := in.ranges[class]
			for _, r := range ranges {
				cr.Seen += r.Count()
				cr.Expected = r.Last
			}
			// The heartbeat names the last number issued, so numbers lost at
			// the tail, after the last one that arrived, are found too.
			if hb := int64(in.hbLast[class]); hb > cr.Expected {
				cr.Expected = hb
			}
			var gaps []Range
			next := int64(1)
			for _, r := range ranges {
				if r.First > next {
					gaps = append(gaps, Range{next, r.First - 1})
				}
				next = r.Last + 1
			}
			if cr.Expected >= next {
				gaps = append(gaps, Range{next, cr.Expected})
			}
			cr.ContiguousThrough = cr.Expected
			for _, gap := range gaps {
				for _, e := range in.explains[class] {
					if e.Last < gap.First || e.First > gap.Last {
						continue
					}
					clipped := e
					if clipped.First < gap.First {
						clipped.First = gap.First
					}
					if clipped.Last > gap.Last {
						clipped.Last = gap.Last
					}
					cr.Explained = append(cr.Explained, clipped)
				}
				for _, r := range subtract(gap, in.explains[class]) {
					key := holeKey(name, class, r.First)
					h := Hole{Range: r, NoticedAt: now}
					// A hole keeps its age while any part of it remains.
					for _, old := range existing {
						if old.instance == name && old.class == class && old.First <= r.Last && old.Last >= r.First {
							if old.NoticedAt < h.NoticedAt {
								h.NoticedAt = old.NoticedAt
							}
							if old.Range == r {
								h.FindingID = old.FindingID
							}
						}
					}
					// A sampled class is thinned at the collector by its published
					// rule, so its holes are expected and are not a loss.
					if h.FindingID == "" && !o.ReadOnly && !o.Sampled[class] {
						noticed, _ := time.Parse(time.RFC3339Nano, h.NoticedAt)
						if o.Now.Sub(noticed) >= o.Grace {
							f := Finding{
								Kind: KindLoss, Subject: name + "/" + class, AsOf: now,
								Body: map[string]any{
									"emitter_instance": name, "source_id": in.report.SourceID, "class": class,
									"first_seq": r.First, "last_seq": r.Last, "count": r.Count(), "noticed_at": h.NoticedAt,
								},
							}
							// A hole that changed shape replaces the finding
							// raised for its earlier shape.
							for _, old := range existing {
								if old.instance == name && old.class == class && old.FindingID != "" && old.Range != r && old.First <= r.Last && old.Last >= r.First {
									f.Corrects = old.FindingID
								}
							}
							if h.FindingID, err = Raise(ctx, tx, tenant, &f); err != nil {
								return nil, err
							}
							res.Raised = append(res.Raised, f)
						}
					}
					if err := write(`delete from seq_holes where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`, tenant, name, class, r.First); err != nil {
						return nil, err
					}
					var finding any
					if h.FindingID != "" {
						finding = h.FindingID
					}
					if err := write(`insert into seq_holes (tenant_id, emitter_instance, class, first_seq, last_seq, noticed_at, finding_id) values (?, ?, ?, ?, ?, ?, ?)`,
						tenant, name, class, r.First, r.Last, h.NoticedAt, finding); err != nil {
						return nil, err
					}
					seen[key] = true
					cr.Holes = append(cr.Holes, h)
					if r.First-1 < cr.ContiguousThrough {
						cr.ContiguousThrough = r.First - 1
					}
				}
			}
			for _, e := range cr.Explained {
				if e.Reason == ReasonRefused {
					cr.Refused += e.Count()
				} else {
					cr.Dropped += e.Count()
				}
			}
			in.report.Classes = append(in.report.Classes, cr)
		}

		// Quiet or dead: a final heartbeat is what tells them apart.
		in.report.State = StateUnknown
		silent := false
		switch in.hbState {
		case "final":
			in.report.State = StateQuiet
		case "running":
			in.report.State = StateRunning
			last, _ := time.Parse(time.RFC3339Nano, in.report.LastHeartbeat)
			if o.SilentAfter > 0 && o.Now.Sub(last) > o.SilentAfter {
				in.report.State = StateSilent
				silent = true
			}
		}
		if !o.ReadOnly {
			raised, err := reconcileSilence(ctx, tx, tenant, in.report, silent, now)
			if err != nil {
				return nil, err
			}
			if raised != nil {
				res.Raised = append(res.Raised, *raised)
			}
		}
		reports = append(reports, in.report)
	}
	res.Emitters = reports
	if o.ReadOnly {
		return res, nil
	}

	// A hole that is no longer there was filled by a late event or accounted
	// for by a late record. Any finding raised for it is resolved, not erased.
	for _, old := range existing {
		if seen[holeKey(old.instance, old.class, old.First)] {
			continue
		}
		if _, err := tx.Exec(ctx, `delete from seq_holes where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`, tenant, old.instance, old.class, old.First); err != nil {
			return nil, err
		}
		if old.FindingID != "" {
			if err := Resolve(ctx, tx, tenant, old.FindingID, now, "the missing events arrived, or a record now accounts for them"); err != nil {
				return nil, err
			}
		}
	}
	return res, nil
}

type storedHole struct {
	Hole
	instance, class string
}

func holeKey(instance, class string, first int64) string {
	return fmt.Sprintf("%s\x00%s\x00%d", instance, class, first)
}

func readHoles(ctx context.Context, tx *db.Tx, tenant string) ([]storedHole, error) {
	rows, err := tx.Query(ctx, `select emitter_instance, class, first_seq, last_seq, noticed_at, coalesce(finding_id, '') from seq_holes where tenant_id = ?`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedHole
	for rows.Next() {
		var h storedHole
		if err := rows.Scan(&h.instance, &h.class, &h.First, &h.Last, &h.NoticedAt, &h.FindingID); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Raise stores a finding and returns its id.
func Raise(ctx context.Context, tx *db.Tx, tenant string, f *Finding) (string, error) {
	// A finding that can be worked out twice, by a rebuild or by two
	// processes at once, comes with its own id and is stored once.
	if f.ID == "" {
		f.ID = contract.NewUUIDv7(time.Now())
	}
	body, err := json.Marshal(f.Body)
	if err != nil {
		return "", err
	}
	var corrects any
	if f.Corrects != "" {
		corrects = f.Corrects
		if err := Resolve(ctx, tx, tenant, f.Corrects, f.AsOf, "replaced by finding "+f.ID); err != nil {
			return "", err
		}
	}
	_, err = tx.Exec(ctx, `insert into findings (id, tenant_id, kind, subject, body, as_of, corrects) values (?, ?, ?, ?, ?, ?, ?) on conflict (id) do nothing`,
		f.ID, tenant, f.Kind, f.Subject, string(body), f.AsOf, corrects)
	return f.ID, err
}

// Resolve closes an open finding, saying why.
func Resolve(ctx context.Context, tx *db.Tx, tenant, id, at, why string) error {
	_, err := tx.Exec(ctx, `update findings set resolved_at = ?, resolution = ? where tenant_id = ? and id = ? and resolved_at is null`, at, why, tenant, id)
	return err
}

// reconcileSilence keeps at most one open silence finding per emitter, and
// resolves it when the emitter is heard from again.
func reconcileSilence(ctx context.Context, tx *db.Tx, tenant string, r EmitterReport, silent bool, now string) (*Finding, error) {
	var open string
	rows, err := tx.Query(ctx, `select id from findings where tenant_id = ? and kind = ? and subject = ? and resolved_at is null`, tenant, KindSilent, r.Instance)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		rows.Scan(&open)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch {
	case silent && open == "":
		f := &Finding{
			Kind: KindSilent, Subject: r.Instance, AsOf: now,
			Body: map[string]any{"emitter_instance": r.Instance, "source_id": r.SourceID, "last_heartbeat": r.LastHeartbeat},
		}
		_, err = Raise(ctx, tx, tenant, f)
		return f, err
	case !silent && open != "":
		why := "the emitter is reporting again"
		if r.State == StateQuiet {
			why = "the emitter sent a final heartbeat"
		}
		err = Resolve(ctx, tx, tenant, open, now, why)
	}
	return nil, err
}

// Findings lists a tenant's findings, newest first. With openOnly, resolved
// ones are left out.
func Findings(ctx context.Context, tx *db.Tx, tenant string, openOnly bool) ([]Finding, error) {
	q := `select id, kind, subject, body, as_of, coalesce(resolved_at, ''), coalesce(resolution, ''), coalesce(corrects, '') from findings where tenant_id = ?`
	if openOnly {
		q += ` and resolved_at is null`
	}
	rows, err := tx.Query(ctx, q+` order by id desc`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var body string
		if err := rows.Scan(&f.ID, &f.Kind, &f.Subject, &body, &f.AsOf, &f.ResolvedAt, &f.Resolution, &f.Corrects); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(body), &f.Body)
		out = append(out, f)
	}
	return out, rows.Err()
}
