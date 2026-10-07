package coverage

import (
	"context"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Settings are the service-wide defaults. The command that runs the service
// sets them once at start-up.
type Settings struct {
	// DefaultHorizon is the completeness horizon of a source that declares
	// none and has no measured delay yet.
	DefaultHorizon time.Duration
	// SilentAfter is how long a source may go unheard before it is silent.
	SilentAfter time.Duration
	// VolumeWindow is the window that received volume is compared with
	// expected volume over.
	VolumeWindow time.Duration
}

// Config holds the settings in use.
var Config = Settings{DefaultHorizon: 5 * time.Minute, SilentAfter: time.Hour, VolumeWindow: time.Hour}

// OwnSources are the source ids the service writes its own events under.
// They need no entry in a tenant's manifest.
var OwnSources = map[string]bool{"audit-api": true, "audit-connectors": true, "audit-ingest": true, "audit-retention": true}

// CheckedKey is the shared identifier a source.checked event carries: the
// source that was checked.
const CheckedKey = "checked_source"

// States of a source.
const (
	StateReporting = "reporting"  // events are arriving
	StateIdle      = "idle"       // it is heard from, and has nothing to report
	StateQuiet     = "quiet"      // it is heard from, but far below its expected volume
	StateSilent    = "silent"     // it has not been heard from for too long
	StateNeverSeen = "never_seen" // the manifest lists it; nothing has arrived
	StateGap       = "gap"        // nothing arrives, for a stated reason
)

// maxMeasuredDelay bounds what counts as a delay. Anything later is a
// backfill of old records, not a slow delivery.
const maxMeasuredDelay = 24 * time.Hour

// SourceState is one source as it stood at a time.
type SourceState struct {
	Source
	// Declared is false for a source that sends events but is not in the manifest.
	Declared bool
	// Baselined is set when the expected volume was not declared and is
	// the source's own average over the day before the window.
	Baselined bool
	// Own marks the service's own sources: its record of reads, and of
	// what its connectors did.
	Own   bool
	State string
	// Watermark is when the source was last heard from: its latest event,
	// heartbeat, or successful check by a connector.
	Watermark string
	LastEvent string
	Events    int64
	// InWindow is how many events arrived in the volume window.
	InWindow int64
	// Delay from an event happening to its arriving, measured over the
	// source's recent events, in seconds.
	DelayP50, DelayP95 float64
	Samples            int
	// Horizon is the completeness horizon in effect, in seconds.
	Horizon float64
	// CompleteThrough is the time through which everything the source will
	// send is taken to have arrived.
	CompleteThrough string
}

// Pull reports whether the source is pulled by a connector.
func (s SourceState) Pull() bool { return s.Arrives == ArrivesConnector }

// Result is the coverage of a tenant as of a time.
type Result struct {
	AsOf     time.Time
	Manifest Manifest
	Sources  []SourceState
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(q*float64(len(sorted)-1) + 0.5)
	return sorted[i]
}

func parseSortable(s string) time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05.000000000Z", s)
	return t
}

// Report returns the coverage of a tenant as it stood at asOf: the manifest
// in force then, and each source measured from the events received by then.
func Report(ctx context.Context, tx *db.Tx, tenant string, asOf time.Time) (*Result, error) {
	t := contract.FormatSortable(asOf)
	m, err := Load(ctx, tx, tenant, t)
	if err != nil {
		return nil, err
	}
	res := &Result{AsOf: asOf, Manifest: m}
	seen := map[string]bool{}
	for _, s := range m.Sources {
		res.Sources = append(res.Sources, SourceState{Source: s, Declared: true})
		seen[s.SourceID] = true
	}
	// Sources that send events without being in the manifest are shown too.
	rows, err := tx.Query(ctx, `select distinct source_id from events_idx where tenant_id = ? and receipt_time <= ? order by source_id`, tenant, t)
	if err != nil {
		return nil, err
	}
	var extra []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		if !seen[id] {
			extra = append(extra, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range extra {
		res.Sources = append(res.Sources, SourceState{Source: Source{SourceID: id, Arrives: ArrivesSDK}, Own: OwnSources[id]})
	}

	windowStart := contract.FormatSortable(asOf.Add(-Config.VolumeWindow))
	for i := range res.Sources {
		s := &res.Sources[i]
		s.Horizon = s.HorizonSeconds
		if s.Horizon == 0 {
			s.Horizon = Config.DefaultHorizon.Seconds()
		}
		if s.IsGap() {
			s.State, s.Horizon = StateGap, 0
			continue
		}
		var heard, lastEvent, checked *string
		if err := tx.QueryRow(ctx, `select max(receipt_time),
				max(case when class <> 'emitter.heartbeat' then receipt_time end),
				coalesce(sum(case when class <> 'emitter.heartbeat' then 1 else 0 end), 0),
				coalesce(sum(case when class <> 'emitter.heartbeat' and receipt_time > ? then 1 else 0 end), 0)
			from events_idx where tenant_id = ? and source_id = ? and receipt_time <= ?`, windowStart, tenant, s.SourceID, t).
			Scan(&heard, &lastEvent, &s.Events, &s.InWindow); err != nil {
			return nil, err
		}
		if err := tx.QueryRow(ctx, `select max(e.receipt_time) from event_keys k join events_idx e on e.tenant_id = k.tenant_id and e.id = k.event_id
			where k.tenant_id = ? and k.name = ? and k.value = ? and e.receipt_time <= ?`, tenant, CheckedKey, s.SourceID, t).Scan(&checked); err != nil {
			return nil, err
		}
		for _, v := range []*string{heard, checked} {
			if v != nil && *v > s.Watermark {
				s.Watermark = *v
			}
		}
		if lastEvent != nil {
			s.LastEvent = *lastEvent
		}

		// With no declared volume, a source with more than a day of history
		// is held to its own average over the day before the window.
		if s.ExpectedPerHour == 0 && s.Declared {
			dayStart := contract.FormatSortable(asOf.Add(-Config.VolumeWindow - 24*time.Hour))
			var older, inDay int64
			if err := tx.QueryRow(ctx, `select coalesce(sum(case when receipt_time <= ? then 1 else 0 end), 0),
					coalesce(sum(case when receipt_time > ? and receipt_time <= ? then 1 else 0 end), 0)
				from events_idx where tenant_id = ? and source_id = ? and receipt_time <= ? and class <> 'emitter.heartbeat'`,
				dayStart, dayStart, windowStart, tenant, s.SourceID, t).Scan(&older, &inDay); err != nil {
				return nil, err
			}
			if older > 0 && inDay > 0 {
				s.ExpectedPerHour, s.Baselined = float64(inDay)/24, true
			}
		}

		// The measured delay, over the source's most recent events.
		drows, err := tx.Query(ctx, `select event_time, receipt_time from events_idx
			where tenant_id = ? and source_id = ? and receipt_time <= ? and class <> 'emitter.heartbeat' order by ingest_seq desc limit 200`, tenant, s.SourceID, t)
		if err != nil {
			return nil, err
		}
		var delays []float64
		for drows.Next() {
			var ev, rc string
			if err := drows.Scan(&ev, &rc); err != nil {
				drows.Close()
				return nil, err
			}
			d := parseSortable(rc).Sub(parseSortable(ev))
			if d < 0 {
				d = 0
			}
			if d <= maxMeasuredDelay {
				delays = append(delays, d.Seconds())
			}
		}
		drows.Close()
		if err := drows.Err(); err != nil {
			return nil, err
		}
		sort.Float64s(delays)
		s.Samples, s.DelayP50, s.DelayP95 = len(delays), quantile(delays, 0.5), quantile(delays, 0.95)
		// A source seen to deliver late has a horizon at least that long.
		if s.DelayP95 > s.Horizon {
			s.Horizon = s.DelayP95
		}
		horizon := time.Duration(s.Horizon * float64(time.Second))

		switch {
		case s.Watermark == "":
			s.State = StateNeverSeen
		case asOf.Sub(parseSortable(s.Watermark)) > Config.SilentAfter && (s.Intermittent || s.Own):
			// It runs now and then, or writes only when there is something
			// to record. Not hearing from it says nothing.
			s.State = StateIdle
		case asOf.Sub(parseSortable(s.Watermark)) > Config.SilentAfter:
			s.State = StateSilent
		case s.InWindow > 0 && !s.belowExpected():
			s.State = StateReporting
		case s.belowExpected():
			s.State = StateQuiet
		default:
			s.State = StateIdle
		}
		// A pulled source is complete through its last successful check,
		// less its horizon. A pushed source cannot be asked; it is taken to
		// be complete once its horizon has passed.
		if s.Pull() {
			if s.Watermark != "" {
				s.CompleteThrough = contract.FormatSortable(parseSortable(s.Watermark).Add(-horizon))
			}
		} else {
			s.CompleteThrough = contract.FormatSortable(asOf.Add(-horizon))
		}
	}
	return res, nil
}

// belowExpected reports whether far fewer events arrived in the window than
// the source normally sends.
func (s SourceState) belowExpected() bool {
	expected := s.ExpectedPerHour * Config.VolumeWindow.Hours()
	return expected >= 3 && float64(s.InWindow) < expected/10
}

// Behind names a source that an answer may still be waiting on.
type Behind struct {
	SourceID        string
	CompleteThrough string
	Why             string
}

// Behind returns the sources that are not yet complete through a moment. An
// answer about that moment is provisional while there are any: events from
// them may still be on their way.
func (r *Result) Behind(through time.Time) []Behind {
	need := contract.FormatSortable(through)
	var out []Behind
	for _, s := range r.Sources {
		switch {
		case s.IsGap() || s.Own:
			// A hole is stated, not waited for. The service's own records
			// are written as part of the act they record.
			continue
		case s.Pull() && s.Watermark == "":
			out = append(out, Behind{SourceID: s.SourceID, Why: "it has never been read"})
		case s.CompleteThrough < need && s.Pull():
			out = append(out, Behind{SourceID: s.SourceID, CompleteThrough: s.CompleteThrough, Why: "it was last read too long ago to be sure nothing is on its way"})
		case s.CompleteThrough < need:
			out = append(out, Behind{SourceID: s.SourceID, CompleteThrough: s.CompleteThrough, Why: "its events can still be on their way"})
		}
	}
	return out
}

// Provisional renders whether an answer through a moment is final yet.
func (r *Result) Provisional(through time.Time) map[string]any {
	behind := r.Behind(through)
	list := []any{}
	for _, b := range behind {
		m := map[string]any{"source_id": b.SourceID, "why": b.Why}
		if b.CompleteThrough != "" {
			m["complete_through"] = b.CompleteThrough
		}
		list = append(list, m)
	}
	return map[string]any{"provisional": len(behind) > 0, "complete_needed_through": contract.FormatSortable(through), "behind": list}
}

// Map renders the coverage for an answer.
func (r *Result) Map() map[string]any {
	sources := []any{}
	var undeclared []any
	for _, s := range r.Sources {
		m := map[string]any{"source_id": s.SourceID, "arrives": s.Arrives, "state": s.State, "declared": s.Declared}
		list := func(name string, v []string) {
			if len(v) > 0 {
				out := make([]any, len(v))
				for i, x := range v {
					out[i] = x
				}
				m[name] = out
			}
		}
		list("systems", s.Systems)
		list("emits", s.Emits)
		list("cannot_see", s.CannotSee)
		if s.IsGap() {
			m["gap_reason"] = s.GapReason
			sources = append(sources, m)
			continue
		}
		m["events"] = s.Events
		if s.Watermark != "" {
			m["heard_through"] = s.Watermark
		}
		if s.LastEvent != "" {
			m["last_event"] = s.LastEvent
		}
		if s.CompleteThrough != "" {
			m["complete_through"] = s.CompleteThrough
		}
		m["horizon_seconds"] = s.Horizon
		if s.Samples > 0 {
			m["measured_delay"] = map[string]any{"p50_seconds": s.DelayP50, "p95_seconds": s.DelayP95, "samples": s.Samples}
		}
		if s.ExpectedPerHour > 0 {
			m["expected_per_hour"] = s.ExpectedPerHour
			if s.Baselined {
				m["expected_from"] = "its own average over the day before"
			}
			m["received_in_window"] = s.InWindow
		}
		if s.Intermittent {
			m["intermittent"] = true
		}
		if s.Own {
			m["own"] = true
		} else if !s.Declared {
			undeclared = append(undeclared, s.SourceID)
		}
		sources = append(sources, m)
	}
	out := map[string]any{
		"as_of":            contract.FormatTime(r.AsOf),
		"manifest_version": r.Manifest.Version,
		"sources":          sources,
		"gap_reasons":      []any{GapReasons[0], GapReasons[1], GapReasons[2], GapReasons[3]},
	}
	if undeclared != nil {
		// Events arrive from these, and the manifest does not say what they cover.
		out["undeclared_sources"] = undeclared
	}
	return out
}
