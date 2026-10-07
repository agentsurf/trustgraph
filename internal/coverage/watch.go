package coverage

import (
	"context"
	"time"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// KindSilent is the finding raised for a source that has gone quiet.
const KindSilent = "silent_source"

// Watch looks for sources that have gone quiet and keeps one open finding
// for each. A source that is not heard from at all, and one that is heard
// from but sends far less than it normally does, are told apart: the first
// may be a broken feed, the second an actor that stopped acting.
func Watch(ctx context.Context, tx *db.Tx, tenant string, now time.Time) ([]completeness.Finding, error) {
	res, err := Report(ctx, tx, tenant, now)
	if err != nil {
		return nil, err
	}
	at := contract.FormatSortable(now)
	open := map[string]completeness.Finding{}
	all, err := completeness.Findings(ctx, tx, tenant, true)
	if err != nil {
		return nil, err
	}
	for _, f := range all {
		if f.Kind == KindSilent {
			open[f.Subject] = f
		}
	}
	var raised []completeness.Finding
	for _, s := range res.Sources {
		reason := ""
		switch {
		case !s.Declared || s.IsGap() || s.Intermittent:
			// Only what the manifest says should be arriving is watched.
		case s.State == StateSilent:
			reason = "not_heard_from"
		case s.State == StateQuiet:
			reason = "below_expected_volume"
		}
		have, isOpen := open[s.SourceID]
		delete(open, s.SourceID)
		if reason == "" {
			if isOpen {
				if err := completeness.Resolve(ctx, tx, tenant, have.ID, at, "the source is reporting again"); err != nil {
					return nil, err
				}
			}
			continue
		}
		if isOpen && have.Body["reason"] == reason {
			continue
		}
		body := map[string]any{"source_id": s.SourceID, "reason": reason, "arrives": s.Arrives}
		if s.Watermark != "" {
			body["last_heard"] = s.Watermark
		}
		if reason == "below_expected_volume" {
			body["expected_per_hour"] = s.ExpectedPerHour
			body["received_in_window"] = s.InWindow
			body["window_seconds"] = Config.VolumeWindow.Seconds()
		} else {
			body["silent_after_seconds"] = Config.SilentAfter.Seconds()
		}
		f := completeness.Finding{Kind: KindSilent, Subject: s.SourceID, AsOf: at, Body: body}
		if isOpen {
			f.Corrects = have.ID
		}
		if _, err := completeness.Raise(ctx, tx, tenant, &f); err != nil {
			return nil, err
		}
		raised = append(raised, f)
	}
	// A source taken out of the manifest is no longer watched.
	for _, f := range open {
		if err := completeness.Resolve(ctx, tx, tenant, f.ID, at, "the source is no longer in the manifest"); err != nil {
			return nil, err
		}
	}
	return raised, nil
}
