package chain

import (
	"context"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Calibration scores each inferred join method against the cases an exact
// join later settled. A case is an effect that an inferred method linked to
// a tool call and that a native reference then linked, to the same call or a
// different one. Superseded edges count: they are the record of what the
// method said.
func Calibration(ctx context.Context, tx *db.Tx, tenant string, asOf time.Time) (map[string]any, error) {
	t := contract.FormatSortable(asOf)
	rows, err := tx.Query(ctx, `select e.to_event, e.method, e.from_event, e.confidence, e.asserted_at,
			(select min(n.from_event) from edges n where n.tenant_id = e.tenant_id and n.to_event = e.to_event and n.method = 'native-reference' and n.asserted_at <= ?)
		from edges e where e.tenant_id = ? and e.method in ('fingerprint', 'actor-time') and e.asserted_at <= ? order by e.to_event, e.method, e.asserted_at, e.id`, t, tenant, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type last struct {
		from       string
		confidence float64
		proven     *string
	}
	// What each method last said about each effect.
	said := map[[2]string]last{}
	for rows.Next() {
		var to, method, from, at string
		var confidence float64
		var proven *string
		if err := rows.Scan(&to, &method, &from, &confidence, &at, &proven); err != nil {
			return nil, err
		}
		said[[2]string{to, method}] = last{from, confidence, proven}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type score struct {
		links, cases, correct int
		stated                float64
	}
	scores := map[string]*score{"fingerprint": {}, "actor-time": {}}
	for key, l := range said {
		s := scores[key[1]]
		s.links++
		if l.proven == nil {
			continue
		}
		s.cases++
		s.stated += l.confidence
		if *l.proven == l.from {
			s.correct++
		}
	}
	names := make([]string, 0, len(scores))
	for m := range scores {
		names = append(names, m)
	}
	sort.Strings(names)
	methods := []any{}
	for _, m := range names {
		s := scores[m]
		row := map[string]any{"method": m, "links": s.links, "cases": s.cases, "correct": s.correct}
		if s.cases > 0 {
			row["accuracy"] = float64(s.correct) / float64(s.cases)
			row["mean_stated_confidence"] = s.stated / float64(s.cases)
		}
		methods = append(methods, row)
	}
	return map[string]any{"methods": methods, "note": "a case is a link an exact join later settled; links never settled are not scored"}, nil
}
