package api

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
)

// The pages show the same answers as the API, for a person. The four source
// classes never look alike: what the service observed, what a third party
// attested, what was derived, and what is absent are told apart by a label,
// a border and a colour, so that none can be mistaken for another in a
// screenshot or a printout.
const pageStyle = `
body{font:15px/1.45 system-ui,sans-serif;margin:2rem;color:#1a1a1a;max-width:72rem}
h1{font-size:1.4rem} h2{font-size:1.1rem;margin-top:2rem}
table{border-collapse:collapse;width:100%} th,td{text-align:left;padding:.35rem .6rem;vertical-align:top}
th{font-weight:600;border-bottom:2px solid #1a1a1a}
tr.observed td{border-left:6px solid #1b5e20;background:#f1f8f1}
tr.attested td{border-left:6px dashed #0d47a1;background:#eef4fb}
tr.derived td{border-left:6px dotted #6a1b9a;background:#f6f0fa;font-style:italic}
tr.absent td{border-left:6px double #b71c1c;background:repeating-linear-gradient(45deg,#fff5f5,#fff5f5 8px,#fde4e4 8px,#fde4e4 16px)}
.tag{font:600 .72rem/1 system-ui;text-transform:uppercase;letter-spacing:.04em;padding:.2rem .4rem;border-radius:.2rem;color:#fff;white-space:nowrap}
.tag.observed{background:#1b5e20}.tag.attested{background:#0d47a1}.tag.derived{background:#6a1b9a}.tag.absent{background:#b71c1c}
.note{padding:.6rem .8rem;border:2px solid #b26a00;background:#fff8e1;margin:1rem 0}
.legend td{padding:.3rem .6rem} code{font-size:.85em} .dim{color:#555}
`

var pages = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{.Title}}</title><style>` + pageStyle + `</style></head><body>
<h1>{{.Title}}</h1><p class="dim">As of {{.AsOf}}. Coverage manifest version {{.Manifest}}.</p>
<table class="legend"><tr class="observed"><td><span class="tag observed">observed</span> the service saw it happen</td></tr>
<tr class="attested"><td><span class="tag attested">attested</span> a third party's log says so</td></tr>
<tr class="derived"><td><span class="tag derived">derived</span> worked out from the above; can be recomputed</td></tr>
<tr class="absent"><td><span class="tag absent">absent</span> nothing can be seen here, for a stated reason</td></tr></table>{{end}}

{{define "chain"}}{{template "head" .}}
{{if .Provisional}}<p class="note"><strong>Provisional.</strong> This answer is not yet final. Still waiting on: {{range .Behind}}<code>{{.}}</code> {{end}}</p>{{end}}
<h2>Events</h2><table><tr><th>Kind</th><th>Class</th><th>When</th><th>Who</th><th>Outcome</th><th>Source</th></tr>
{{range .Nodes}}<tr class="{{.Kind}}"><td><span class="tag {{.Kind}}">{{.Kind}}</span></td><td>{{.Class}}<br><code>{{.ID}}</code></td><td>{{.When}}</td><td>{{.Who}}</td><td>{{.Outcome}}</td><td>{{.Source}}</td></tr>
{{end}}</table>
<h2>Links</h2><p class="dim">Every link is a claim: how it was joined, and how sure the join is. The chain is as sure as its least sure link{{if .Weakest}}: {{.Weakest}}{{end}}.</p>
<table><tr><th>Kind</th><th>From</th><th>To</th><th>Type</th><th>Joined by</th><th>Confidence</th></tr>
{{range .Edges}}<tr class="{{.Kind}}"><td><span class="tag {{.Kind}}">{{.Kind}}</span></td><td><code>{{.From}}</code></td><td><code>{{.To}}</code></td><td>{{.Type}}</td><td>{{.Method}}</td><td>{{.Confidence}}</td></tr>
{{end}}</table></body></html>{{end}}

{{define "coverage"}}{{template "head" .}}
<h2>Sources</h2><table><tr><th>Kind</th><th>Source</th><th>Arrives</th><th>State</th><th>Events</th><th>Heard through</th><th>Cannot see</th></tr>
{{range .Sources}}<tr class="{{.Kind}}"><td><span class="tag {{.Kind}}">{{.Kind}}</span></td><td>{{.ID}}</td><td>{{.Arrives}}</td><td>{{.State}}</td><td>{{.Events}}</td><td>{{.Heard}}</td><td>{{range .CannotSee}}{{.}}<br>{{end}}</td></tr>
{{end}}</table>
<h2>Measured</h2><p class="dim">Worked out from the events received; recomputed on every request.</p>
<table><tr><th>Kind</th><th>Source</th><th>Completeness horizon</th><th>Delay, 95th percentile</th><th>Complete through</th></tr>
{{range .Measured}}<tr class="derived"><td><span class="tag derived">derived</span></td><td>{{.ID}}</td><td>{{.Horizon}}</td><td>{{.Delay}}</td><td>{{.Complete}}</td></tr>
{{end}}</table></body></html>{{end}}
`))

// page authorises a page request. A browser cannot send a bearer header, so
// a page also takes the grant as a "token" parameter; it is taken out of the
// request before the read is recorded, so the token is never written to the log.
func (s *Server) page(w http.ResponseWriter, r *http.Request, asOfText string) (access.Grant, bool) {
	q := r.URL.Query()
	if token := q.Get("token"); token != "" && r.Header.Get("Authorization") == "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	q.Del("token")
	r.URL.RawQuery = q.Encode()
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{asOf: asOfText, wholeTenant: true})
	return g, ok
}

type pageNode struct{ Kind, Class, ID, When, Who, Outcome, Source string }
type pageEdge struct{ Kind, From, To, Type, Method, Confidence string }

func short(id string) string {
	if len(id) > 13 {
		return id[:13] + "…"
	}
	return id
}

// chainPage renders a chain for a person.
func (s *Server) chainPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("event")
	if id == "" {
		refuse(w, http.StatusBadRequest, "bad_request", "give the id of any event in the chain: ?event=<id>")
		return
	}
	asOf, asOfText, ok := s.asOfParam(w, r)
	if !ok {
		return
	}
	g, ok := s.page(w, r, asOfText)
	if !ok {
		return
	}
	var c map[string]any
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		c, err = chain.Query(r.Context(), tx, g.Tenant, id, asOf)
		return err
	})
	if err != nil {
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the chain cannot be assembled right now")
		return
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	data := map[string]any{"Title": "Chain of " + id, "AsOf": asOfText, "Manifest": c["manifest_version"], "Provisional": c["provisional"] == true}
	var behind []string
	for _, b := range c["behind"].([]any) {
		behind = append(behind, str(b.(map[string]any), "source_id"))
	}
	data["Behind"] = behind
	var nodes []pageNode
	for _, n := range c["nodes"].([]any) {
		m := n.(map[string]any)
		if m["gap"] == true {
			nodes = append(nodes, pageNode{Kind: "absent", Class: "no data from " + str(m, "system"), ID: str(m, "id"), Outcome: "reason: " + str(m, "reason"), Source: "coverage manifest"})
			continue
		}
		who := ""
		principals, _ := m[contract.FieldPrincipal].([]any)
		for i, p := range principals {
			pm, _ := p.(map[string]any)
			if i > 0 {
				who += " → "
			}
			who += str(pm, "kind") + " " + str(pm, "id")
		}
		kind := str(m, contract.FieldSourceClass)
		if kind != "observed" && kind != "attested" && kind != "derived" {
			kind = "observed"
		}
		nodes = append(nodes, pageNode{Kind: kind, Class: str(m, contract.FieldClass), ID: str(m, contract.FieldID), When: str(m, contract.FieldEventTime),
			Who: who, Outcome: str(m, contract.FieldOutcome), Source: str(m, contract.FieldSourceID)})
	}
	data["Nodes"] = nodes
	var edges []pageEdge
	for _, e := range c["edges"].([]any) {
		m := e.(map[string]any)
		pe := pageEdge{Kind: "derived", From: short(str(m, "from")), To: short(str(m, "to")), Type: str(m, "type"), Method: str(m, "method"), Confidence: "—"}
		if conf, ok := m["confidence"].(float64); ok {
			pe.Confidence = fmt.Sprintf("%.2f", conf)
		}
		if pe.Method == "coverage-manifest" {
			pe.Kind = "absent"
		}
		edges = append(edges, pe)
	}
	data["Edges"] = edges
	if wl, _ := c["weakest_link"].(map[string]any); wl != nil {
		data["Weakest"] = fmt.Sprintf("%.2f, by %v", wl["confidence"], wl["method"])
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pages.ExecuteTemplate(w, "chain", data)
}

type pageSource struct {
	Kind, ID, Arrives, State, Heard string
	Events                          int64
	CannotSee                       []string
}
type pageMeasure struct{ ID, Horizon, Delay, Complete string }

// coveragePage renders coverage for a person.
func (s *Server) coveragePage(w http.ResponseWriter, r *http.Request) {
	asOf, asOfText, ok := s.asOfParam(w, r)
	if !ok {
		return
	}
	g, ok := s.page(w, r, asOfText)
	if !ok {
		return
	}
	var res *coverage.Result
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		res, err = coverage.Report(r.Context(), tx, g.Tenant, asOf)
		return err
	})
	if err != nil {
		refuse(w, http.StatusServiceUnavailable, "unavailable", "coverage cannot be worked out right now")
		return
	}
	var sources []pageSource
	var measured []pageMeasure
	for _, src := range res.Sources {
		row := pageSource{Kind: "observed", ID: src.SourceID, Arrives: src.Arrives, State: src.State, Events: src.Events, Heard: src.Watermark, CannotSee: src.CannotSee}
		switch {
		case src.IsGap():
			row.Kind, row.State = "absent", "no data: "+src.GapReason
		case src.Pull():
			row.Kind = "attested"
		}
		sources = append(sources, row)
		if !src.IsGap() {
			m := pageMeasure{ID: src.SourceID, Horizon: fmt.Sprintf("%.0f s", src.Horizon), Delay: "—", Complete: src.CompleteThrough}
			if src.Samples > 0 {
				m.Delay = fmt.Sprintf("%.1f s over %d events", src.DelayP95, src.Samples)
			}
			measured = append(measured, m)
		}
	}
	sort.SliceStable(sources, func(i, j int) bool { return sources[i].Kind < sources[j].Kind })
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pages.ExecuteTemplate(w, "coverage", map[string]any{"Title": "Coverage", "AsOf": asOfText, "Manifest": res.Manifest.Version, "Sources": sources, "Measured": measured})
}
