// Package ui is the console: a small set of pages, built into the service,
// for people who need to read the audit trail and do not use a terminal.
//
// It is rendered on the server from embedded templates. There is no build
// step, no script and nothing to install. It adds no new way to reach the
// data: a page view goes through the same grant check as an API read and is
// recorded as one, and a change goes through the same functions the
// command line uses.
package ui

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/api"
	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/connect"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/registry"
	"github.com/agentsurf/trustgraph/internal/retention"
	"github.com/agentsurf/trustgraph/internal/verify"
)

//go:embed templates/*.html static/*
var files embed.FS

var pages = template.Must(template.ParseFS(files, "templates/*.html"))

// cookieName holds the signed-in person's access key. It is HttpOnly and
// never appears in an address, so it is never written to the log.
const cookieName = "tg_console"

// Console serves the pages.
type Console struct {
	API      *api.Server
	DB       *db.DB
	Registry *registry.Registry
	// PublicKey returns a tenant's public key, to check records against the
	// signed log. Without it the trace page says the check was not made.
	PublicKey func(ctx context.Context, tenant string) (ed25519.PublicKey, error)
	Now       func() time.Time
}

func (c *Console) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Handler serves the console under /console/.
func (c *Console) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(files, "static")
	mux.Handle("GET /console/static/", http.StripPrefix("/console/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /console/signin", c.signinPage)
	mux.HandleFunc("POST /console/signin", c.signin)
	mux.HandleFunc("POST /console/signout", c.signout)
	mux.HandleFunc("GET /console/{$}", c.traces)
	mux.HandleFunc("GET /console/trace", c.trace)
	mux.HandleFunc("GET /console/settings", c.settings)
	mux.HandleFunc("POST /console/settings/retention", c.setRetention)
	mux.HandleFunc("POST /console/settings/people", c.addPerson)
	mux.HandleFunc("POST /console/settings/revoke", c.removePerson)
	mux.HandleFunc("POST /console/settings/connect", c.connectApp)
	mux.HandleFunc("GET /console", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/console/", http.StatusSeeOther) })
	return mux
}

func render(w http.ResponseWriter, status int, name string, data map[string]any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "the page could not be drawn", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// session is the signed-in person for one request.
type session struct {
	grant  access.Grant
	tenant string // the tenant's name
}

func (s *session) operator() bool { return s.grant.Kind == access.KindOperator }

func (s *session) base(title, tab string) map[string]any {
	return map[string]any{"Title": title, "Tab": tab, "Tenant": s.tenant, "TenantID": s.grant.Tenant, "Me": s.grant.Grantee, "Operator": s.operator()}
}

func (c *Console) message(w http.ResponseWriter, status int, s *session, title, text string) {
	data := map[string]any{"Title": title, "Text": text, "Tab": ""}
	if s != nil {
		data = s.base(title, "")
		data["Text"] = text
	}
	render(w, status, "message", data)
}

func (c *Console) signinPage(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "signin", map[string]any{"Title": "Sign in", "Error": r.URL.Query().Get("why")})
}

func setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: value, Path: "/console", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
	})
}

func toSignin(w http.ResponseWriter, r *http.Request, why string) {
	target := "/console/signin"
	if why != "" {
		target += "?why=" + url.QueryEscape(why)
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// sameOrigin refuses a form sent from another site. With a SameSite=Strict
// cookie a browser would not attach the session to such a request anyway;
// this is the second lock.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		return err == nil && u.Host == r.Host
	}
	return true
}

func (c *Console) signin(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "this form was sent from another site", http.StatusForbidden)
		return
	}
	key := strings.TrimSpace(r.FormValue("key"))
	g, err := access.Lookup(r.Context(), c.DB, key)
	switch {
	case key == "" || errors.Is(err, access.ErrUnknown):
		toSignin(w, r, "That access key is not known. Check that you copied all of it.")
		return
	case err != nil:
		toSignin(w, r, "Access keys cannot be checked right now. Try again in a moment.")
		return
	}
	if why := keyProblem(g, c.now()); why != "" {
		toSignin(w, r, why)
		return
	}
	expires := parseTime(g.ExpiresAt)
	setCookie(w, r, key, int(expires.Sub(c.now()).Seconds()))
	http.Redirect(w, r, "/console/", http.StatusSeeOther)
}

func (c *Console) signout(w http.ResponseWriter, r *http.Request) {
	setCookie(w, r, "", -1)
	toSignin(w, r, "")
}

// keyProblem says, for a person, why a key cannot be used here.
func keyProblem(g access.Grant, now time.Time) string {
	err := g.Check(now)
	switch {
	case errors.Is(err, access.ErrExpired):
		return "That access key has run out. Ask for a new one."
	case errors.Is(err, access.ErrRevoked):
		return "That access key was withdrawn. Ask for a new one."
	case errors.Is(err, access.ErrNotYet):
		return "That access key is not valid yet."
	case len(g.Scope.Sources) > 0 || len(g.Scope.Classes) > 0 || g.Scope.From != "" || g.Scope.To != "":
		return "That access key covers only part of the records. The console follows actions across services, so it needs a key for the whole organisation."
	}
	return ""
}

// capture holds what the API would have answered, so a refusal can be shown
// as a page and not as raw JSON.
type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *capture) Header() http.Header         { return c.header }
func (c *capture) WriteHeader(status int)      { c.status = status }
func (c *capture) Write(b []byte) (int, error) { return c.body.Write(b) }

// enter checks who is asking and records the view. Every page starts here,
// so there is no page that is not an audited read. It answers by itself and
// returns false when the request must go no further.
func (c *Console) enter(w http.ResponseWriter, r *http.Request, needOperator bool) (*session, bool) {
	cookie, err := r.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		toSignin(w, r, "")
		return nil, false
	}
	g, err := access.Lookup(r.Context(), c.DB, cookie.Value)
	if errors.Is(err, access.ErrUnknown) {
		setCookie(w, r, "", -1)
		toSignin(w, r, "Please sign in again.")
		return nil, false
	}
	if err != nil {
		c.message(w, http.StatusServiceUnavailable, nil, "Not available right now", "Access keys cannot be checked at the moment. Try again shortly.")
		return nil, false
	}
	if why := keyProblem(g, c.now()); why != "" {
		setCookie(w, r, "", -1)
		toSignin(w, r, why)
		return nil, false
	}
	s := &session{grant: g, tenant: g.Tenant}
	if t, err := control.FindTenant(r.Context(), c.DB, g.Tenant); err == nil {
		s.tenant = t.Name
	}
	if needOperator && !s.operator() {
		c.message(w, http.StatusForbidden, s, "An administrator's key is needed", "Your access key lets you look, not change settings. Ask an administrator to make this change.")
		return nil, false
	}
	// The same check and the same record as an API read.
	r.Header.Set("Authorization", "Bearer "+cookie.Value)
	held := &capture{header: http.Header{}}
	if _, ok := c.API.Authorize(held, r, needOperator); !ok {
		c.message(w, http.StatusServiceUnavailable, s, "This page could not be shown",
			"Every view of the audit records is itself recorded. This view could not be recorded just now, so nothing is shown. Try again in a moment.")
		return nil, false
	}
	return s, true
}

// noise are records about the recording itself. They are not things that
// happened in the customer's systems, so traces leave them out.
const noise = `('emitter.heartbeat', 'source.checked', 'audit.drop')`

type serviceRow struct {
	ID, Kind, Last, Status, CannotSee string
	Count                             int64
	On, Bad                           bool
}

// services lists what sends records, as a person would name it.
func (c *Console) services(ctx context.Context, tx *db.Tx, tenant string) ([]serviceRow, error) {
	now := c.now()
	res, err := coverage.Report(ctx, tx, tenant, now)
	if err != nil {
		return nil, err
	}
	agents := map[string]bool{}
	rows, err := tx.Query(ctx, `select distinct source_id from events_idx where tenant_id = ? and class like 'agent.%'`, tenant)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		agents[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out, own []serviceRow
	for _, s := range res.Sources {
		row := serviceRow{ID: s.SourceID, Count: s.Events, CannotSee: strings.Join(s.CannotSee, "; ")}
		switch {
		case s.Own:
			row.Kind = "This audit service"
		case s.IsGap():
			row.Kind = "Not recorded"
		case s.Pull():
			row.Kind = "Connected app"
		case agents[s.SourceID]:
			row.Kind = "AI agent"
		default:
			row.Kind = "Service"
		}
		switch s.State {
		case coverage.StateGap:
			row.Last, row.Status = "no records: "+gapReasons[s.GapReason], "No records: "+gapReasons[s.GapReason]
		case coverage.StateNeverSeen:
			row.Last, row.Status = "nothing yet", "Nothing received yet"
		case coverage.StateSilent:
			row.Last, row.Status, row.Bad = "silent since "+ago(s.Watermark, now), "No records since "+ago(s.Watermark, now), true
		case coverage.StateQuiet:
			row.Last, row.Status, row.Bad = "far quieter than usual", "Sending far fewer records than usual", true
		default:
			row.Last, row.Status = ago(s.LastEvent, now), "Sending records · last "+ago(s.LastEvent, now)
			if s.Pull() {
				row.Status = "Checked " + ago(s.Watermark, now) + " · last record " + ago(s.LastEvent, now)
			}
		}
		if s.Own {
			own = append(own, row)
		} else {
			out = append(out, row)
		}
	}
	return append(out, own...), nil
}

type traceRow struct {
	Time, User, Summary, Result, Event string
	Steps                              int
	at                                 string
}

var whens = []struct {
	Value, Label string
	d            time.Duration
}{
	{"1", "Last 24 hours", 24 * time.Hour}, {"7", "Last 7 days", 7 * 24 * time.Hour},
	{"30", "Last 30 days", 30 * 24 * time.Hour}, {"all", "All time", 0},
}

const pageSize = 25

// traceList groups a service's records into traces: one row for each piece
// of work, or for each record that stands alone.
func (c *Console) traceList(ctx context.Context, tx *db.Tx, tenant, service string, since time.Time) ([]traceRow, error) {
	args := []any{tenant, service}
	q := `select coalesce(chain_id, id) from events_idx where tenant_id = ? and source_id = ? and class not in ` + noise
	if !since.IsZero() {
		q += ` and event_time >= ?`
		args = append(args, contract.FormatSortable(since))
	}
	rows, err := tx.Query(ctx, q+` group by coalesce(chain_id, id) order by max(event_time) desc limit 500`, args...)
	if err != nil {
		return nil, err
	}
	var groups []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			rows.Close()
			return nil, err
		}
		groups = append(groups, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(groups) == 0 {
		return nil, err
	}
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(groups)), ", ")
	args = []any{tenant}
	for _, g := range groups {
		args = append(args, g)
	}
	// Every record of each piece of work, whichever service sent it.
	rows, err = tx.Query(ctx, `select coalesce(chain_id, id), id, event_time, outcome, body from events_idx
		where tenant_id = ? and coalesce(chain_id, id) in (`+marks+`) and class not in `+noise+` order by ingest_seq`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type group struct {
		row      traceRow
		outcomes []string
		best     int
		human    bool
	}
	byGroup := map[string]*group{}
	for rows.Next() {
		var g, id, at, outcome, body string
		if err := rows.Scan(&g, &id, &at, &outcome, &body); err != nil {
			return nil, err
		}
		v, err := contract.ParseJSON([]byte(body))
		ev, _ := v.(map[string]any)
		if err != nil || ev == nil {
			continue
		}
		grp := byGroup[g]
		if grp == nil {
			grp = &group{best: -1}
			grp.row.Event = id
			byGroup[g] = grp
		}
		grp.row.Steps++
		grp.outcomes = append(grp.outcomes, outcome)
		if at > grp.row.at {
			grp.row.at = at
		}
		// The person the work was for; failing that, whoever acted first.
		if human, all := who(ev); human != "" && !grp.human {
			grp.row.User, grp.human = human, true
		} else if grp.row.User == "" {
			grp.row.User = all
		}
		if w := weight(ev); w > grp.best {
			grp.best = w
			_, grp.row.Summary, _ = describe(ev)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]traceRow, 0, len(groups))
	for _, g := range groups {
		if grp := byGroup[g]; grp != nil {
			grp.row.Result = result(grp.outcomes)
			grp.row.Time = when(grp.row.at, c.now())
			out = append(out, grp.row)
		}
	}
	return out, nil
}

func (c *Console) attention(ctx context.Context, tx *db.Tx, tenant string) ([]string, error) {
	open, err := completeness.Findings(ctx, tx, tenant, true)
	// Several findings about the same thing are said once.
	var out []string
	said := map[string]bool{}
	lost := map[string]float64{}
	var lostOrder []string
	for _, f := range open {
		if f.Kind == completeness.KindLoss {
			source := fmt.Sprint(f.Body["source_id"])
			if _, seen := lost[source]; !seen {
				lostOrder = append(lostOrder, source)
			}
			n, _ := f.Body["count"].(float64)
			lost[source] += n
			continue
		}
		if text := findingText(f); !said[text] {
			said[text] = true
			out = append(out, text)
		}
	}
	for _, source := range lostOrder {
		out = append(out, fmt.Sprintf("%d records from %s never arrived, and nothing explains why.", int(lost[source]), source))
	}
	if len(out) > 6 {
		out = append(out[:6], fmt.Sprintf("…and %d more.", len(out)-6))
	}
	return out, err
}

func (c *Console) traces(w http.ResponseWriter, r *http.Request) {
	s, ok := c.enter(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	period := whens[1]
	for _, p := range whens {
		if p.Value == q.Get("when") {
			period = p
		}
	}
	var since time.Time
	if period.d > 0 {
		since = c.now().Add(-period.d)
	}
	var services []serviceRow
	var rows []traceRow
	var attention []string
	selected := q.Get("service")
	err := c.DB.TenantTx(r.Context(), s.grant.Tenant, func(tx *db.Tx) (err error) {
		if services, err = c.services(r.Context(), tx, s.grant.Tenant); err != nil {
			return err
		}
		known := false
		for _, sv := range services {
			known = known || sv.ID == selected
		}
		if !known {
			selected = ""
			for _, kind := range []string{"AI agent", "Service", "Connected app"} {
				for _, sv := range services {
					if sv.Count > 0 && sv.Kind == kind && selected == "" {
						selected = sv.ID
					}
				}
			}
		}
		if selected == "" {
			return nil
		}
		if rows, err = c.traceList(r.Context(), tx, s.grant.Tenant, selected, since); err != nil {
			return err
		}
		attention, err = c.attention(r.Context(), tx, s.grant.Tenant)
		return err
	})
	if err != nil {
		c.message(w, http.StatusServiceUnavailable, s, "Not available right now", "The records cannot be read at the moment. Try again shortly.")
		return
	}
	if selected == "" {
		render(w, http.StatusOK, "firstrun", s.base("Getting started", "traces"))
		return
	}
	// Search and result are applied to what a person sees on the row.
	search, want := strings.ToLower(strings.TrimSpace(q.Get("q"))), q.Get("result")
	var shown []traceRow
	for _, t := range rows {
		if want != "" && want != "All" && t.Result != want {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(t.User+" "+t.Summary), search) {
			continue
		}
		shown = append(shown, t)
	}
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 0 || page*pageSize >= len(shown) {
		page = 0
	}
	link := func(p int) string {
		v := url.Values{"service": {selected}, "when": {period.Value}, "page": {strconv.Itoa(p)}}
		if search != "" {
			v.Set("q", q.Get("q"))
		}
		if want != "" {
			v.Set("result", want)
		}
		return "/console/?" + v.Encode()
	}
	data := s.base(selected, "traces")
	for i := range services {
		if services[i].ID == selected {
			services[i].On = true
			data["Service"] = services[i]
		}
	}
	data["Services"], data["Attention"] = services, attention
	data["Total"] = len(shown)
	data["Traces"] = shown[page*pageSize : min(len(shown), (page+1)*pageSize)]
	data["Q"], data["Result"], data["When"], data["WhenLabel"] = q.Get("q"), want, period.Value, strings.ToLower(period.Label)
	data["Results"], data["Whens"] = []string{"All", "Allowed", "Denied", "Failed"}, whens
	if page > 0 {
		data["Prev"] = link(page - 1)
	}
	if (page+1)*pageSize < len(shown) {
		data["Next"] = link(page + 1)
	}
	render(w, http.StatusOK, "traces", data)
}

type step struct {
	Kind, Title, Detail, Time, Source, Link, Strength string
	Gap                                               bool
}

func (c *Console) trace(w http.ResponseWriter, r *http.Request) {
	s, ok := c.enter(w, r, false)
	if !ok {
		return
	}
	id := r.URL.Query().Get("event")
	var ch map[string]any
	err := c.DB.TenantTx(r.Context(), s.grant.Tenant, func(tx *db.Tx) (err error) {
		ch, err = chain.Query(r.Context(), tx, s.grant.Tenant, id, c.now())
		return err
	})
	if err != nil {
		c.message(w, http.StatusServiceUnavailable, s, "Not available right now", "This trace cannot be put together at the moment. Try again shortly.")
		return
	}
	nodes, _ := ch["nodes"].([]any)
	if id == "" || len(nodes) == 0 {
		c.message(w, http.StatusNotFound, s, "Trace not found", "There is no record with that reference in this organisation.")
		return
	}
	edges, _ := ch["edges"].([]any)
	now := c.now()
	// A person reads a trace in the order things happened: the permission
	// granted months ago comes first. A step that could not be recorded
	// sits straight after the step that led to it.
	happened := map[string]string{}
	for _, n := range nodes {
		node, _ := n.(map[string]any)
		happened[str(node, "id")] = contract.SortableTime(str(node, contract.FieldEventTime))
	}
	for _, e := range edges {
		em, _ := e.(map[string]any)
		if str(em, "method") == "coverage-manifest" {
			happened[str(em, "to")] = happened[str(em, "from")] + "~"
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		a, _ := nodes[i].(map[string]any)
		b, _ := nodes[j].(map[string]any)
		return happened[str(a, "id")] < happened[str(b, "id")]
	})
	titles := map[string]string{}
	shown := map[string]bool{}
	var steps []step
	var ids []string
	var heading, human, service, firstAt string
	best := -1
	for i, n := range nodes {
		node, _ := n.(map[string]any)
		nid := str(node, "id")
		st := step{}
		if node["gap"] == true {
			st = step{Gap: true, Kind: "Not recorded", Title: "What happened in " + str(node, "system"),
				Detail: "This step cannot be shown: " + gapReasons[str(node, "reason")] + "."}
		} else {
			st.Kind, st.Title, st.Detail = describe(node)
			titles[nid] = st.Title
			st.Time = when(str(node, contract.FieldEventTime), now)
			st.Source = "Recorded by " + str(node, contract.FieldSourceID)
			if str(node, contract.FieldSourceClass) == "attested" {
				st.Source = "Reported by " + str(node, contract.FieldSourceID) + " (taken from its own log)"
			}
			ids = append(ids, nid)
			if h, _ := who(node); human == "" {
				human = h
			}
			if nid == id {
				service = str(node, contract.FieldSourceID)
			}
			// The trace is dated by its latest step: when the work was done,
			// not when the permission behind it was first granted.
			firstAt = st.Time
			if wt := weight(node); wt > best {
				best, heading = wt, st.Title
			}
		}
		if i > 0 {
			// How this step hangs on what came before: its least sure link.
			conf, method, other, found := 2.0, "", "", false
			for _, e := range edges {
				em, _ := e.(map[string]any)
				a, b := str(em, "from"), str(em, "to")
				if (a == nid && shown[b]) || (b == nid && shown[a]) {
					cf, has := em["confidence"].(float64)
					if !has {
						cf = 0
					}
					if cf < conf {
						conf, method, found = cf, str(em, "method"), true
						if other = a; a == nid {
							other = b
						}
					}
				}
			}
			if found {
				st.Link, st.Strength = linkText(method, conf)
				// An uncertain link says which earlier step it is to.
				if st.Strength == "likely" && titles[other] != "" {
					st.Link += ". Linked to: " + titles[other]
				}
			}
		}
		shown[nid] = true
		steps = append(steps, st)
	}
	data := s.base(heading, "traces")
	data["Heading"], data["Steps"], data["Service"] = heading, steps, service
	sub := firstAt
	if human != "" {
		sub += " · on behalf of " + human
	}
	data["Sub"] = sub + " · " + plural(len(steps), "step")
	// The check: each record against its segment's hash tree, and the tree
	// against a signed checkpoint.
	data["Verified"] = "unknown"
	if c.PublicKey != nil {
		if pub, err := c.PublicKey(r.Context(), s.grant.Tenant); err == nil {
			doc, err := c.API.ExportEvents(r.Context(), s.grant.Tenant, ids)
			if err == nil {
				report, verr := verify.Export(r.Context(), bytes.NewReader(doc), verify.ExportOptions{PublicKey: pub})
				switch {
				case verr == nil && report.OK() && report.Events == len(ids):
					data["Verified"] = "yes"
				case verr == nil:
					data["Verified"] = "no"
				}
			}
		}
	}
	if ch["provisional"] == true {
		var names []string
		behind, _ := ch["behind"].([]any)
		for _, b := range behind {
			bm, _ := b.(map[string]any)
			names = append(names, str(bm, "source_id"))
		}
		data["Provisional"] = "Records from " + strings.Join(names, ", ") + " can still arrive. This trace may still change."
	}
	if wl, _ := ch["weakest_link"].(map[string]any); wl != nil {
		if conf, _ := wl["confidence"].(float64); conf < 1 {
			data["Weakest"] = fmt.Sprintf("Least certain link: %d%%", int(conf*100+0.5))
		}
	}
	raw, _ := json.MarshalIndent(nodes, "", "  ")
	data["Raw"] = string(raw)
	render(w, http.StatusOK, "trace", data)
}

var connectorLabels = map[string]string{
	"idp-audit": "Sign-in provider", "agent-registry": "Agent registry", "vendor-audit": "Business app",
}

var retentionLabels = []struct{ Class, Label string }{
	{"execution", "Step-by-step detail"}, {"payload", "Request and response content"},
}

var keepChoices = []int{30, 90, 365, 7 * 365}

func (c *Console) settingsData(ctx context.Context, s *session) (map[string]any, error) {
	data := s.base("Settings", "settings")
	now := c.now()
	var services []serviceRow
	var open []completeness.Finding
	twoPerson := map[string]bool{}
	err := c.DB.TenantTx(ctx, s.grant.Tenant, func(tx *db.Tx) (err error) {
		if services, err = c.services(ctx, tx, s.grant.Tenant); err != nil {
			return err
		}
		open, err = completeness.Findings(ctx, tx, s.grant.Tenant, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	err = c.DB.ControlTx(ctx, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select class, field from two_person_fields where tenant_id = ?`, s.grant.Tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var class, f string
			if err := rows.Scan(&class, &f); err != nil {
				return err
			}
			twoPerson[class+"\x00"+f] = true
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	var listed []serviceRow
	for _, sv := range services {
		if sv.Kind != "This audit service" {
			listed = append(listed, sv)
		}
	}
	data["Services"] = listed
	if n := len(open); n > 0 {
		data["Open"] = plural(n, "alert")
	}
	var kinds []map[string]string
	for _, k := range connect.Kinds() {
		label := connectorLabels[k]
		if label == "" {
			label = k
		}
		kinds = append(kinds, map[string]string{"Kind": k, "Label": label})
	}
	data["Kinds"] = kinds

	rules, err := retention.Rules(ctx, c.DB, s.grant.Tenant)
	if err != nil {
		return nil, err
	}
	var ret []map[string]any
	for _, rl := range retentionLabels {
		current, note := time.Duration(0), "No limit set: kept until an administrator chooses one."
		for _, r := range rules {
			if r.Class == rl.Class {
				current, note = r.Keep, "Set by "+r.SetBy+"."
			}
		}
		var options []map[string]any
		if current == 0 {
			options = append(options, map[string]any{"Value": "", "Label": "No limit", "On": true})
		}
		listedCurrent := current == 0
		for _, days := range keepChoices {
			d := time.Duration(days) * 24 * time.Hour
			listedCurrent = listedCurrent || d == current
			options = append(options, map[string]any{"Value": strconv.Itoa(days), "Label": span(d), "On": d == current})
		}
		if !listedCurrent {
			options = append(options, map[string]any{"Value": "keep", "Label": span(current), "On": true})
		}
		label := "No limit"
		if current > 0 {
			label = span(current)
		}
		ret = append(ret, map[string]any{"Class": rl.Class, "Label": rl.Label, "Note": note, "Options": options, "Current": label})
	}
	data["Retention"] = ret

	grants, err := access.List(ctx, c.DB, s.grant.Tenant)
	if err != nil {
		return nil, err
	}
	roles := map[string]string{access.KindRead: "Viewer", access.KindOperator: "Administrator", access.KindReidentify: "Can reveal hidden fields", access.KindStaff: "Audit provider staff"}
	var people []map[string]any
	for _, g := range grants {
		scope := "All services"
		if len(g.Scope.Sources) > 0 {
			scope = "Only " + strings.Join(g.Scope.Sources, ", ")
		}
		until, ended := "Until "+parseTime(g.ExpiresAt).Format("Jan 2, 2006"), false
		switch {
		case g.RevokedAt != "":
			until, ended = "Removed", true
		case g.Check(now) != nil:
			until, ended = "Ended", true
		}
		people = append(people, map[string]any{
			"ID": g.ID, "Name": g.Grantee, "Scope": scope, "Role": roles[g.Kind], "Until": until, "Ended": ended,
			"CanRevoke": !ended && g.ID != s.grant.ID,
		})
	}
	data["People"] = people

	var sensitive []map[string]any
	if c.Registry != nil {
		for _, cl := range c.Registry.All() {
			for _, f := range cl.Sensitive {
				sensitive = append(sensitive, map[string]any{"Class": cl.Name, "Field": f, "TwoPerson": twoPerson[cl.Name+"\x00"+f]})
			}
		}
	}
	sort.Slice(sensitive, func(i, j int) bool { return sensitive[i]["Class"].(string) < sensitive[j]["Class"].(string) })
	data["Sensitive"] = sensitive
	return data, nil
}

func (c *Console) showSettings(w http.ResponseWriter, r *http.Request, s *session, more map[string]any) {
	data, err := c.settingsData(r.Context(), s)
	if err != nil {
		c.message(w, http.StatusServiceUnavailable, s, "Not available right now", "The settings cannot be read at the moment. Try again shortly.")
		return
	}
	for k, v := range more {
		data[k] = v
	}
	render(w, http.StatusOK, "settings", data)
}

func (c *Console) settings(w http.ResponseWriter, r *http.Request) {
	if s, ok := c.enter(w, r, false); ok {
		c.showSettings(w, r, s, nil)
	}
}

// change runs a settings change for an administrator and shows the result.
func (c *Console) change(w http.ResponseWriter, r *http.Request, do func(s *session) (map[string]any, error)) {
	if !sameOrigin(r) {
		http.Error(w, "this form was sent from another site", http.StatusForbidden)
		return
	}
	s, ok := c.enter(w, r, true)
	if !ok {
		return
	}
	more, err := do(s)
	if err != nil {
		more = map[string]any{"Error": strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."}
	}
	c.showSettings(w, r, s, more)
}

func (c *Console) setRetention(w http.ResponseWriter, r *http.Request) {
	c.change(w, r, func(s *session) (map[string]any, error) {
		days, err := strconv.Atoi(r.FormValue("keep"))
		if err != nil || days < 1 {
			return map[string]any{"Done": "Nothing was changed."}, nil
		}
		rule, err := retention.SetRule(r.Context(), c.DB, s.grant.Tenant, r.FormValue("class"), time.Duration(days)*24*time.Hour, s.grant.Grantee, c.now())
		if err != nil {
			return nil, err
		}
		return map[string]any{"Done": "Saved: keep for " + span(rule.Keep) + "."}, nil
	})
}

func (c *Console) addPerson(w http.ResponseWriter, r *http.Request) {
	c.change(w, r, func(s *session) (map[string]any, error) {
		days, _ := strconv.Atoi(r.FormValue("days"))
		if days < 1 || days > 90 {
			return nil, errors.New("access lasts between 1 and 90 days")
		}
		who := strings.TrimSpace(r.FormValue("who"))
		// The console gives out viewer keys only. Wider keys are an
		// operator's job at the command line.
		g, token, err := access.Create(r.Context(), c.DB, access.New{
			Tenant: s.grant.Tenant, Grantee: who, Kind: access.KindRead, TTL: time.Duration(days) * 24 * time.Hour, GrantedBy: s.grant.Grantee,
		}, c.now())
		if err != nil {
			return nil, err
		}
		return map[string]any{"NewKey": token, "NewKeyFor": who, "NewKeyUntil": parseTime(g.ExpiresAt).Format("Jan 2, 2006")}, nil
	})
}

func (c *Console) removePerson(w http.ResponseWriter, r *http.Request) {
	c.change(w, r, func(s *session) (map[string]any, error) {
		id := r.FormValue("id")
		grants, err := access.List(r.Context(), c.DB, s.grant.Tenant)
		if err != nil {
			return nil, err
		}
		for _, g := range grants {
			// Only a key of this organisation, and never one's own.
			if g.ID == id && g.ID != s.grant.ID {
				if err := access.Revoke(r.Context(), c.DB, id, c.now()); err != nil {
					return nil, err
				}
				return map[string]any{"Done": "Access removed for " + g.Grantee + "."}, nil
			}
		}
		return nil, errors.New("that access key was not found")
	})
}

func (c *Console) connectApp(w http.ResponseWriter, r *http.Request) {
	c.change(w, r, func(s *session) (map[string]any, error) {
		settings := map[string]string{"url": strings.TrimSpace(r.FormValue("url"))}
		if u, err := url.Parse(settings["url"]); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("the address must start with https:// or http://")
		}
		if token := r.FormValue("token"); token != "" {
			settings["token"] = token
		}
		name := strings.TrimSpace(r.FormValue("name"))
		err := connect.Add(r.Context(), c.DB, connect.Config{Tenant: s.grant.Tenant, Name: name, Kind: r.FormValue("kind"), Settings: settings})
		if err != nil {
			return nil, err
		}
		return map[string]any{"Done": "Connected " + name + ". Its records will appear within a minute if the address and token are right."}, nil
	})
}
