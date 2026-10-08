package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/contract"
)

// This file turns records into sentences. The console is for people who do
// not read JSON: every class, link and finding it shows is said in plain
// words here, and nowhere else.

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func ext(ev map[string]any) map[string]any {
	m, _ := ev[contract.FieldExtension].(map[string]any)
	return m
}

// field returns an extension value fit to show. An encrypted field shows as
// hidden, never as ciphertext.
func field(ev map[string]any, name string) string {
	switch v := ext(ev)[name].(type) {
	case string:
		return v
	case float64:
		return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".")
	case bool:
		if v {
			return "yes"
		}
		return "no"
	case map[string]any:
		if contract.IsEnvelope(v) {
			return "[hidden]"
		}
	}
	return ""
}

// who returns the people and programs behind an event, first to last.
func who(ev map[string]any) (human, all string) {
	principals, _ := ev[contract.FieldPrincipal].([]any)
	var parts []string
	for _, p := range principals {
		m, _ := p.(map[string]any)
		id := str(m, "id")
		if str(m, "kind") == "human" && human == "" {
			human = id
		}
		parts = append(parts, id)
	}
	return human, strings.Join(parts, " → ")
}

// describe says what one event is: a short kind, a title and a detail line.
func describe(ev map[string]any) (kind, title, detail string) {
	f := func(name string) string { return field(ev, name) }
	or := func(v, fallback string) string {
		if v == "" {
			return fallback
		}
		return v
	}
	_, actors := who(ev)
	switch str(ev, contract.FieldClass) {
	case "agent.identity.registered":
		return "Agent", "Agent " + f("agent_id") + " was registered", "Owner: " + or(f("owner"), "none named")
	case "agent.identity.rotated":
		return "Agent", "Agent " + f("agent_id") + " was given a new credential", ""
	case "agent.identity.retired":
		return "Agent", "Agent " + f("agent_id") + " was retired", f("reason")
	case "approval.granted":
		return "Approval", "Approved: " + or(f("task"), "a task"), "By " + actors
	case "agent.run.start":
		return "Run", "Started task “" + or(f("task"), "untitled") + "”", "Agent " + f("agent_id")
	case "agent.run.end":
		return "Run", "Task finished: " + or(f("status"), "done"), "Agent " + f("agent_id")
	case "policy.decision":
		verb := "Allowed"
		if f("decision") == "denied" {
			verb = "Denied"
		}
		return "Policy check", verb + " by policy “" + f("policy") + "”", f("reason")
	case "agent.tool.call":
		title := "Used " + f("tool") + " on " + f("integration")
		if str(ev, contract.FieldOutcome) == "denied" {
			title = "Tried to use " + f("tool") + " on " + f("integration")
		}
		return "Tool call", title, str(ev, contract.FieldResource)
	case "agent.tool.result":
		return "Tool result", f("tool") + " returned: " + or(f("status"), "done"), str(ev, contract.FieldResource)
	case "record.effect":
		return "Change", f("record") + " was " + f("operation") + " in " + f("system"), "Recorded as done by " + f("actor")
	case "iam.grant":
		how := "for one piece of work"
		if f("standing") == "yes" {
			how = "standing access"
		}
		return "Permission", "Granted " + f("permission") + " to " + f("subject"), how
	case "iam.revoke":
		return "Permission", "Removed a permission from " + f("subject"), f("reason")
	case "iam.identifier.assigned":
		return "Identity", f("identifier") + " was assigned to " + f("subject"), ""
	case "iam.subject.deactivated":
		return "Identity", f("subject") + " left or was deactivated", f("reason")
	case "order.placed":
		return "Order", "Order " + f("order_id") + " was placed", f("amount") + " " + f("currency")
	case "audit.query":
		return "View", "Someone looked at the audit records", "By " + actors
	case "audit.export":
		return "Export", "Audit records were exported", "By " + actors
	case "audit.reidentify":
		return "Hidden field", "A hidden field was revealed", "By " + actors + ". Reason: " + f("reason")
	case "audit.staff_access":
		return "Staff access", "The audit provider's staff looked at records", "Reason: " + f("reason")
	case "resolution.override":
		return "Identity", "An identity was corrected by hand", "By " + actors + ". Reason: " + f("reason")
	case "audit.tombstone":
		if str(ev, contract.FieldOutcome) == "denied" {
			return "Retention", "Old records were kept because of a legal hold", ""
		}
		return "Retention", "Old records were removed under the retention rule", f("rule")
	case "audit.hold":
		return "Legal hold", "A legal hold was " + f("operation"), f("reason")
	case "audit.refusal":
		return "Refused record", "A record was refused: " + f("reason"), f("refused_class")
	}
	title = strings.TrimSpace(str(ev, contract.FieldAction) + " " + str(ev, contract.FieldResource))
	if title == "" {
		title = str(ev, contract.FieldClass)
	}
	return strings.ReplaceAll(str(ev, contract.FieldClass), ".", " "), title, "By " + actors
}

// weight orders the events of one trace by how well each sums it up.
func weight(ev map[string]any) int {
	switch class := str(ev, contract.FieldClass); {
	case class == "policy.decision" && field(ev, "decision") == "denied":
		return 5
	case class == "record.effect":
		return 4
	case class == "agent.tool.call":
		return 3
	case class == "agent.run.start":
		return 2
	case class == "agent.run.end" || class == "agent.tool.result" || class == "policy.decision":
		return 0
	}
	return 1
}

// result sums up the outcomes of a trace's events.
func result(outcomes []string) string {
	out := "Allowed"
	for _, o := range outcomes {
		switch o {
		case "denied":
			return "Denied"
		case "failed":
			out = "Failed"
		}
	}
	return out
}

var gapReasons = map[string]string{
	"no_audit_interface": "this system has no audit log that can be read",
	"not_enabled":        "this system is not connected",
	"retention_expired":  "this system no longer keeps records that old",
	"out_of_scope":       "this system is outside what was agreed to be recorded",
}

var methods = map[string]string{
	"credential":  "the credential that was used",
	"fingerprint": "what was changed",
	"actor-time":  "who acted and when",
}

// linkText says how sure a link between two steps is.
func linkText(method string, confidence float64) (text, strength string) {
	switch {
	case method == "coverage-manifest":
		return "No record can be shown for the next step", "none"
	case confidence >= 1:
		return "Linked for certain", "sure"
	}
	by := methods[method]
	if by == "" {
		by = method
	}
	return fmt.Sprintf("Likely linked (%d%%): matched by %s", int(confidence*100+0.5), by), "likely"
}

// findingText says a finding in one sentence.
func findingText(f completeness.Finding) string {
	b := f.Body
	switch f.Kind {
	case "orphan_agent":
		switch b["reason"] {
		case "no_owner":
			return fmt.Sprintf("Agent %s has no owner.", f.Subject)
		case "owner_departed":
			return fmt.Sprintf("Agent %s is owned by %v, who has left.", f.Subject, b["owner"])
		}
		return fmt.Sprintf("Agent %s names an owner, %v, who is not known to the sign-in provider.", f.Subject, b["owner"])
	case "silent_source":
		if b["reason"] == "below_expected_volume" {
			return fmt.Sprintf("%s is sending far fewer records than usual.", f.Subject)
		}
		return fmt.Sprintf("%s has stopped sending records. Recent traces that involve it may be incomplete.", f.Subject)
	case completeness.KindSilent:
		return fmt.Sprintf("A program in %v stopped reporting without a clean shutdown.", b["source_id"])
	case completeness.KindLoss:
		return fmt.Sprintf("%v records from %v never arrived, and nothing explains why.", b["count"], b["source_id"])
	case "correction":
		return "A link in a trace was corrected after better evidence arrived. Anyone who relied on the earlier version should look again."
	}
	return f.Kind + ": " + f.Subject
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, _ = time.Parse("2006-01-02T15:04:05.000000000Z", s)
	}
	return t
}

// when shows a time for a person: the day and the minute, in UTC.
func when(s string, now time.Time) string {
	t := parseTime(s)
	if t.IsZero() {
		return ""
	}
	if now.Sub(t) < 24*time.Hour && now.Day() == t.UTC().Day() {
		return t.UTC().Format("15:04") + " UTC"
	}
	if now.Year() == t.UTC().Year() {
		return t.UTC().Format("Jan 2, 15:04") + " UTC"
	}
	return t.UTC().Format("Jan 2 2006, 15:04") + " UTC"
}

// ago says how long ago something was, roughly.
func ago(s string, now time.Time) string {
	t := parseTime(s)
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < 90*time.Second:
		return "just now"
	case d < 90*time.Minute:
		return fmt.Sprintf("%d min ago", int(d.Minutes()+0.5))
	case d < 36*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()+0.5))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24+0.5))
}

// span says a duration the way a person would.
func span(d time.Duration) string {
	switch {
	case d >= 365*24*time.Hour && d%(365*24*time.Hour) == 0:
		return plural(int(d/(365*24*time.Hour)), "year")
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return plural(int(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return plural(int(d/time.Minute), "minute")
	}
	return plural(int(d/time.Second), "second")
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
