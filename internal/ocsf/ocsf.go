// Package ocsf renders audit events in the Open Cybersecurity Schema
// Framework, for a SIEM. Only classes whose registry entry names an OCSF
// class are mapped; the event as recorded travels with it under "unmapped",
// so nothing is lost in translation.
package ocsf

import (
	"fmt"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// Version is the OCSF schema version the mapping follows.
const Version = "1.3.0"

type class struct {
	uid      int
	category int
	name     string
}

// classes are the OCSF classes the registry's "ocsf" values name.
var classes = map[string]class{
	"api_activity":   {6003, 6, "API Activity"},
	"user_access":    {3005, 3, "User Access Management"},
	"account_change": {3001, 3, "Account Change"},
}

// activities gives the OCSF activity of each mapped audit class. 99 is Other.
var activities = map[string]int{
	"audit.query": 2, "audit.export": 2, "audit.staff_access": 2, "audit.reidentify": 99,
	"iam.grant": 1, "iam.revoke": 2,
	"iam.identifier.assigned": 99, "iam.subject.deactivated": 5,
}

// Mapped reports whether a registry "ocsf" value is one this package maps.
func Mapped(name string) bool { _, ok := classes[name]; return ok }

// Map renders an event as an OCSF object. ocsfClass is the class's "ocsf"
// value in the registry.
func Map(ev map[string]any, ocsfClass string) (map[string]any, error) {
	c, ok := classes[ocsfClass]
	if !ok {
		return nil, fmt.Errorf("there is no mapping to OCSF class %q", ocsfClass)
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	name := str(ev, contract.FieldClass)
	activity, ok := activities[name]
	if !ok {
		activity = 99
	}
	at, err := time.Parse(time.RFC3339Nano, str(ev, contract.FieldEventTime))
	if err != nil {
		return nil, fmt.Errorf("event %s has no usable time", str(ev, contract.FieldID))
	}
	ext, _ := ev[contract.FieldExtension].(map[string]any)
	principals, _ := ev[contract.FieldPrincipal].([]any)
	actor := map[string]any{}
	if len(principals) > 0 {
		// The one that acted is last in the chain; whoever it acted for is first.
		last, _ := principals[len(principals)-1].(map[string]any)
		actor["user"] = map[string]any{"uid": str(last, "id"), "name": str(last, "id"), "type": str(last, "kind")}
		if len(principals) > 1 {
			first, _ := principals[0].(map[string]any)
			actor["invoked_by"] = str(first, "id")
		}
	}
	status, statusID := "Success", 1
	if o := str(ev, contract.FieldOutcome); o == "denied" || o == "failed" {
		status, statusID = "Failure", 2
	}
	out := map[string]any{
		"class_uid": c.uid, "class_name": c.name, "category_uid": c.category, "activity_id": activity,
		"type_uid": c.uid*100 + activity, "severity_id": 1, "time": at.UnixMilli(),
		"status": status, "status_id": statusID, "actor": actor,
		"metadata": map[string]any{
			"version": Version, "uid": str(ev, contract.FieldID), "event_code": name,
			"product": map[string]any{"name": "trustgraph audit", "vendor_name": "agentsurf"},
			"labels":  []any{"source_class:" + str(ev, contract.FieldSourceClass)},
		},
		"unmapped": ev,
	}
	switch ocsfClass {
	case "api_activity":
		out["api"] = map[string]any{"operation": str(ev, contract.FieldAction), "service": map[string]any{"name": str(ev, contract.FieldSourceID)}}
		out["src_endpoint"] = map[string]any{"name": str(ev, contract.FieldSourceID)}
	case "user_access":
		out["user"] = map[string]any{"uid": str(ext, "subject"), "name": str(ext, "subject")}
		privilege := str(ext, "permission")
		if privilege == "" {
			privilege = "grant:" + str(ext, "grant_id")
		}
		out["privileges"] = []any{privilege}
	case "account_change":
		out["user"] = map[string]any{"uid": str(ext, "subject"), "name": str(ext, "subject")}
	}
	return out, nil
}

// Validate checks an object against the attributes OCSF requires of its
// class. It covers the base event and the three classes this package maps;
// it is not the whole OCSF schema.
func Validate(o map[string]any) []string {
	var problems []string
	num := func(k string) (float64, bool) {
		switch v := o[k].(type) {
		case float64:
			return v, true
		case int:
			return float64(v), true
		case int64:
			return float64(v), true
		}
		problems = append(problems, k+" is required and must be a number")
		return 0, false
	}
	uid, _ := num("class_uid")
	category, _ := num("category_uid")
	activity, _ := num("activity_id")
	typeUID, _ := num("type_uid")
	num("severity_id")
	if t, ok := num("time"); ok && t <= 0 {
		problems = append(problems, "time must be milliseconds since the epoch")
	}
	if typeUID != uid*100+activity {
		problems = append(problems, "type_uid must be class_uid * 100 + activity_id")
	}
	meta, _ := o["metadata"].(map[string]any)
	product, _ := meta["product"].(map[string]any)
	if v, _ := meta["version"].(string); v == "" {
		problems = append(problems, "metadata.version is required")
	}
	if v, _ := product["vendor_name"].(string); v == "" {
		problems = append(problems, "metadata.product.vendor_name is required")
	}
	object := func(k string) map[string]any {
		m, _ := o[k].(map[string]any)
		if m == nil {
			problems = append(problems, k+" is required")
		}
		return m
	}
	var known *class
	for _, c := range classes {
		if float64(c.uid) == uid {
			c := c
			known = &c
		}
	}
	switch {
	case known == nil:
		problems = append(problems, fmt.Sprintf("class_uid %v is not one of the mapped classes", uid))
	case float64(known.category) != category:
		problems = append(problems, fmt.Sprintf("class %d belongs to category %d", known.uid, known.category))
	}
	switch uid {
	case 6003:
		object("actor")
		if api := object("api"); api != nil {
			if op, _ := api["operation"].(string); op == "" {
				problems = append(problems, "api.operation is required")
			}
		}
		object("src_endpoint")
	case 3005:
		object("user")
		if p, _ := o["privileges"].([]any); len(p) == 0 {
			problems = append(problems, "privileges is required")
		}
	case 3001:
		object("user")
	}
	return problems
}
