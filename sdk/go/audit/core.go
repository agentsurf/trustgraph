// Package audit is the thin Go SDK: it builds classed events from the
// registry's classes. There is no constructor that takes a class name.
package audit

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Principal is one actor in the chain, as the source names it.
type Principal struct {
	Kind   string
	ID     string
	System string // optional
}

// PayloadRef is a reference to content held elsewhere, with its hash.
type PayloadRef struct {
	Ref  string
	Hash string
}

// Core holds the core fields every generated constructor takes.
type Core struct {
	Principal []Principal // from the originating actor to the one that acted
	Outcome   string
	Action    string // defaults to the class name
	Resource  string // optional
	Authority string // optional
	Payload   *PayloadRef
}

// Draft is a classed event before the emitter stamps tenant, sequence and
// time. Only a generated constructor can build one.
type Draft struct {
	data       map[string]any
	failClosed bool
}

// FailClosed reports whether the event's class is fail-closed: the emit
// returns only once the event is durably recorded, and the business action
// must not proceed if it fails.
func (d Draft) FailClosed() bool { return d.failClosed }

// Class returns the event's class name.
func (d Draft) Class() string { s, _ := d.data["class"].(string); return s }

// ClassVersion returns the event's class version.
func (d Draft) ClassVersion() int { v, _ := d.data["class_version"].(int); return v }

// Map returns the draft in its JSON form.
func (d Draft) Map() map[string]any { return cloneMap(d.data) }

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneMap(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = cloneValue(e)
		}
		return out
	}
	return v
}

const maxSafeInteger = 1<<53 - 1

var (
	timeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)
	hashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// checked is a field value in its JSON form, or the reason it was refused.
type checked struct {
	value any
	err   error
}

type fieldErrors []string

func (e *fieldErrors) set(ext map[string]any, name string, c checked) {
	if c.err != nil {
		*e = append(*e, c.err.Error())
		return
	}
	ext[name] = c.value
}

func (e *fieldErrors) missing(name string) { *e = append(*e, name+" is required") }

func bad(format string, a ...any) checked { return checked{err: fmt.Errorf(format, a...)} }

func checkString(_ string, v string) checked { return checked{value: v} }

func checkInteger(name string, v int64) checked {
	if v > maxSafeInteger || v < -maxSafeInteger {
		return bad("%s must be an integer within the safe range", name)
	}
	return checked{value: v}
}

func checkNumber(name string, v float64) checked {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return bad("%s must be a finite number", name)
	}
	return checked{value: v}
}

func checkBoolean(_ string, v bool) checked { return checked{value: v} }

func checkTimestamp(name string, v string) checked {
	if !timeRe.MatchString(v) {
		return bad("%s must be an RFC 3339 UTC time ending in Z", name)
	}
	return checked{value: v}
}

func checkEnum(name string, v string, values []string) checked {
	for _, allowed := range values {
		if v == allowed {
			return checked{value: v}
		}
	}
	return bad("%s must be one of %s", name, strings.Join(values, ", "))
}

func checkPayloadRef(name string, v PayloadRef) checked {
	if v.Ref == "" || !hashRe.MatchString(v.Hash) {
		return bad("%s must hold a ref and a sha256: hash", name)
	}
	return checked{value: map[string]any{"ref": v.Ref, "hash": v.Hash}}
}

func checkStringList(_ string, v []string) checked {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return checked{value: out}
}

func checkObject(_ string, v map[string]any) checked { return checked{value: cloneMap(v)} }

func newDraft(class string, version int, failClosed bool, core Core, ext map[string]any, errs fieldErrors) (Draft, error) {
	if len(core.Principal) == 0 {
		errs = append(errs, "principal must be a non-empty list, from the originating actor to the one that acted")
	}
	chain := make([]any, 0, len(core.Principal))
	for i, p := range core.Principal {
		if !contains(PrincipalKinds, p.Kind) {
			errs = append(errs, fmt.Sprintf("principal[%d].kind must be one of %s", i, strings.Join(PrincipalKinds, ", ")))
		}
		if p.ID == "" {
			errs = append(errs, fmt.Sprintf("principal[%d].id must be a non-empty string", i))
		}
		entry := map[string]any{"kind": p.Kind, "id": p.ID}
		if p.System != "" {
			entry["system"] = p.System
		}
		chain = append(chain, entry)
	}
	if !contains(Outcomes, core.Outcome) {
		errs = append(errs, "outcome must be one of "+strings.Join(Outcomes, ", "))
	}
	action := core.Action
	if action == "" {
		action = class
	}
	data := map[string]any{
		"class":         class,
		"class_version": version,
		"principal":     chain,
		"action":        action,
		"outcome":       core.Outcome,
		"extension":     ext,
	}
	if core.Resource != "" {
		data["resource"] = core.Resource
	}
	if core.Authority != "" {
		data["authority"] = core.Authority
	}
	if core.Payload != nil {
		c := checkPayloadRef("payload", *core.Payload)
		if c.err != nil {
			errs = append(errs, c.err.Error())
		} else {
			data["payload_ref"] = core.Payload.Ref
			data["payload_hash"] = core.Payload.Hash
		}
	}
	if len(errs) > 0 {
		return Draft{}, errors.New(class + ": " + strings.Join(errs, "; "))
	}
	return Draft{data: data, failClosed: failClosed}, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
