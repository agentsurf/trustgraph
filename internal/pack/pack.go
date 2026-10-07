// Package pack defines the unit of extension. A pack adds what one domain
// needs on top of the core: the identifiers its events share, linkers that
// join events into chains, and questions with a consequence attached. Packs
// are compiled in.
package pack

import (
	"context"
	"time"
)

// Event is an indexed event as a pack sees it.
type Event struct {
	ID        string
	Class     string
	IngestSeq int64
	// Receipt is when ingest received the event, in sortable form.
	Receipt string
	Body    map[string]any
}

// Extension returns a string field of the event's extension.
func (e Event) Extension(name string) string {
	ext, _ := e.Body["extension"].(map[string]any)
	s, _ := ext[name].(string)
	return s
}

// Key is an identifier an event carries that other events may carry too.
type Key struct {
	Name  string
	Value string
}

// Edge types. An edge reads "from, type, to": a run acted-as an agent
// identity; a run caused a tool call; a tool call was authorised-by a policy
// decision.
const (
	AuthorisedBy = "authorised-by"
	ActedAs      = "acted-as"
	OnBehalfOf   = "on-behalf-of"
	Caused       = "caused"
	Targeted     = "targeted"
)

// Join methods, strongest first. Engineering effort goes into climbing this
// ladder, not into guessing better.
const (
	MethodPropagatedID    = "propagated-id"
	MethodNativeReference = "native-reference"
	MethodCredential      = "credential"
	MethodFingerprint     = "fingerprint"
	MethodActorTime       = "actor-time"
)

// Edge is a claim that two events are linked, with how it was joined and how
// sure the join is.
type Edge struct {
	From       string
	To         string
	Type       string
	Confidence float64
	Evidence   map[string]any
	// AssertedAt is the earliest moment the claim could have been made: the
	// later receipt time of what it rests on. It is not the wall clock, so
	// replaying the evidence gives the same edge and the same as-of answers.
	AssertedAt string
}

// Reader is what a linker may look at. It is read-only: a pack writes only
// through what it returns.
type Reader interface {
	// ByKey returns the events that carry a key with this value, in sealed order.
	ByKey(ctx context.Context, name, value string) ([]Event, error)
}

// Linker writes edges. There is one linker per join method.
type Linker interface {
	Method() string
	Version() string
	// Link returns the edges that involve ev. It is called once for every
	// event, in sealed order, so a link is found whichever end arrives last.
	Link(ctx context.Context, ev Event, r Reader) ([]Edge, error)
}

// Consequence is what makes someone obliged to look at a question's answer.
// A question without one does not ship.
type Consequence struct {
	Kind        string // investigation | alert | report | pack
	Description string
}

// Chains lets a question walk the graph.
type Chains interface {
	Reader
	// Chain returns the chain an event belongs to, as of a time.
	Chain(ctx context.Context, eventID string, asOf time.Time) (map[string]any, error)
}

// Question is a named, as-of query with a consequence attached.
type Question interface {
	Name() string
	Consequence() Consequence
	Answer(ctx context.Context, c Chains, params map[string]string, asOf time.Time) (map[string]any, error)
}

// Pack is one domain's extension.
type Pack interface {
	Name() string
	// Keys returns the shared identifiers an event carries.
	Keys(ev Event) []Key
	Linkers() []Linker
	Questions() []Question
}

// Later returns the later of two sortable times.
func Later(a, b string) string {
	if a > b {
		return a
	}
	return b
}
