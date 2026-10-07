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
	// Method, when set, is the join method of this edge. A linker that
	// climbs the ladder itself, choosing the strongest join it can make,
	// sets it; otherwise the linker's own method is used.
	Method string
	// Variant tells apart two claims about the same pair of events by the
	// same method, such as the same join re-made with more candidates.
	Variant string
	// Supersedes, when set, is the id of the edge this one replaces, and
	// Reason says why. The replaced edge is kept.
	Supersedes string
	Reason     string
}

// Claim is an edge that has been asserted and not superseded.
type Claim struct {
	ID         string
	From, To   string
	Type       string
	Method     string
	Confidence float64
	Evidence   map[string]any
}

// Reader is what a linker may look at. It is read-only: a pack writes only
// through what it returns.
type Reader interface {
	// ByKey returns the events that carry a key with this value, in sealed order.
	ByKey(ctx context.Context, name, value string) ([]Event, error)
	// ByClass returns the events of a class, in sealed order.
	ByClass(ctx context.Context, class string) ([]Event, error)
	// Into returns the edges of a type that point at an event and have not
	// been superseded.
	Into(ctx context.Context, eventID, edgeType string) ([]Claim, error)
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
	// Owned returns the entities of an identity space that were active as
	// of a time, each with who answers for it.
	Owned(ctx context.Context, system string, asOf time.Time) ([]Owned, error)
	// Coverage returns the coverage of the tenant as of a time: the
	// manifest in force, each source's state, and whether an answer about
	// events through a moment is final yet.
	Coverage(ctx context.Context, asOf, through time.Time) (map[string]any, error)
	// Summary counts the events that happened in a period, as received by
	// a time, and names the checkpoint the count rests on.
	Summary(ctx context.Context, from, to, asOf time.Time) (map[string]any, error)
	// Calibration scores the inferred join methods against the cases a
	// later exact join proved right or wrong, as of a time.
	Calibration(ctx context.Context, asOf time.Time) (map[string]any, error)
	// Findings returns the findings that were open as of a time.
	Findings(ctx context.Context, asOf time.Time) ([]any, error)
}

// Question is a named, as-of query with a consequence attached.
type Question interface {
	Name() string
	Consequence() Consequence
	Answer(ctx context.Context, c Chains, params map[string]string, asOf time.Time) (map[string]any, error)
}

// Relations an alias may state.
const (
	SameAs  = "same-as"  // the identifier names this entity
	OwnedBy = "owned-by" // the entity named by the identifier answers to this entity
)

// Identity spaces the packs share.
const (
	// IDPSystem is the identity provider's own, unchanging id for a subject.
	IDPSystem = "idp"
	// AgentSystem is the agent registry's id for an agent.
	AgentSystem = "agent"
	// OwnerRef is the identifier a registration names as the owner. It is
	// kept as written and resolved when asked for, so an owner who leaves,
	// or an address that changes hands, is seen.
	OwnerRef = "owner-ref"
)

// Entity is what an identifier resolved to.
type Entity struct {
	ID         string
	Kind       string
	Alias      string
	Confidence float64
	Source     string
}

// Map renders the resolution for an answer.
func (e *Entity) Map() map[string]any {
	return map[string]any{"entity": e.ID, "kind": e.Kind, "alias": e.Alias, "confidence": e.Confidence, "source": e.Source}
}

// Owned is an entity, such as an agent, and who answers for it.
type Owned struct {
	Entity     string
	ExternalID string
	// OwnerRaw is the owner as the registry named them; empty if it named none.
	OwnerRaw string
	// Owner is who that resolved to, if anyone.
	Owner *Entity
	// OwnerActive reports whether the owner was still active.
	OwnerActive bool
	// Unverified is set when the owner resolves to nobody and no identity
	// provider's directory is known: there is nothing to check the owner
	// against, which is not the same as the owner being unknown to it.
	Unverified bool
}

// Orphan says why nobody answers for the entity, or returns "".
func (o Owned) Orphan() string {
	switch {
	case o.OwnerRaw == "":
		return "no_owner"
	case o.Owner == nil && o.Unverified:
		return ""
	case o.Owner == nil:
		return "owner_unknown"
	case !o.OwnerActive:
		return "owner_departed"
	}
	return ""
}

// Entity kinds.
const (
	KindPrincipal  = "principal"
	KindResource   = "resource"
	KindPermission = "permission"
)

// Alias binds an identifier in one identity space to an entity, for a
// period. Like an edge it is a claim with a source and a confidence.
type Alias struct {
	// EntitySystem and EntityID name the entity by its most stable
	// identifier, such as the identity provider's own id for a person.
	EntitySystem string
	EntityID     string
	Kind         string
	// System and ExternalID are the identifier being bound.
	System     string
	ExternalID string
	Relation   string
	Confidence float64
	// ValidFrom is when the binding starts to hold. An identifier that is
	// reassigned is bound again from that moment; the earlier binding ends
	// there and is kept.
	ValidFrom string
	// Ends, when set, closes the binding at ValidFrom instead of opening
	// one: the subject left, or an agent was retired.
	Ends bool
	// ValidTo, when set, ends the binding at a known time.
	ValidTo string
	// EntityRef, when set, names the entity by its own id in place of
	// EntitySystem and EntityID. An operator's override uses it.
	EntityRef string
	// Supersedes, when set, is the id of the alias this one replaces.
	Supersedes string
	// Reason says why, for an override or an ending.
	Reason string
}

// Resolver writes aliases from events.
type Resolver interface {
	Name() string
	Version() string
	Resolve(ctx context.Context, ev Event, r Reader) ([]Alias, error)
}

// SourceManifest says what a pull source emits and what it cannot tell you.
type SourceManifest struct {
	Kind        string
	Emits       []string
	CannotSee   []string
	Description string
}

// Record is one entry a connector read from an external audit log, already
// mapped to a class. The connector runner turns it into an event.
type Record struct {
	// SourceID is the record's own id in the external system. The event id
	// is derived from it, so reading the record twice gives one event.
	SourceID  string
	Time      time.Time
	Class     string
	Principal []map[string]any
	Action    string
	Outcome   string
	Resource  string
	Authority string
	Extension map[string]any
}

// Connector pulls a third party's audit log.
type Connector interface {
	Manifest() SourceManifest
	// Pull reads the records after a position and returns them with the
	// position to resume from. It returns no records when there are none.
	Pull(ctx context.Context, config map[string]string, position string) (records []Record, next string, err error)
}

// Pack is one domain's extension.
type Pack interface {
	Name() string
	// Keys returns the shared identifiers an event carries.
	Keys(ev Event) []Key
	// Reaches names the external systems an event reaches into, such as
	// the integration a tool call was made to. Where the coverage manifest
	// has no source for one, the chain shows a gap.
	Reaches(ev Event) []string
	Linkers() []Linker
	Resolvers() []Resolver
	Connectors() []Connector
	Questions() []Question
}

// Later returns the later of two sortable times.
func Later(a, b string) string {
	if a > b {
		return a
	}
	return b
}
