// Package access decides who may read the audit log. A read grant is scoped
// and time-boxed and expires on its own: nobody holds standing access to
// everything.
package access

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Grant kinds.
const (
	KindRead  = "read"  // a customer's own reader: a service team, an auditor
	KindStaff = "staff" // the service's own staff; every use is shown to the tenant
	// KindOperator is a customer's own operator. It reads like a read grant
	// and may also decide, by hand, how an identifier resolves.
	KindOperator = "operator"
	// KindReidentify may decrypt sensitive fields, one at a time, each
	// recorded. It reads like a read grant otherwise.
	KindReidentify = "reidentify"
)

// MaxTTL is the longest a grant may last.
const MaxTTL = 90 * 24 * time.Hour

// Scope limits what a grant may read. An empty list means no limit of that
// kind. Times bound the receipt time of the events.
type Scope struct {
	Sources []string `json:"sources,omitempty"`
	Classes []string `json:"classes,omitempty"`
	From    string   `json:"from,omitempty"`
	To      string   `json:"to,omitempty"`
}

// Map renders the scope as it is recorded in audit.query events.
func (s Scope) Map() map[string]any {
	m := map[string]any{}
	if len(s.Sources) > 0 {
		m["sources"] = toAny(s.Sources)
	}
	if len(s.Classes) > 0 {
		m["classes"] = toAny(s.Classes)
	}
	if s.From != "" {
		m["from"] = s.From
	}
	if s.To != "" {
		m["to"] = s.To
	}
	return m
}

func toAny(list []string) []any {
	out := make([]any, len(list))
	for i, v := range list {
		out[i] = v
	}
	return out
}

// Grant is permission to read, for a while.
type Grant struct {
	ID        string
	Tenant    string
	Grantee   string
	Kind      string
	Scope     Scope
	NotBefore string
	ExpiresAt string
	GrantedBy string
	Reason    string
	RevokedAt string
}

// New describes a grant to create.
type New struct {
	Tenant    string
	Grantee   string
	Kind      string
	Scope     Scope
	NotBefore time.Time // zero means now
	TTL       time.Duration
	GrantedBy string
	Reason    string
}

// Errors a grant check returns. Each is a reason to refuse a read.
var (
	ErrUnknown = errors.New("unknown read grant")
	ErrExpired = errors.New("the read grant has expired")
	ErrNotYet  = errors.New("the read grant is not valid yet")
	ErrRevoked = errors.New("the read grant was revoked")
	ErrScope   = errors.New("outside the scope of the read grant")
)

var granteeRe = regexp.MustCompile(`^[^\s]{1,200}$`)

// Create issues a grant and returns its bearer token, which is shown once.
func Create(ctx context.Context, d *db.DB, n New, now time.Time) (Grant, string, error) {
	switch {
	case !granteeRe.MatchString(n.Grantee):
		return Grant{}, "", errors.New("a grant needs a grantee: who will read")
	case n.Kind != KindRead && n.Kind != KindStaff && n.Kind != KindOperator && n.Kind != KindReidentify:
		return Grant{}, "", errors.New("grant kind must be read, staff, operator or reidentify")
	case n.Kind == KindOperator && n.Reason == "":
		return Grant{}, "", errors.New("an operator grant needs a reason")
	case n.Kind == KindReidentify && n.Reason == "":
		return Grant{}, "", errors.New("a re-identification grant needs a reason")
	case n.TTL <= 0:
		return Grant{}, "", errors.New("a grant needs a time limit; there is no standing access")
	case n.TTL > MaxTTL:
		return Grant{}, "", fmt.Errorf("a grant may last at most %d days", int(MaxTTL.Hours()/24))
	case n.GrantedBy == "":
		return Grant{}, "", errors.New("a grant records who gave it")
	case n.Kind == KindStaff && n.Reason == "":
		return Grant{}, "", errors.New("staff access needs a reason, which the tenant will see")
	}
	for _, at := range []string{n.Scope.From, n.Scope.To} {
		if at != "" && !contract.IsTimestamp(at) {
			return Grant{}, "", fmt.Errorf("scope time %q must be an RFC 3339 UTC time ending in Z", at)
		}
	}
	if n.Scope.From != "" && n.Scope.To != "" && contract.SortableTime(n.Scope.From) >= contract.SortableTime(n.Scope.To) {
		return Grant{}, "", errors.New("the scope's period ends before it starts")
	}
	start := n.NotBefore
	if start.IsZero() {
		start = now
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return Grant{}, "", err
	}
	token := "tgr_" + hex.EncodeToString(secret)
	g := Grant{
		ID: contract.NewUUIDv7(now), Tenant: n.Tenant, Grantee: n.Grantee, Kind: n.Kind, Scope: n.Scope,
		NotBefore: contract.FormatSortable(start), ExpiresAt: contract.FormatSortable(start.Add(n.TTL)),
		GrantedBy: n.GrantedBy, Reason: n.Reason,
	}
	scope, err := json.Marshal(g.Scope)
	if err != nil {
		return Grant{}, "", err
	}
	err = d.ControlTx(ctx, func(tx *db.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, `select count(*) from tenants where id = ?`, n.Tenant).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			return fmt.Errorf("tenant %q: %w", n.Tenant, control.ErrNotFound)
		}
		var reason any
		if g.Reason != "" {
			reason = g.Reason
		}
		_, err := tx.Exec(ctx, `insert into read_grants (id, tenant_id, grantee, kind, scope, not_before, expires_at, granted_by, reason, token_hash, created_at)
			values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Tenant, g.Grantee, g.Kind, string(scope), g.NotBefore, g.ExpiresAt, g.GrantedBy, reason, control.HashToken(token), contract.FormatSortable(now))
		return err
	})
	return g, token, err
}

const columns = `id, tenant_id, grantee, kind, scope, not_before, expires_at, granted_by, coalesce(reason, ''), coalesce(revoked_at, '')`

func scan(row interface{ Scan(...any) error }) (Grant, error) {
	var g Grant
	var scope string
	if err := row.Scan(&g.ID, &g.Tenant, &g.Grantee, &g.Kind, &scope, &g.NotBefore, &g.ExpiresAt, &g.GrantedBy, &g.Reason, &g.RevokedAt); err != nil {
		return g, err
	}
	return g, json.Unmarshal([]byte(scope), &g.Scope)
}

// Lookup finds the grant a bearer token belongs to. It returns the grant
// even when it may no longer be used; Check says whether it may.
func Lookup(ctx context.Context, d *db.DB, token string) (Grant, error) {
	var g Grant
	err := d.ControlTx(ctx, func(tx *db.Tx) (err error) {
		g, err = scan(tx.QueryRow(ctx, `select `+columns+` from read_grants where token_hash = ?`, control.HashToken(token)))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknown
		}
		return err
	})
	return g, err
}

// Check says whether the grant may be used now.
func (g Grant) Check(now time.Time) error {
	at := contract.FormatSortable(now)
	switch {
	case g.RevokedAt != "":
		return fmt.Errorf("%w at %s", ErrRevoked, g.RevokedAt)
	case at < g.NotBefore:
		return fmt.Errorf("%w: it starts at %s", ErrNotYet, g.NotBefore)
	case at >= g.ExpiresAt:
		return fmt.Errorf("%w: it ended at %s", ErrExpired, g.ExpiresAt)
	}
	return nil
}

// Revoke ends a grant early.
func Revoke(ctx context.Context, d *db.DB, id string, now time.Time) error {
	return d.ControlTx(ctx, func(tx *db.Tx) error {
		res, err := tx.Exec(ctx, `update read_grants set revoked_at = ? where id = ? and revoked_at is null`, contract.FormatSortable(now), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("grant %q: %w", id, control.ErrNotFound)
		}
		return nil
	})
}

// List returns a tenant's grants, newest first.
func List(ctx context.Context, d *db.DB, tenant string) ([]Grant, error) {
	var out []Grant
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select `+columns+` from read_grants where tenant_id = ? order by id desc`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// Query is what a read asks for. Empty fields ask for no filter of that kind.
type Query struct {
	Principal string
	Resource  string
	Class     string
	Source    string
	From      string
	To        string
}

// Narrowed is a query cut down to what the grant allows.
type Narrowed struct {
	Query
	// Sources and Classes list what may be returned when the query itself
	// named none; empty means any.
	Sources []string
	Classes []string
}

// Narrow fits a query inside the scope. A query that names something the
// scope excludes is refused with ErrScope; one that leaves a filter open is
// limited to what the scope allows.
func (s Scope) Narrow(q Query) (Narrowed, error) {
	n := Narrowed{Query: q}
	within := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	switch {
	case q.Source != "" && len(s.Sources) > 0 && !within(s.Sources, q.Source):
		return n, fmt.Errorf("%w: source %q", ErrScope, q.Source)
	case q.Class != "" && len(s.Classes) > 0 && !within(s.Classes, q.Class):
		return n, fmt.Errorf("%w: class %q", ErrScope, q.Class)
	}
	if q.Source == "" {
		n.Sources = s.Sources
	}
	if q.Class == "" {
		n.Classes = s.Classes
	}
	for _, at := range []string{q.From, q.To} {
		if at != "" && !contract.IsTimestamp(at) {
			return n, fmt.Errorf("time %q must be an RFC 3339 UTC time ending in Z", at)
		}
	}
	// The period: an explicit time outside the scope is refused; an open
	// end is closed at the scope's bound.
	sortable := contract.SortableTime
	if s.From != "" {
		if q.From == "" {
			n.From = s.From
		} else if sortable(q.From) < sortable(s.From) {
			return n, fmt.Errorf("%w: the period starts before %s", ErrScope, s.From)
		}
	}
	if s.To != "" {
		if q.To == "" {
			n.To = s.To
		} else if sortable(q.To) > sortable(s.To) {
			return n, fmt.Errorf("%w: the period ends after %s", ErrScope, s.To)
		}
	}
	return n, nil
}
