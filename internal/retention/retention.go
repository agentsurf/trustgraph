// Package retention removes evidence that a retention rule no longer keeps.
// Deletion is itself evidence: every removed segment leaves a signed
// tombstone naming what went, when, under which rule and by whom, and the
// verifier accepts the tombstone in the segment's place. Retention is
// evaluated at delete time, so a legal hold placed today overrides a rule
// that would have removed the data tomorrow. Control-class events are never
// removed.
package retention

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// Rule says how long a retention class is kept.
type Rule struct {
	Class   string
	Keep    time.Duration
	Version int
	SetBy   string
	SetAt   string
}

// Name is how a tombstone cites the rule.
func (r Rule) Name() string { return fmt.Sprintf("keep %s for %s", r.Class, r.Keep) }

// SetRule sets how long a class is kept. The control class cannot be given
// a rule: it is kept whole.
func SetRule(ctx context.Context, d *db.DB, tenant, class string, keep time.Duration, by string, now time.Time) (Rule, error) {
	r := Rule{Class: class, Keep: keep, SetBy: by, SetAt: contract.FormatSortable(now)}
	switch {
	case class == "control":
		return r, errors.New("control-class events are kept whole: they have no retention rule")
	case class != "execution" && class != "payload" && class != "derived":
		return r, errors.New("retention class must be execution, payload or derived")
	case keep <= 0:
		return r, errors.New("a retention rule needs a period to keep")
	case by == "":
		return r, errors.New("a retention rule records who set it")
	}
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		if err := tx.QueryRow(ctx, `select coalesce(max(version), 0) from retention_rules where tenant_id = ? and retention_class = ?`, tenant, class).Scan(&r.Version); err != nil {
			return err
		}
		r.Version++
		if _, err := tx.Exec(ctx, `delete from retention_rules where tenant_id = ? and retention_class = ?`, tenant, class); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into retention_rules (tenant_id, retention_class, keep_seconds, version, set_by, set_at) values (?, ?, ?, ?, ?, ?)`,
			tenant, class, int64(keep.Seconds()), r.Version, by, r.SetAt)
		return err
	})
	return r, err
}

// Rules returns a tenant's retention rules.
func Rules(ctx context.Context, d *db.DB, tenant string) ([]Rule, error) {
	var out []Rule
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select retention_class, keep_seconds, version, set_by, set_at from retention_rules where tenant_id = ? order by retention_class`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Rule
			var secs int64
			if err := rows.Scan(&r.Class, &secs, &r.Version, &r.SetBy, &r.SetAt); err != nil {
				return err
			}
			r.Keep = time.Duration(secs) * time.Second
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Hold is a legal hold over the evidence sealed in a period.
type Hold struct {
	ID, From, To, Reason, PlacedBy, PlacedAt, ReleasedAt, ReleasedBy string
}

// Recorder keeps the service's own events. It returns once they are stored.
type Recorder interface {
	Record(ctx context.Context, tenant string, drafts ...audit.Draft) error
}

func holdEvent(h Hold, operation, by string) (audit.Draft, error) {
	return audit.AuditHold(audit.AuditHoldParams{
		Core:   audit.Core{Principal: []audit.Principal{{Kind: "human", ID: by}}, Outcome: "succeeded", Resource: "evidence"},
		HoldID: h.ID, Operation: operation, Scope: map[string]any{"from": h.From, "to": h.To}, Reason: &h.Reason,
	})
}

// PlaceHold places a hold over the evidence sealed between two times. The
// hold is recorded in the log before it takes effect.
func PlaceHold(ctx context.Context, d *db.DB, rec Recorder, tenant string, from, to time.Time, reason, by string, now time.Time) (Hold, error) {
	h := Hold{ID: "hold_" + contract.NewUUIDv7(now)[:18], From: contract.FormatSortable(from), To: contract.FormatSortable(to), Reason: reason, PlacedBy: by, PlacedAt: contract.FormatSortable(now)}
	switch {
	case !from.Before(to):
		return h, errors.New("the hold's period ends before it starts")
	case reason == "" || by == "":
		return h, errors.New("a hold records why it was placed and by whom")
	}
	draft, err := holdEvent(h, "placed", by)
	if err != nil {
		return h, err
	}
	if err := rec.Record(ctx, tenant, draft); err != nil {
		return h, fmt.Errorf("the hold could not be recorded, so it was not placed: %w", err)
	}
	return h, d.ControlTx(ctx, func(tx *db.Tx) error {
		_, err := tx.Exec(ctx, `insert into legal_holds (id, tenant_id, from_time, to_time, reason, placed_by, placed_at) values (?, ?, ?, ?, ?, ?, ?)`,
			h.ID, tenant, h.From, h.To, h.Reason, h.PlacedBy, h.PlacedAt)
		return err
	})
}

// ReleaseHold releases a hold. The release is recorded first.
func ReleaseHold(ctx context.Context, d *db.DB, rec Recorder, tenant, id, by string, now time.Time) error {
	holds, err := Holds(ctx, d, tenant, false)
	if err != nil {
		return err
	}
	for _, h := range holds {
		if h.ID != id {
			continue
		}
		if h.ReleasedAt != "" {
			return fmt.Errorf("hold %s was already released", id)
		}
		draft, err := holdEvent(h, "released", by)
		if err != nil {
			return err
		}
		if err := rec.Record(ctx, tenant, draft); err != nil {
			return fmt.Errorf("the release could not be recorded, so the hold stands: %w", err)
		}
		return d.ControlTx(ctx, func(tx *db.Tx) error {
			_, err := tx.Exec(ctx, `update legal_holds set released_at = ?, released_by = ? where id = ?`, contract.FormatSortable(now), by, id)
			return err
		})
	}
	return fmt.Errorf("there is no hold %q", id)
}

// Holds lists a tenant's holds; with activeOnly, those not released.
func Holds(ctx context.Context, d *db.DB, tenant string, activeOnly bool) ([]Hold, error) {
	var out []Hold
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		q := `select id, from_time, to_time, reason, placed_by, placed_at, coalesce(released_at, ''), coalesce(released_by, '') from legal_holds where tenant_id = ?`
		if activeOnly {
			q += ` and released_at is null`
		}
		rows, err := tx.Query(ctx, q+` order by placed_at`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h Hold
			if err := rows.Scan(&h.ID, &h.From, &h.To, &h.Reason, &h.PlacedBy, &h.PlacedAt, &h.ReleasedAt, &h.ReleasedBy); err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

// Job removes what the rules no longer keep.
type Job struct {
	DB       *db.DB
	Evidence objstore.Store
	Signer   seal.Signer
	Recorder Recorder
	Now      func() time.Time
}

// Result is what one run did.
type Result struct {
	Deleted []string // segments removed, each leaving a tombstone
	Held    []string // segments a rule would remove and a hold kept
	Events  int64    // events in the removed segments
}

type candidate struct {
	key, class, root, sealedAt string
	lines, first, last         int64
}

// Run evaluates the rules now and removes what they no longer keep. For
// each segment the order is fixed: the signed tombstone is stored, the
// deletion is recorded in the log, and only then is the segment removed. A
// crash in between leaves a tombstone and a segment, never a hole.
func (j *Job) Run(ctx context.Context, tenant, by string) (*Result, error) {
	if by == "" {
		return nil, errors.New("a retention run records who ran it")
	}
	deleter, ok := j.Evidence.(objstore.Deleter)
	if !ok {
		return nil, fmt.Errorf("the evidence store %s cannot delete", j.Evidence.Describe())
	}
	now := j.Now()
	rules, err := Rules(ctx, j.DB, tenant)
	if err != nil {
		return nil, err
	}
	holds, err := Holds(ctx, j.DB, tenant, true)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	for _, rule := range rules {
		var list []candidate
		err := j.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			rows, err := tx.Query(ctx, `select segment_key, retention_class, tree_root, sealed_at, line_count, first_ingest_seq, last_ingest_seq from segments
				where tenant_id = ? and retention_class = ? and tombstoned_at is null order by first_ingest_seq`, tenant, rule.Class)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var c candidate
				if err := rows.Scan(&c.key, &c.class, &c.root, &c.sealedAt, &c.lines, &c.first, &c.last); err != nil {
					return err
				}
				list = append(list, c)
			}
			return rows.Err()
		})
		if err != nil {
			return res, err
		}
		var held, expired []candidate
		var heldBy string
		for _, c := range list {
			sealed, err := time.Parse(time.RFC3339Nano, c.sealedAt)
			if err != nil || now.Sub(sealed) <= rule.Keep {
				continue
			}
			at := contract.FormatSortable(sealed)
			under := ""
			for _, h := range holds {
				if h.From <= at && at <= h.To {
					under = h.ID
				}
			}
			if under != "" {
				held, heldBy = append(held, c), under
			} else {
				expired = append(expired, c)
			}
		}
		if len(held) > 0 {
			// The refusal is recorded: what the rule would have removed, and the hold that kept it.
			if err := j.record(ctx, tenant, by, rule, held, "denied", heldBy); err != nil {
				return res, err
			}
			for _, c := range held {
				res.Held = append(res.Held, c.key)
			}
		}
		for _, c := range expired {
			if err := j.remove(ctx, deleter, tenant, by, rule, c, now); err != nil {
				return res, fmt.Errorf("segment %s: %w", c.key, err)
			}
			res.Deleted = append(res.Deleted, c.key)
			res.Events += c.lines
		}
	}
	return res, nil
}

func (j *Job) record(ctx context.Context, tenant, by string, rule Rule, list []candidate, outcome, authority string) error {
	keys := make([]string, len(list))
	var events int64
	for i, c := range list {
		keys[i] = c.key
		events += c.lines
	}
	draft, err := audit.AuditTombstone(audit.AuditTombstoneParams{
		Core:     audit.Core{Principal: []audit.Principal{{Kind: "human", ID: by}}, Outcome: outcome, Resource: "evidence", Authority: authority},
		Segments: keys, RetentionClass: rule.Class, Rule: rule.Name(), RuleVersion: int64(rule.Version), EventCount: events,
	})
	if err != nil {
		return err
	}
	return j.Recorder.Record(ctx, tenant, draft)
}

func (j *Job) remove(ctx context.Context, deleter objstore.Deleter, tenant, by string, rule Rule, c candidate, now time.Time) error {
	body := map[string]any{
		"tenant": tenant, "segment": c.key, "tree_root": c.root, "lines": c.lines,
		"first_ingest_seq": c.first, "last_ingest_seq": c.last, "retention_class": c.class,
		"rule": rule.Name(), "rule_version": rule.Version, "deleted_at": contract.FormatTime(now), "deleted_by": by,
	}
	raw, err := contract.Canonicalize(body)
	if err != nil {
		return err
	}
	sig, keyID, err := j.Signer.Sign(ctx, tenant, raw)
	if err != nil {
		return fmt.Errorf("the tombstone could not be signed, so nothing was removed: %w", err)
	}
	doc, err := contract.Canonicalize(map[string]any{"tombstone": body, "signature": map[string]any{"alg": "ed25519", "key_id": keyID, "value": hex.EncodeToString(sig)}})
	if err != nil {
		return err
	}
	if err := j.Evidence.Put(ctx, segment.TombstoneKey(tenant, c.key), append(doc, '\n')); err != nil && !errors.Is(err, objstore.ErrExists) {
		return fmt.Errorf("the tombstone could not be stored, so nothing was removed: %w", err)
	}
	if err := j.record(ctx, tenant, by, rule, []candidate{c}, "succeeded", ""); err != nil {
		return fmt.Errorf("the deletion could not be recorded, so nothing was removed: %w", err)
	}
	if err := deleter.Delete(ctx, c.key); err != nil && !errors.Is(err, objstore.ErrNotFound) {
		return err
	}
	// The views follow the evidence: what is gone from the log is gone from the index.
	return j.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		for _, q := range []string{
			`delete from event_keys where tenant_id = ? and event_id in (select id from events_idx where tenant_id = ? and segment_key = ?)`,
			`delete from event_principals where tenant_id = ? and event_id in (select id from events_idx where tenant_id = ? and segment_key = ?)`,
		} {
			if _, err := tx.Exec(ctx, q, tenant, tenant, c.key); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `delete from events_idx where tenant_id = ? and segment_key = ?`, tenant, c.key); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update segments set tombstoned_at = ? where tenant_id = ? and segment_key = ?`, contract.FormatSortable(now), tenant, c.key)
		return err
	})
}
