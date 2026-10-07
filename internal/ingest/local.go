package ingest

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/registry"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// Local records the service's own events, such as audit.query, straight into
// the evidence log. Record returns only after the events are stored, so a
// caller can refuse to act when its own record cannot be kept: the same
// promise a fail-closed class makes, with no collector in between.
type Local struct {
	Registry *registry.Registry
	Store    objstore.Store
	// SourceID and Instance name the part of the service that is writing.
	SourceID string
	Instance string
	Now      func() time.Time

	mu  sync.Mutex
	seq map[string]int64
}

func (l *Local) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Record stamps and stores events for one tenant. The events are built by
// generated constructors, so the service cannot write an unclassified event
// either.
func (l *Local) Record(ctx context.Context, tenant string, drafts ...audit.Draft) error {
	now := l.now()
	receipt := contract.FormatTime(now)
	byRetention := map[string][][]byte{}
	for _, d := range drafts {
		ev := d.Map()
		class := d.Class()
		l.mu.Lock()
		if l.seq == nil {
			l.seq = map[string]int64{}
		}
		l.seq[tenant+"\x00"+class]++
		seq := l.seq[tenant+"\x00"+class]
		l.mu.Unlock()
		ev[contract.FieldID] = contract.NewUUIDv7(now)
		ev[contract.FieldTenant] = tenant
		ev[contract.FieldSourceID] = l.SourceID
		// One sequence per tenant, so that no tenant's log shows holes that
		// belong to another.
		ev[contract.FieldEmitterInstance] = l.Instance + "/" + tenant
		ev[contract.FieldEmitterSeq] = seq
		ev[contract.FieldEventTime] = receipt
		raw, err := contract.Canonicalize(ev)
		if err != nil {
			return err
		}
		parsed, err := contract.ParseJSON(raw)
		if err != nil {
			return err
		}
		ev = parsed.(map[string]any)
		if probs := contract.ValidateEmitted(ev, l.Registry); len(probs) > 0 {
			return fmt.Errorf("%s record does not fit the contract: %v", class, probs)
		}
		cls, _ := l.Registry.Lookup(class, d.ClassVersion())
		line, err := stampLine(ev, cls, receipt)
		if err != nil {
			return err
		}
		byRetention[cls.RetentionClass] = append(byRetention[cls.RetentionClass], line)
	}
	return writeSegments(ctx, l.Store, tenant, byRetention, l.now)
}

// RecordAttested stores events a connector pulled from a third party's
// audit log. The events arrive complete, with ids and sequence numbers the
// connector derived from the source, so that pulling the same records again
// yields the same events. They are stamped attested: exactly as good as the
// third party's log, and no better.
func (l *Local) RecordAttested(ctx context.Context, tenant string, events []map[string]any) error {
	receipt := contract.FormatTime(l.now())
	byRetention := map[string][][]byte{}
	for i, ev := range events {
		raw, err := contract.Canonicalize(ev)
		if err != nil {
			return err
		}
		parsed, err := contract.ParseJSON(raw)
		if err != nil {
			return err
		}
		ev = parsed.(map[string]any)
		if t, _ := ev[contract.FieldTenant].(string); t != tenant {
			return fmt.Errorf("connector event %d names tenant %q", i, t)
		}
		if probs := contract.ValidateEmitted(ev, l.Registry); len(probs) > 0 {
			return fmt.Errorf("connector event %d does not fit the contract: %v", i, probs)
		}
		cls, _ := l.Registry.Lookup(ev[contract.FieldClass].(string), int(ev[contract.FieldClassVersion].(float64)))
		line, err := stampLineAs(ev, cls, receipt, "attested")
		if err != nil {
			return err
		}
		byRetention[cls.RetentionClass] = append(byRetention[cls.RetentionClass], line)
	}
	return writeSegments(ctx, l.Store, tenant, byRetention, l.now)
}
