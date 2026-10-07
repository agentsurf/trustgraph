// Package auditredact is the collector processor that encrypts sensitive
// fields before an event leaves the producer's environment, so the values
// never reach the evidence log readable.
package auditredact

import (
	"context"
	"errors"
	"fmt"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"

	"github.com/agentsurf/trustgraph/collector/internal/convert"
	"github.com/agentsurf/trustgraph/collector/processor/auditvalidate"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/registry"
)

// Type is the component type used in collector configuration.
const Type = "auditredact"

// Config configures the processor.
type Config struct {
	// PublicKey is the tenant's re-identification public key, in hex, as
	// printed by "auditd tenant create". The collector can encrypt to it and
	// cannot decrypt.
	PublicKey string `mapstructure:"public_key"`
	// Registry is a class registry directory. Empty uses the built-in one.
	Registry string `mapstructure:"registry"`
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.PublicKey == "" {
		return errors.New("public_key is required: the tenant's re-identification public key")
	}
	if _, err := redact.DecodeKey(c.PublicKey); err != nil {
		return fmt.Errorf("public_key: %w", err)
	}
	return nil
}

// NewFactory returns the processor factory.
func NewFactory() processor.Factory {
	return processor.NewFactory(
		component.MustNewType(Type),
		func() component.Config { return &Config{} },
		processor.WithLogs(create, component.StabilityLevelBeta),
	)
}

func create(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	c := cfg.(*Config)
	reg, err := auditvalidate.LoadRegistry(c.Registry)
	if err != nil {
		return nil, err
	}
	key, err := redact.DecodeKey(c.PublicKey)
	if err != nil {
		return nil, err
	}
	r := &redactor{reg: reg, key: key}
	return processorhelper.NewLogs(ctx, set, cfg, next, r.process,
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}))
}

type redactor struct {
	reg *registry.Registry
	key *[redact.KeySize]byte
}

func (r *redactor) process(_ context.Context, ld plog.Logs) (plog.Logs, error) {
	mapped, err := convert.Events(ld, false)
	if err != nil {
		return ld, consumererror.NewPermanent(err)
	}
	events := make([]map[string]any, 0, len(mapped))
	for _, m := range mapped {
		// Anything that cannot be read is refused rather than passed on with
		// a sensitive value possibly still in it.
		if m.Err != nil {
			return ld, consumererror.NewPermanent(fmt.Errorf("event cannot be redacted: %w", m.Err))
		}
		name, _ := m.Event[contract.FieldClass].(string)
		version, _ := m.Event[contract.FieldClassVersion].(float64)
		cls, ok := r.reg.Lookup(name, int(version))
		if !ok {
			return ld, consumererror.NewPermanent(fmt.Errorf("event cannot be redacted: class %q version %d is not registered", name, int(version)))
		}
		if _, err := redact.Event(m.Event, cls.Sensitive, r.key); err != nil {
			return ld, consumererror.NewPermanent(err)
		}
		events = append(events, m.Event)
	}
	out, err := convert.Logs(events)
	if err != nil {
		return ld, consumererror.NewPermanent(err)
	}
	return out, nil
}
