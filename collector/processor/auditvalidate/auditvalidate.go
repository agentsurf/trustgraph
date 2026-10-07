// Package auditvalidate is the collector processor that checks every event
// against the class registry before the collector takes responsibility for
// it. An event that does not fit is refused back to the caller, so a
// fail-closed emit fails where the developer can see it.
package auditvalidate

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"
	"go.uber.org/zap"

	"github.com/agentsurf/trustgraph/collector/internal/convert"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/registry"
	classes "github.com/agentsurf/trustgraph/registry"
)

// Type is the component type used in collector configuration.
const Type = "auditvalidate"

// Config configures the processor.
type Config struct {
	// Registry is a class registry directory. Empty uses the registry built
	// into the collector.
	Registry string `mapstructure:"registry"`
	// OnInvalid says what happens to an event that does not fit the contract:
	// "reject" refuses the whole request back to the caller; "drop" discards
	// the event and logs it. Use drop only where there is no caller to tell,
	// such as lines read from a file.
	OnInvalid string `mapstructure:"on_invalid"`
	// JSONLines accepts a record whose body is an event written as one line
	// of JSON: the stdout convention.
	JSONLines bool `mapstructure:"json_lines"`
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.OnInvalid != "reject" && c.OnInvalid != "drop" {
		return errors.New(`on_invalid must be "reject" or "drop"`)
	}
	return nil
}

// NewFactory returns the processor factory.
func NewFactory() processor.Factory {
	return processor.NewFactory(
		component.MustNewType(Type),
		func() component.Config { return &Config{OnInvalid: "reject"} },
		processor.WithLogs(create, component.StabilityLevelBeta),
	)
}

// LoadRegistry loads a registry directory, or the built-in registry.
func LoadRegistry(dir string) (*registry.Registry, error) {
	var reg *registry.Registry
	var probs []registry.Problem
	if dir != "" {
		reg, probs = registry.Load(dir)
	} else {
		reg, probs = registry.LoadFS(classes.FS, "registry")
	}
	if len(probs) > 0 {
		return nil, fmt.Errorf("class registry is invalid: %s", probs[0])
	}
	return reg, nil
}

func create(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	c := cfg.(*Config)
	reg, err := LoadRegistry(c.Registry)
	if err != nil {
		return nil, err
	}
	p := &validator{cfg: c, reg: reg, log: set.Logger}
	return processorhelper.NewLogs(ctx, set, cfg, next, p.process,
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}))
}

type validator struct {
	cfg *Config
	reg *registry.Registry
	log *zap.Logger
}

// sampledOut applies the class's published sampling rule. The decision is a
// function of the event id alone, so every collector makes the same one. A
// control class has no rule and is never sampled, at any volume.
func (v *validator) sampledOut(ev map[string]any) bool {
	class, _ := ev[contract.FieldClass].(string)
	version, _ := ev[contract.FieldClassVersion].(float64)
	c, ok := v.reg.Lookup(class, int(version))
	if !ok || c.Sampling.None || c.Sampling.Rate >= 1 || c.RetentionClass == "control" {
		return false
	}
	id, _ := ev[contract.FieldID].(string)
	sum := sha256.Sum256([]byte(id))
	return float64(binary.BigEndian.Uint32(sum[:4]))/float64(1<<32) >= c.Sampling.Rate
}

func (v *validator) process(_ context.Context, ld plog.Logs) (plog.Logs, error) {
	mapped, err := convert.Events(ld, v.cfg.JSONLines)
	if err != nil {
		return ld, consumererror.NewPermanent(err)
	}
	var good []map[string]any
	for _, m := range mapped {
		reason := ""
		if m.Err != nil {
			reason = m.Err.Error()
		} else if probs := contract.ValidateEmitted(m.Event, v.reg); len(probs) > 0 {
			parts := make([]string, 0, len(probs))
			for _, p := range probs {
				parts = append(parts, p.String())
			}
			reason = strings.Join(parts, "; ")
		}
		if reason == "" {
			if v.sampledOut(m.Event) {
				continue
			}
			good = append(good, m.Event)
			continue
		}
		class, _ := m.Event[contract.FieldClass].(string)
		if v.cfg.OnInvalid == "reject" {
			// A permanent error tells the caller not to retry: sending the
			// same event again cannot succeed.
			return ld, consumererror.NewPermanent(fmt.Errorf("event refused, it does not fit the contract (class %q): %s", class, reason))
		}
		v.log.Warn("event dropped, it does not fit the contract", zap.String("class", class), zap.String("reason", reason))
	}
	if len(good) == 0 {
		return ld, processorhelper.ErrSkipProcessingData
	}
	out, err := convert.Logs(good)
	if err != nil {
		return ld, consumererror.NewPermanent(err)
	}
	return out, nil
}
