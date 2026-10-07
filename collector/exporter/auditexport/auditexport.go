// Package auditexport is the collector exporter that signs each event with
// the emitter's enrolled key and sends the batch to the ingest gateway. A
// batch leaves the collector's queue only when ingest has acknowledged it.
package auditexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.uber.org/zap"

	"github.com/agentsurf/trustgraph/collector/internal/convert"
	"github.com/agentsurf/trustgraph/internal/contract"
)

// Type is the component type used in collector configuration.
const Type = "auditexport"

// Config configures the exporter.
type Config struct {
	// Endpoint is the ingest gateway, such as https://ingest.example.com.
	Endpoint string `mapstructure:"endpoint"`
	// Token is the emitter's bearer token.
	Token configopaque.String `mapstructure:"token"`
	// SigningKeyFile holds the emitter's Ed25519 private key, as written by
	// "auditd keygen". Its public half is enrolled with the emitter.
	SigningKeyFile string `mapstructure:"signing_key_file"`
	// Timeout bounds one request to ingest.
	Timeout time.Duration `mapstructure:"timeout"`

	QueueConfig configoptional.Optional[exporterhelper.QueueBatchConfig] `mapstructure:"sending_queue"`
	RetryConfig configretry.BackOffConfig                                `mapstructure:"retry_on_failure"`
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	switch {
	case !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://"):
		return errors.New("endpoint must be the ingest gateway's http:// or https:// address")
	case c.Token == "":
		return errors.New("token is required: the emitter's bearer token")
	case c.SigningKeyFile == "":
		return errors.New("signing_key_file is required: the key written by auditd keygen")
	case c.Timeout <= 0:
		return errors.New("timeout must be positive")
	}
	return nil
}

// NewFactory returns the exporter factory.
func NewFactory() exporter.Factory {
	return exporter.NewFactory(
		component.MustNewType(Type),
		func() component.Config {
			retry := configretry.NewDefaultBackOffConfig()
			// Never give up: an audit event waits in the queue until ingest
			// takes it. A full queue is what tells callers to stop.
			retry.MaxElapsedTime = 0
			return &Config{
				Timeout:     30 * time.Second,
				QueueConfig: configoptional.Some(exporterhelper.NewDefaultQueueConfig()),
				RetryConfig: retry,
			}
		},
		exporter.WithLogs(create, component.StabilityLevelBeta),
	)
}

// LoadSigningKey reads a private key file written by "auditd keygen".
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key %s is not a key written by auditd keygen", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func create(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Logs, error) {
	c := cfg.(*Config)
	key, err := LoadSigningKey(c.SigningKeyFile)
	if err != nil {
		return nil, err
	}
	e := &sender{
		url:    strings.TrimRight(c.Endpoint, "/") + "/v1/logs",
		token:  string(c.Token),
		key:    key,
		client: &http.Client{Timeout: c.Timeout},
		log:    set.Logger,
	}
	set.Logger.Info("events will be signed", zap.String("key_id", contract.SigningKeyID(key.Public().(ed25519.PublicKey))), zap.String("endpoint", e.url))
	return exporterhelper.NewLogs(ctx, set, cfg, e.push,
		exporterhelper.WithCapabilities(consumer.Capabilities{MutatesData: false}),
		// The HTTP client has the timeout; the helper must not add one.
		exporterhelper.WithTimeout(exporterhelper.TimeoutConfig{Timeout: 0}),
		exporterhelper.WithRetry(c.RetryConfig),
		exporterhelper.WithQueue(c.QueueConfig),
	)
}

type sender struct {
	url    string
	token  string
	key    ed25519.PrivateKey
	client *http.Client
	log    *zap.Logger
}

// push signs and sends one batch. A returned error that is not permanent
// keeps the batch in the queue for another try.
func (s *sender) push(ctx context.Context, ld plog.Logs) error {
	mapped, err := convert.Events(ld, false)
	if err != nil {
		return consumererror.NewPermanent(err)
	}
	events := make([]map[string]any, 0, len(mapped))
	for _, m := range mapped {
		if m.Err != nil {
			return consumererror.NewPermanent(fmt.Errorf("event cannot be signed: %w", m.Err))
		}
		if err := contract.Sign(m.Event, s.key); err != nil {
			return consumererror.NewPermanent(err)
		}
		events = append(events, m.Event)
	}
	body, err := convert.Request(events)
	if err != nil {
		return consumererror.NewPermanent(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return consumererror.NewPermanent(err)
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Authorization", "Bearer "+s.token)
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("ingest is not reachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch {
	case resp.StatusCode == http.StatusOK:
		var out collogspb.ExportLogsServiceResponse
		if err := proto.Unmarshal(raw, &out); err != nil {
			// The batch was stored; only the answer is unreadable.
			s.log.Warn("ingest acknowledged the batch but its answer could not be read", zap.Error(err))
			return nil
		}
		if n := out.GetPartialSuccess().GetRejectedLogRecords(); n > 0 {
			// Ingest has recorded each refusal, so the sequence holes are
			// explained. Sending again would not change the answer.
			s.log.Warn("ingest refused events", zap.Int64("refused", n), zap.String("reason", out.GetPartialSuccess().GetErrorMessage()))
		}
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge || resp.StatusCode == http.StatusUnsupportedMediaType:
		// Sending the same bytes again cannot succeed.
		return consumererror.NewPermanent(fmt.Errorf("ingest refused the batch: %s: %s", resp.Status, strings.TrimSpace(string(raw))))
	default:
		// Storage down, a credential not yet known, anything else: keep the
		// batch and try again. Nothing is dropped while it may still succeed.
		return fmt.Errorf("ingest did not take the batch: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
}
