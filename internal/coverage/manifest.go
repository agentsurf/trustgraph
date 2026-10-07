// Package coverage draws the boundary of what the audit log can see. A
// negative claim such as "the agent did not touch finance" is only valid
// inside that boundary, so the boundary is data: a versioned manifest of
// sources, the holes in it with a reason each, how far each source has been
// heard from, and which have gone quiet.
package coverage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// How a source's events arrive.
const (
	ArrivesSDK       = "sdk"       // a service emits through the SDK and collector
	ArrivesCollector = "collector" // the collector reads the source's own logs
	ArrivesConnector = "connector" // the service pulls a third party's audit log
	ArrivesNone      = "none"      // nothing arrives: a declared hole
)

// GapReasons are the four reasons there can be no data from a system.
// "No data" is always one of them.
var GapReasons = []string{"no_audit_interface", "not_enabled", "retention_expired", "out_of_scope"}

// Source is one entry of the manifest: a source of events, or a system
// nothing arrives from.
type Source struct {
	// SourceID is the source id its events carry. For a hole it is the
	// name of the system.
	SourceID string `json:"source_id"`
	// Systems are the external systems this source reports on, such as the
	// integrations a tool gateway calls.
	Systems   []string `json:"systems,omitempty"`
	Emits     []string `json:"emits,omitempty"`
	Arrives   string   `json:"arrives"`
	CannotSee []string `json:"cannot_see,omitempty"`
	// GapReason says why nothing arrives. Set only for a hole.
	GapReason string `json:"gap_reason,omitempty"`
	// ExpectedPerHour is how many events an hour the source normally sends.
	ExpectedPerHour float64 `json:"expected_per_hour,omitempty"`
	// HorizonSeconds is how long after an event happens it may still be on
	// its way. The measured delay raises it; it is never lowered below this.
	HorizonSeconds float64 `json:"horizon_seconds,omitempty"`
	// Intermittent marks a source that runs now and then, such as a batch
	// job. Its silence is not a finding.
	Intermittent bool `json:"intermittent,omitempty"`
}

// IsGap reports whether the entry is a declared hole.
func (s Source) IsGap() bool { return s.Arrives == ArrivesNone }

var sourceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)

// Validate checks one entry.
func (s Source) Validate() error {
	in := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	switch {
	case !sourceRe.MatchString(s.SourceID):
		return fmt.Errorf("source id %q must be letters, digits, dot, dash, underscore or slash", s.SourceID)
	case !in([]string{ArrivesSDK, ArrivesCollector, ArrivesConnector, ArrivesNone}, s.Arrives):
		return fmt.Errorf("how the source arrives must be one of %s, %s, %s or %s", ArrivesSDK, ArrivesCollector, ArrivesConnector, ArrivesNone)
	case s.IsGap() && !in(GapReasons, s.GapReason):
		return fmt.Errorf("a system nothing arrives from needs a reason, one of %v", GapReasons)
	case !s.IsGap() && s.GapReason != "":
		return errors.New("a reason for no data belongs only to a system nothing arrives from")
	case s.ExpectedPerHour < 0 || s.HorizonSeconds < 0:
		return errors.New("expected volume and horizon cannot be negative")
	case s.IsGap() && (s.ExpectedPerHour > 0 || s.HorizonSeconds > 0 || len(s.Emits) > 0):
		return errors.New("a system nothing arrives from emits nothing and has no volume or horizon")
	}
	for _, sys := range s.Systems {
		if !sourceRe.MatchString(sys) {
			return fmt.Errorf("system name %q must be letters, digits, dot, dash, underscore or slash", sys)
		}
	}
	return nil
}

// Manifest is one version of a tenant's coverage manifest.
type Manifest struct {
	Version   int      `json:"version"`
	CreatedAt string   `json:"created_at,omitempty"`
	CreatedBy string   `json:"created_by,omitempty"`
	Note      string   `json:"note,omitempty"`
	Sources   []Source `json:"sources"`
}

// Find returns the entry for a source id.
func (m Manifest) Find(id string) (Source, bool) {
	for _, s := range m.Sources {
		if s.SourceID == id {
			return s, true
		}
	}
	return Source{}, false
}

// System says how the manifest stands on an external system: covered by a
// source, or a hole with a reason. A system the manifest does not list is a
// hole too: nothing is enabled for it.
func (m Manifest) System(name string) (covered bool, reason string, declared bool) {
	for _, s := range m.Sources {
		if s.IsGap() {
			continue
		}
		if s.SourceID == name {
			return true, "", true
		}
		for _, sys := range s.Systems {
			if sys == name {
				return true, "", true
			}
		}
	}
	for _, s := range m.Sources {
		if s.IsGap() && s.SourceID == name {
			return false, s.GapReason, true
		}
	}
	return false, "not_enabled", false
}

// Load returns the version of the manifest that was in force at a time, in
// sortable form. Before any was declared it is version 0, with no sources.
func Load(ctx context.Context, tx *db.Tx, tenant, asOf string) (Manifest, error) {
	m := Manifest{Sources: []Source{}}
	var body string
	err := tx.QueryRow(ctx, `select version, body, created_at, created_by, note from coverage_manifests
		where tenant_id = ? and created_at <= ? order by version desc limit 1`, tenant, asOf).Scan(&m.Version, &body, &m.CreatedAt, &m.CreatedBy, &m.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal([]byte(body), &m.Sources)
}

// Version returns one version of the manifest.
func Version(ctx context.Context, tx *db.Tx, tenant string, version int) (Manifest, bool, error) {
	m := Manifest{Sources: []Source{}}
	var body string
	err := tx.QueryRow(ctx, `select version, body, created_at, created_by, note from coverage_manifests where tenant_id = ? and version = ?`,
		tenant, version).Scan(&m.Version, &body, &m.CreatedAt, &m.CreatedBy, &m.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	return m, true, json.Unmarshal([]byte(body), &m.Sources)
}

// change writes the next version of the manifest. Earlier versions are kept
// as they were: a report made under one cites it and can still be read.
func change(ctx context.Context, tx *db.Tx, tenant, by, note string, now time.Time, edit func(*Manifest) error) (Manifest, error) {
	at := contract.FormatSortable(now)
	var latest string
	if err := tx.QueryRow(ctx, `select coalesce(max(created_at), '') from coverage_manifests where tenant_id = ?`, tenant).Scan(&latest); err != nil {
		return Manifest{}, err
	}
	// Versions are ordered in time, so that "the version in force at T" has one answer.
	if at <= latest {
		parsed, _ := time.Parse("2006-01-02T15:04:05.000000000Z", latest)
		at = contract.FormatSortable(parsed.Add(time.Microsecond))
	}
	m, err := Load(ctx, tx, tenant, "9999")
	if err != nil {
		return m, err
	}
	if err := edit(&m); err != nil {
		return m, err
	}
	sort.Slice(m.Sources, func(i, j int) bool { return m.Sources[i].SourceID < m.Sources[j].SourceID })
	body, err := json.Marshal(m.Sources)
	if err != nil {
		return m, err
	}
	m.Version, m.CreatedAt, m.CreatedBy, m.Note = m.Version+1, at, by, note
	_, err = tx.Exec(ctx, `insert into coverage_manifests (tenant_id, version, body, created_at, created_by, note) values (?, ?, ?, ?, ?, ?)`,
		tenant, m.Version, string(body), at, by, note)
	return m, err
}

// Declare adds a source to the manifest, or replaces the entry with the
// same id, and returns the new version.
func Declare(ctx context.Context, tx *db.Tx, tenant string, s Source, by, note string, now time.Time) (Manifest, error) {
	if err := s.Validate(); err != nil {
		return Manifest{}, err
	}
	if by == "" {
		return Manifest{}, errors.New("a change to the manifest records who made it")
	}
	return change(ctx, tx, tenant, by, note, now, func(m *Manifest) error {
		for i := range m.Sources {
			if m.Sources[i].SourceID == s.SourceID {
				m.Sources[i] = s
				return nil
			}
		}
		m.Sources = append(m.Sources, s)
		return nil
	})
}

// Remove takes a source out of the manifest and returns the new version.
func Remove(ctx context.Context, tx *db.Tx, tenant, sourceID, by, note string, now time.Time) (Manifest, error) {
	if by == "" {
		return Manifest{}, errors.New("a change to the manifest records who made it")
	}
	return change(ctx, tx, tenant, by, note, now, func(m *Manifest) error {
		for i := range m.Sources {
			if m.Sources[i].SourceID == sourceID {
				m.Sources = append(m.Sources[:i], m.Sources[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("the manifest has no source %q", sourceID)
	})
}
