// Package feed reads a paged audit log over HTTP. It is the transport the
// pull connectors share; what the records mean is each connector's business.
//
// The request is GET <url>?after=<position>&limit=<n>, with the token, if
// one is configured, as a bearer token. The answer is
// {"records": [...], "next": "<position>"}; each record has an id and a time.
package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Limit is how many records one request asks for.
const Limit = 200

var client = &http.Client{Timeout: 20 * time.Second}

// Record is one entry of the external log, as it was written.
type Record map[string]any

// String returns a string field.
func (r Record) String(name string) string { s, _ := r[name].(string); return s }

// Bool returns a boolean field.
func (r Record) Bool(name string) bool { b, _ := r[name].(bool); return b }

// Time returns the record's time.
func (r Record) Time() (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, r.String("time"))
	if err != nil {
		return t, fmt.Errorf("record %q has no usable time: %w", r.String("id"), err)
	}
	return t.UTC(), nil
}

// Pull reads the records after a position.
func Pull(ctx context.Context, config map[string]string, position string) ([]Record, string, error) {
	u, err := url.Parse(config["url"])
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("the connector's url %q is not a URL", config["url"])
	}
	q := u.Query()
	q.Set("after", position)
	q.Set("limit", fmt.Sprint(Limit))
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	if token := config["token"]; token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%s answered %s", u.Host, resp.Status)
	}
	var page struct {
		Records []Record `json:"records"`
		Next    string   `json:"next"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, "", fmt.Errorf("%s did not answer with a page of records: %w", u.Host, err)
	}
	if len(page.Records) > 0 && page.Next == position {
		return nil, "", fmt.Errorf("%s returned records without moving the position", u.Host)
	}
	for _, r := range page.Records {
		if r.String("id") == "" {
			return nil, "", fmt.Errorf("%s returned a record with no id", u.Host)
		}
	}
	return page.Records, page.Next, nil
}

// Actor names who the external log says acted, as a principal list.
func Actor(r Record, fallback string) []map[string]any {
	actor, kind := r.String("actor"), r.String("actor_kind")
	if actor == "" {
		return []map[string]any{{"kind": "service", "id": fallback}}
	}
	if kind == "" {
		kind = "human"
	}
	return []map[string]any{{"kind": kind, "id": actor}}
}
