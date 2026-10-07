// Package columnar projects the index into Parquet files for wide scans:
// counts over long periods that the row index answers slowly. It is a view
// like any other. It is rebuilt from the index, which is rebuilt from the
// evidence log, and its answers must agree with the index on a fixed set of
// queries. In production the files are loaded into a columnar engine; the
// table definition for ClickHouse is in deploy/clickhouse.
package columnar

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/parquet-go/parquet-go"

	"github.com/agentsurf/trustgraph/internal/db"
)

// Row is one event, as projected.
type Row struct {
	ID             string `parquet:"id"`
	IngestSeq      int64  `parquet:"ingest_seq"`
	Class          string `parquet:"class,dict"`
	SourceID       string `parquet:"source_id,dict"`
	SourceClass    string `parquet:"source_class,dict"`
	RetentionClass string `parquet:"retention_class,dict"`
	Outcome        string `parquet:"outcome,dict"`
	EventTime      string `parquet:"event_time"`
	ReceiptTime    string `parquet:"receipt_time"`
	EventDay       string `parquet:"event_day,dict"`
}

// File is where a tenant's projection is written.
func File(dir, tenant string) string { return filepath.Join(dir, tenant, "events.parquet") }

// Project writes a tenant's events to a Parquet file and returns how many.
// The file is written whole and moved into place, so a reader never sees
// half of one.
func Project(ctx context.Context, tx *db.Tx, tenant, dir string) (int, error) {
	rows, err := tx.Query(ctx, `select id, ingest_seq, class, source_id, source_class, retention_class, outcome, event_time, receipt_time
		from events_idx where tenant_id = ? order by ingest_seq`, tenant)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.IngestSeq, &r.Class, &r.SourceID, &r.SourceClass, &r.RetentionClass, &r.Outcome, &r.EventTime, &r.ReceiptTime); err != nil {
			return 0, err
		}
		if len(r.EventTime) >= 10 {
			r.EventDay = r.EventTime[:10]
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	path := File(dir, tenant)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	tmp := path + ".tmp"
	if err := parquet.WriteFile(tmp, out); err != nil {
		return 0, err
	}
	return len(out), os.Rename(tmp, path)
}

// Queries is the fixed set both stores must agree on: each is a count
// grouped by one column.
var Queries = []string{"class", "source_id", "source_class", "retention_class", "outcome", "event_day"}

// Counts is a count per value of a column.
type Counts map[string]int64

// String renders the counts in a fixed order, for comparison.
func (c Counts) String() string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := ""
	for _, k := range keys {
		s += fmt.Sprintf("%s=%d ", k, c[k])
	}
	return s
}

// FromFile answers a query from the Parquet file.
func FromFile(path, column string) (Counts, error) {
	rows, err := parquet.ReadFile[Row](path)
	if err != nil {
		return nil, err
	}
	out := Counts{}
	for _, r := range rows {
		switch column {
		case "class":
			out[r.Class]++
		case "source_id":
			out[r.SourceID]++
		case "source_class":
			out[r.SourceClass]++
		case "retention_class":
			out[r.RetentionClass]++
		case "outcome":
			out[r.Outcome]++
		case "event_day":
			out[r.EventDay]++
		default:
			return nil, fmt.Errorf("%q is not one of the fixed queries", column)
		}
	}
	return out, nil
}

// FromIndex answers the same query from the row index.
func FromIndex(ctx context.Context, tx *db.Tx, tenant, column string) (Counts, error) {
	expr := column
	switch column {
	case "class", "source_id", "source_class", "retention_class", "outcome":
	case "event_day":
		expr = "substr(event_time, 1, 10)"
	default:
		return nil, fmt.Errorf("%q is not one of the fixed queries", column)
	}
	rows, err := tx.Query(ctx, `select `+expr+`, count(*) from events_idx where tenant_id = ? group by `+expr, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := Counts{}
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// Agree compares the two stores on every fixed query and returns what differs.
func Agree(ctx context.Context, tx *db.Tx, tenant, dir string) ([]string, error) {
	var diffs []string
	for _, q := range Queries {
		a, err := FromIndex(ctx, tx, tenant, q)
		if err != nil {
			return nil, err
		}
		b, err := FromFile(File(dir, tenant), q)
		if err != nil {
			return nil, err
		}
		if a.String() != b.String() {
			diffs = append(diffs, fmt.Sprintf("count by %s: the index says %sand the columnar store says %s", q, a, b))
		}
	}
	return diffs, nil
}
