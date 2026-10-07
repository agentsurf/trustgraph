-- The columnar projection, as a ClickHouse table. `auditd project` writes
-- one Parquet file per tenant; load it with:
--
--   clickhouse-client --query "insert into audit_events format Parquet" < events.parquet
--
-- This is a view of the evidence log. It can be dropped and reloaded. It has
-- not been run in the lab, which has no ClickHouse: the lab checks the
-- Parquet files against the row index on a fixed query set.
create table if not exists audit_events (
  id               String,
  ingest_seq       Int64,
  class            LowCardinality(String),
  source_id        LowCardinality(String),
  source_class     LowCardinality(String),
  retention_class  LowCardinality(String),
  outcome          LowCardinality(String),
  event_time       String,
  receipt_time     String,
  event_day        LowCardinality(String)
) engine = ReplacingMergeTree
order by (class, event_day, ingest_seq);
