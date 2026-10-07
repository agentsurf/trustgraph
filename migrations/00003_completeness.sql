-- +goose Up

-- Views of the evidence log for completeness accounting. Each is rebuilt by
-- replaying sealed segments.

-- The sequence numbers seen from each emitter instance and class, as merged
-- ranges. A gap between ranges is a hole.
create table seq_ranges (
  tenant_id         text not null,
  emitter_instance  text not null,
  class             text not null,
  first_seq         bigint not null,
  last_seq          bigint not null,
  primary key (tenant_id, emitter_instance, class, first_seq)
);

-- Sequence numbers that a record accounts for: a refusal at ingest, or a
-- drop reported by the emitter.
create table seq_explained (
  tenant_id         text not null,
  emitter_instance  text not null,
  class             text not null,
  first_seq         bigint not null,
  last_seq          bigint not null,
  reason            text not null,
  detail            text not null,
  event_id          text not null,
  primary key (tenant_id, emitter_instance, class, first_seq, event_id)
);

create table emitter_instances (
  tenant_id           text not null,
  emitter_instance    text not null,
  source_id           text not null,
  first_seen          text not null,
  last_seen           text not null,
  last_heartbeat      text,
  heartbeat_state     text,
  heartbeat_last_seq  text,
  primary key (tenant_id, emitter_instance)
);

-- Holes that nothing accounts for yet, and when each was first noticed. One
-- older than the grace period becomes a loss finding.
create table seq_holes (
  tenant_id         text not null,
  emitter_instance  text not null,
  class             text not null,
  first_seq         bigint not null,
  last_seq          bigint not null,
  noticed_at        text not null,
  finding_id        text,
  primary key (tenant_id, emitter_instance, class, first_seq)
);

create table findings (
  id           text primary key,
  tenant_id    text not null,
  kind         text not null,
  subject      text not null,
  body         text not null,
  as_of        text not null,
  resolved_at  text,
  resolution   text,
  corrects     text
);
create index findings_by_tenant on findings (tenant_id, kind, subject);

-- +goose Down
drop table findings;
drop table seq_holes;
drop table emitter_instances;
drop table seq_explained;
drop table seq_ranges;
