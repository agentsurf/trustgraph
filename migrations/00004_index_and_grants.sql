-- +goose Up

-- The hot index: one row per sealed event, for point lookups. A view of the
-- evidence log; "auditd rebuild" drops and refills it.
create table events_idx (
  tenant_id         text not null,
  id                text not null,
  class             text not null,
  class_version     integer not null,
  source_id         text not null,
  source_class      text not null,
  retention_class   text not null,
  emitter_instance  text not null,
  emitter_seq       bigint not null,
  event_time        text not null,
  receipt_time      text not null,
  ingest_seq        bigint not null,
  action            text not null,
  outcome           text not null,
  resource_raw      text,
  authority_raw     text,
  chain_id          text,
  trace_id          text,
  request_id        text,
  segment_key       text not null,
  line              integer not null,
  leaf_hash         text not null,
  checkpoint_seq    bigint not null,
  body              text not null,
  primary key (tenant_id, id)
);
create unique index events_by_seq on events_idx (tenant_id, ingest_seq);
create index events_by_time on events_idx (tenant_id, receipt_time);
create index events_by_class on events_idx (tenant_id, class, receipt_time, id);
create index events_by_resource on events_idx (tenant_id, resource_raw, receipt_time, id);
create index events_by_source on events_idx (tenant_id, source_id, receipt_time, id);
create index events_by_chain on events_idx (tenant_id, chain_id);

-- Every actor in each event's chain, as the source wrote it.
create table event_principals (
  tenant_id     text not null,
  event_id      text not null,
  position      integer not null,
  kind          text not null,
  principal     text not null,
  system        text,
  receipt_time  text not null,
  primary key (tenant_id, event_id, position)
);
create index principals_by_id on event_principals (tenant_id, principal, receipt_time, event_id);

-- How far each view has read, by checkpoint.
create table cursors (
  view            text not null,
  tenant_id       text not null,
  checkpoint_seq  bigint not null,
  primary key (view, tenant_id)
);

-- Control plane: who may read, what, and until when. No grant is permanent.
create table read_grants (
  id          text primary key,
  tenant_id   text not null references tenants(id),
  grantee     text not null,
  kind        text not null,
  scope       text not null,
  not_before  text not null,
  expires_at  text not null,
  granted_by  text not null,
  reason      text,
  token_hash  text not null unique,
  created_at  text not null,
  revoked_at  text
);

-- +goose Down
drop table read_grants;
drop table cursors;
drop table event_principals;
drop table events_idx;
