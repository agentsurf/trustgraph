-- +goose Up

-- Control plane.
create table tenants (
  id          text primary key,
  name        text not null unique,
  created_at  text not null
);

create table emitters (
  id          text primary key,
  tenant_id   text not null references tenants(id),
  name        text not null,
  token_hash  text not null unique,
  created_at  text not null,
  revoked_at  text
);

-- Views of the evidence log. Each can be rebuilt from segments and checkpoints.
create table segments (
  tenant_id         text not null,
  segment_key       text not null,
  retention_class   text not null,
  line_count        bigint not null,
  first_ingest_seq  bigint not null,
  last_ingest_seq   bigint not null,
  tree_root         text not null,
  chain_root        text not null,
  checkpoint_seq    bigint not null,
  sealed_at         text not null,
  primary key (tenant_id, segment_key)
);

create table checkpoints (
  tenant_id    text not null,
  seq          bigint not null,
  chain_root   text not null,
  signature    text not null,
  key_id       text not null,
  signed_at    text not null,
  anchored_at  text,
  primary key (tenant_id, seq)
);

-- The first sighting of each event id, so a resent event is marked once.
create table sealed_events (
  tenant_id    text not null,
  id           text not null,
  segment_key  text not null,
  line         integer not null,
  primary key (tenant_id, id)
);

create table duplicates (
  tenant_id    text not null,
  segment_key  text not null,
  line         integer not null,
  id           text not null,
  primary key (tenant_id, segment_key, line)
);

-- +goose Down
drop table duplicates;
drop table sealed_events;
drop table checkpoints;
drop table segments;
drop table emitters;
drop table tenants;
