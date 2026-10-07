-- +goose Up

-- Identifiers an event carries that other events may carry too: a chain id,
-- a run id, a call id. Linkers join on them. A view, rebuilt with the index.
create table event_keys (
  tenant_id  text not null,
  event_id   text not null,
  name       text not null,
  value      text not null,
  primary key (tenant_id, event_id, name)
);
create index keys_by_value on event_keys (tenant_id, name, value);

-- A link between two events is a claim: how it was joined, and how sure.
-- Rows are never edited. A correction is a new row that supersedes the old.
create table edges (
  id                text primary key,
  tenant_id         text not null,
  from_event        text not null,
  to_event          text not null,
  type              text not null,
  method            text not null,
  confidence        double precision not null,
  evidence          text not null,
  asserted_at       text not null,
  asserted_by       text not null,
  supersedes        text,
  supersede_reason  text
);
create index edges_from on edges (tenant_id, from_event);
create index edges_to on edges (tenant_id, to_event);
create index edges_superseding on edges (tenant_id, supersedes);

-- +goose Down
drop table edges;
drop table event_keys;
