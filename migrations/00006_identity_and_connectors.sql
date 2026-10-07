-- +goose Up

-- Control plane: pull connectors, one row per external system per tenant.
create table connectors (
  tenant_id   text not null references tenants(id),
  name        text not null,
  kind        text not null,
  config      text not null,
  created_at  text not null,
  primary key (tenant_id, name)
);

-- How far each connector has read, and the next sequence number it will
-- give. Saved only after the events are stored, so a restart resumes with
-- no gap, and a resend carries the same ids and numbers.
create table connector_cursors (
  tenant_id   text not null,
  name        text not null,
  position    text not null,
  next_seq    text not null,
  updated_at  text not null,
  primary key (tenant_id, name)
);

-- Who and what events are about: principals, resources and permissions.
-- A view, rebuilt from events.
create table entities (
  id         text primary key,
  tenant_id  text not null,
  kind       text not null
);

-- An identifier bound to an entity for a period. A claim, never edited: a
-- change is a new row that supersedes the old one.
create table aliases (
  id                text primary key,
  tenant_id         text not null,
  entity_id         text not null,
  system            text not null,
  external_id       text not null,
  relation          text not null,
  confidence        double precision not null,
  source            text not null,
  valid_from        text not null,
  valid_to          text,
  asserted_at       text not null,
  supersedes        text,
  supersede_reason  text
);
create index aliases_by_identifier on aliases (tenant_id, system, external_id);
create index aliases_by_entity on aliases (tenant_id, entity_id);
create index aliases_superseding on aliases (tenant_id, supersedes);

-- +goose Down
drop table aliases;
drop table entities;
drop table connector_cursors;
drop table connectors;
