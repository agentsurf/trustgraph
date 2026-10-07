-- +goose Up

-- Control plane: how long each retention class is kept, per tenant. A
-- change is a new version; a tombstone cites the version it was made under.
create table retention_rules (
  tenant_id        text not null references tenants(id),
  retention_class  text not null,
  keep_seconds     bigint not null,
  version          integer not null,
  set_by           text not null,
  set_at           text not null,
  primary key (tenant_id, retention_class)
);

-- Legal holds. Retention is evaluated at delete time, so a hold placed
-- today protects what an older rule would remove tomorrow.
create table legal_holds (
  id           text primary key,
  tenant_id    text not null references tenants(id),
  from_time    text not null,
  to_time      text not null,
  reason       text not null,
  placed_by    text not null,
  placed_at    text not null,
  released_at  text,
  released_by  text
);

alter table segments add column tombstoned_at text;

-- +goose Down
alter table segments drop column tombstoned_at;
drop table legal_holds;
drop table retention_rules;
