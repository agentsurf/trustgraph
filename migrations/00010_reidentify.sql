-- +goose Up

-- Control plane: the sensitive fields that take two people to decrypt.
create table two_person_fields (
  tenant_id  text not null references tenants(id),
  class      text not null,
  field      text not null,
  set_by     text not null,
  set_at     text not null,
  primary key (tenant_id, class, field)
);

-- A request to decrypt a two-person field, waiting for a second person.
create table reidentify_requests (
  id            text primary key,
  tenant_id     text not null references tenants(id),
  event_id      text not null,
  field         text not null,
  reason        text not null,
  requested_by  text not null,
  requested_at  text not null,
  approved_by   text,
  approved_at   text
);

-- +goose Down
drop table reidentify_requests;
drop table two_person_fields;
