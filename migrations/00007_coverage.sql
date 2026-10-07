-- +goose Up

-- Control plane: the coverage manifest. One row per version, whole. A change
-- is a new version; an old report cites the version that was in force.
create table coverage_manifests (
  tenant_id   text not null references tenants(id),
  version     integer not null,
  body        text not null,
  created_at  text not null,
  created_by  text not null,
  note        text not null,
  primary key (tenant_id, version)
);

-- +goose Down
drop table coverage_manifests;
