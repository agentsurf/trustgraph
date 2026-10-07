-- +goose Up

-- A tenant whose views are being rebuilt. Edges and aliases are append-only:
-- the database refuses an update or a delete on either. The one exception
-- is a rebuild, which empties a tenant's views inside a transaction that
-- first names the tenant here.
create table view_rebuilds (
  tenant_id  text primary key
);

-- +goose Down
drop table view_rebuilds;
