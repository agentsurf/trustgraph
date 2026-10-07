-- +goose Up

-- The Ed25519 public key enrolled for an emitter, in hex. When set, ingest
-- refuses events from that emitter that it did not sign.
alter table emitters add column public_key text;

-- The tenant's re-identification public key, in hex. Collectors encrypt
-- sensitive fields to it.
alter table tenants add column reidentify_public_key text;

-- +goose Down
alter table tenants drop column reidentify_public_key;
alter table emitters drop column public_key;
