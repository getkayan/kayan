-- SCIM group schema for kayan-scim/gormstore.
--
-- Users are not here: they live in your own table, mapped through
-- scim.MapperConfig (BYOS). Track this sequence in its own migrations table,
-- separate from kayan-gorm's.

CREATE TABLE scim_groups (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL,
    created_at   TIMESTAMPTZ NULL,
    updated_at   TIMESTAMPTZ NULL,
    -- The optimistic-concurrency counter behind meta.version and ETags.
    version      BIGINT NOT NULL DEFAULT 1
);

-- Display names are unique per tenant, not globally: one tenant naming a
-- group "Admins" must neither block nor reveal another's.
CREATE UNIQUE INDEX idx_scim_groups_tenant_display_name ON scim_groups (tenant_id, display_name);
