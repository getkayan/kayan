-- SCIM group schema for kayan-scim/gormstore.
--
-- Users are not here: they live in your own table, mapped through
-- scim.MapperConfig (BYOS). Track this sequence in its own migrations table,
-- separate from kayan-gorm's.

CREATE TABLE scim_groups (
    id           VARCHAR(255) PRIMARY KEY,
    tenant_id    VARCHAR(255) NOT NULL DEFAULT '',
    display_name VARCHAR(255) NOT NULL,
    created_at   DATETIME(6) NULL,
    updated_at   DATETIME(6) NULL,
    -- The optimistic-concurrency counter behind meta.version and ETags.
    version      BIGINT UNSIGNED NOT NULL DEFAULT 1
);

-- Display names are unique per tenant, not globally: one tenant naming a
-- group "Admins" must neither block nor reveal another's.
CREATE UNIQUE INDEX idx_scim_groups_tenant_display_name ON scim_groups (tenant_id, display_name);
