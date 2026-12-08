-- Optional: tenant isolation for SCIM groups, enforced by PostgreSQL. Same
-- policy and session variables as kayan-gorm's row-level security migration,
-- so apply it only where kayan-gorm's EnableRowLevelSecurity is on, and pass
-- RowLevelSecurityTables() to it. Track it in its own migrations table.
--
-- SCIM users are your own table. If it is kayan-gorm's identities table,
-- kayan-gorm's migration already covers it; otherwise give it the same
-- policy yourself.

ALTER TABLE scim_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY kayan_tenant_isolation ON scim_groups
    USING (current_setting('kayan.system', true) = 'on'
           OR tenant_id = NULLIF(current_setting('kayan.tenant_id', true), ''))
    WITH CHECK (current_setting('kayan.system', true) = 'on'
           OR tenant_id = NULLIF(current_setting('kayan.tenant_id', true), ''));
