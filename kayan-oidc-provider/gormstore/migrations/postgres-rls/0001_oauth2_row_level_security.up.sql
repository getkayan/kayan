-- Optional: tenant isolation for the OAuth 2.0 tables, enforced by
-- PostgreSQL. It uses the same policy and session variables as kayan-gorm's
-- row-level security migration, so apply it only on a database where
-- kayan-gorm's EnableRowLevelSecurity is on, and pass RowLevelSecurityTables()
-- to it so startup verifies these tables too. Track it in its own migrations
-- table.
--
-- A row is visible, and may be written, when its tenant_id equals
-- kayan.tenant_id, or when kayan.system is 'on'. The store's expiry purges and
-- its user-code collision check run under a system context for that reason:
-- they span tenants by design.

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'oauth2_clients', 'oauth2_auth_codes', 'oauth2_refresh_tokens',
        'oauth2_device_authorizations'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY kayan_tenant_isolation ON %I
                USING (current_setting(''kayan.system'', true) = ''on''
                       OR tenant_id = NULLIF(current_setting(''kayan.tenant_id'', true), ''''))
                WITH CHECK (current_setting(''kayan.system'', true) = ''on''
                       OR tenant_id = NULLIF(current_setting(''kayan.tenant_id'', true), ''''))',
            t);
    END LOOP;
END
$$;
