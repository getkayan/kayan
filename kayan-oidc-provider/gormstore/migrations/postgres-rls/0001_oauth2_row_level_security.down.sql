DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'oauth2_clients', 'oauth2_auth_codes', 'oauth2_refresh_tokens',
        'oauth2_device_authorizations'
    ] LOOP
        EXECUTE format('DROP POLICY IF EXISTS kayan_tenant_isolation ON %I', t);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
END
$$;
