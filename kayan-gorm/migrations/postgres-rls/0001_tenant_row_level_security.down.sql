DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'identities', 'credentials', 'sessions', 'auth_tokens', 'audit_events',
        'mfa_enrollments', 'mfa_challenges', 'mfa_recovery_codes', 'devices',
        'role_assignments', 'role_definitions', 'sso_sessions', 'relation_tuples'
    ] LOOP
        EXECUTE format('DROP POLICY IF EXISTS kayan_tenant_isolation ON %I', t);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
END
$$;
