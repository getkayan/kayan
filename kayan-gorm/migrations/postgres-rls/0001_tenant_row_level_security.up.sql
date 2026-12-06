-- Tenant isolation enforced by PostgreSQL itself. Optional: apply it only
-- alongside gormstore.EnableRowLevelSecurity, which sets the session
-- variables these policies read. Track it in its own migrations table; it is
-- not part of the main sequence.
--
-- A row is visible, and may be written, when its tenant_id equals
-- kayan.tenant_id, or when kayan.system is 'on' (tenant.WithSystemContext).
-- Neither set -- a query from psql, a forgotten context, another client --
-- sees no rows at all. FORCE applies the policy to the table owner too.
-- Superusers and roles with BYPASSRLS are exempt from every policy, so the
-- application must not connect as one; EnableRowLevelSecurity refuses to
-- start if it does.
--
-- These are defenses against a missing predicate, not against SQL
-- injection: injected SQL can set kayan.system itself.

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'identities', 'credentials', 'sessions', 'auth_tokens', 'audit_events',
        'mfa_enrollments', 'mfa_challenges', 'mfa_recovery_codes', 'devices',
        'role_assignments', 'role_definitions', 'sso_sessions', 'relation_tuples'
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
