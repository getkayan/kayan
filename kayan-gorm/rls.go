package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/gorm"
)

// rowLevelSecurityTables are the tables the bundled policy covers. Keep in
// step with migrations/postgres-rls.
var rowLevelSecurityTables = []string{
	"identities", "credentials", "sessions", "auth_tokens", "audit_events",
	"mfa_enrollments", "mfa_challenges", "mfa_recovery_codes", "devices",
	"role_assignments", "role_definitions", "sso_sessions", "relation_tuples",
}

// Errors reported by row-level security.
var (
	// ErrRowLevelSecurityUnavailable reports a configuration in which the
	// database could not enforce the policy: a dialect other than
	// PostgreSQL, a role that bypasses row-level security, or a table whose
	// policy is missing.
	ErrRowLevelSecurityUnavailable = errors.New("gormstore: row-level security cannot be enforced")

	// ErrRowLevelSecurityNeedsTransaction reports db.Row or db.Rows outside a
	// transaction. The tenant is set per transaction, and the rows are read
	// after GORM's callbacks return, so there is no point at which a
	// transaction opened for the statement could be committed safely.
	ErrRowLevelSecurityNeedsTransaction = errors.New("gormstore: under row-level security, Row and Rows must run inside a transaction")
)

// EnableRowLevelSecurity makes PostgreSQL enforce tenant isolation as well as
// the GORM callbacks, so a query that escapes them -- or never passes through
// them -- still sees only its own tenant's rows.
//
// The database must already have [RowLevelSecurityMigrations] applied, and
// must have declared [RegisterTenantIsolation]. EnableRowLevelSecurity checks
// both, and also that the connecting role is not a superuser and lacks
// BYPASSRLS -- either would silently exempt it from every policy -- and
// fails with [ErrRowLevelSecurityUnavailable] otherwise. It never enables a
// guarantee it cannot verify.
//
// Each statement then runs in a transaction that first sets kayan.tenant_id
// from the context (or kayan.system for [tenant.WithSystemContext]) with
// set_config(..., true), which is local to the transaction. Nothing leaks to
// the next user of a pooled connection, and transaction-mode PgBouncer works.
// A statement already inside a transaction sets the variables in it.
//
// Cost: a statement outside a transaction becomes BEGIN, set_config, the
// statement, COMMIT -- four round trips instead of one. Group hot paths in
// db.Transaction to pay the extra two once. db.Row and db.Rows outside a
// transaction fail with [ErrRowLevelSecurityNeedsTransaction].
//
// alsoCovered names further tables whose policies the startup check must
// find, for stores outside this module that ship their own row-level security
// migration on the same database and rely on the variables set here:
//
//	err := gormstore.EnableRowLevelSecurity(ctx, db,
//	    append(oauthstore.RowLevelSecurityTables(), scimstore.RowLevelSecurityTables()...)...)
//
// A table they cover that is not named here is not verified: a dropped
// policy on it would go unnoticed.
func EnableRowLevelSecurity(ctx context.Context, db *gorm.DB, alsoCovered ...string) error {
	if db.Dialector.Name() != "postgres" {
		return fmt.Errorf("%w: dialect %q is not PostgreSQL", ErrRowLevelSecurityUnavailable, db.Dialector.Name())
	}
	iso, err := isolationFor(db)
	if err != nil {
		return err
	}
	if Tenancy(iso.mode.Load()) != MultiTenant {
		return fmt.Errorf("%w: call RegisterTenantIsolation first", ErrRowLevelSecurityUnavailable)
	}
	tables := append(append([]string(nil), rowLevelSecurityTables...), alsoCovered...)
	if err := verifyRowLevelSecurity(ctx, db, tables); err != nil {
		return err
	}
	if !iso.rls.CompareAndSwap(false, true) {
		return nil
	}

	register := func(proc string, begin, end func(string) error) error {
		if err := begin("kayan:rls_begin_" + proc); err != nil {
			return err
		}
		return end("kayan:rls_end_" + proc)
	}
	cb := db.Callback()
	steps := []struct {
		name          string
		before, after func(string, func(*gorm.DB)) error
	}{
		{"query", cb.Query().Before("*").Register, cb.Query().After("*").Register},
		{"create", cb.Create().Before("*").Register, cb.Create().After("*").Register},
		{"update", cb.Update().Before("*").Register, cb.Update().After("*").Register},
		{"delete", cb.Delete().Before("*").Register, cb.Delete().After("*").Register},
		{"row", cb.Row().Before("*").Register, cb.Row().After("*").Register},
		{"raw", cb.Raw().Before("*").Register, cb.Raw().After("*").Register},
	}
	for _, s := range steps {
		row := s.name == "row"
		if err := register(s.name,
			func(name string) error { return s.before(name, func(db *gorm.DB) { beginTenantTx(db, row) }) },
			func(name string) error { return s.after(name, endTenantTx) },
		); err != nil {
			return fmt.Errorf("gormstore: register row-level security: %w", err)
		}
	}
	return nil
}

// verifyRowLevelSecurity checks that the policy is in place and that the
// connecting role is subject to it.
func verifyRowLevelSecurity(ctx context.Context, db *gorm.DB, covered []string) error {
	// Raw(...).Scan reads through Rows, which row-level security requires to
	// run in a transaction once it is enabled.
	return db.Session(&gorm.Session{NewDB: true, Context: tenant.WithSystemContext(ctx)}).
		Transaction(func(conn *gorm.DB) error { return verifyRowLevelSecurityIn(conn, covered) })
}

func verifyRowLevelSecurityIn(conn *gorm.DB, covered []string) error {

	var role struct {
		Superuser bool
		BypassRLS bool
	}
	if err := conn.Raw(`SELECT rolsuper AS superuser, rolbypassrls AS bypass_rls
		FROM pg_roles WHERE rolname = current_user`).Scan(&role).Error; err != nil {
		return fmt.Errorf("gormstore: inspect role: %w", err)
	}
	if role.Superuser || role.BypassRLS {
		return fmt.Errorf("%w: the connecting role is a superuser or has BYPASSRLS, which exempts it from every policy", ErrRowLevelSecurityUnavailable)
	}

	var tables []struct {
		Name     string
		Enabled  bool
		Forced   bool
		Policies int
	}
	if err := conn.Raw(`SELECT c.relname AS name, c.relrowsecurity AS enabled, c.relforcerowsecurity AS forced,
			(SELECT count(*) FROM pg_policies p
			  WHERE p.schemaname = n.nspname AND p.tablename = c.relname
			    AND p.policyname = 'kayan_tenant_isolation') AS policies
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind = 'r' AND c.relname IN ?`,
		covered).Scan(&tables).Error; err != nil {
		return fmt.Errorf("gormstore: inspect tables: %w", err)
	}
	seen := make(map[string]bool, len(tables))
	var missing []string
	for _, t := range tables {
		seen[t.Name] = true
		if !t.Enabled || !t.Forced || t.Policies == 0 {
			missing = append(missing, t.Name)
		}
	}
	for _, name := range covered {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: no forced kayan_tenant_isolation policy on %s; apply RowLevelSecurityMigrations",
			ErrRowLevelSecurityUnavailable, strings.Join(missing, ", "))
	}
	return nil
}

// rlsTxKey marks a statement whose transaction was opened by beginTenantTx.
const rlsTxKey = "kayan:rls_tx"

type rlsTx struct {
	tx   *sql.Tx
	pool gorm.ConnPool
}

// beginTenantTx sets the tenant variables for the statement, opening a
// transaction for it first if it is not already in one.
func beginTenantTx(db *gorm.DB, row bool) {
	if db.Error != nil || db.Statement == nil {
		return
	}
	ctx := db.Statement.Context
	if ctx == nil {
		ctx = context.Background()
	}

	if !inTransaction(db.Statement.ConnPool) {
		if row {
			_ = db.AddError(ErrRowLevelSecurityNeedsTransaction)
			return
		}
		tx, err := beginSQLTx(ctx, db.Statement.ConnPool)
		if err != nil {
			_ = db.AddError(fmt.Errorf("gormstore: begin row-level security transaction: %w", err))
			return
		}
		db.InstanceSet(rlsTxKey, &rlsTx{tx: tx, pool: db.Statement.ConnPool})
		db.Statement.ConnPool = tx
	}

	tenantID, system := tenant.IDFromContext(ctx), "off"
	if tenant.IsSystemContext(ctx) {
		tenantID, system = "", "on"
	}
	if _, err := db.Statement.ConnPool.ExecContext(ctx,
		"SELECT set_config('kayan.tenant_id', $1, true), set_config('kayan.system', $2, true)",
		tenantID, system); err != nil {
		_ = db.AddError(fmt.Errorf("gormstore: set row-level security tenant: %w", err))
	}
}

// endTenantTx commits or rolls back a transaction beginTenantTx opened.
func endTenantTx(db *gorm.DB) {
	v, ok := db.InstanceGet(rlsTxKey)
	if !ok {
		return
	}
	state := v.(*rlsTx)
	db.Statement.ConnPool = state.pool
	if db.Error != nil {
		_ = state.tx.Rollback()
		return
	}
	if err := state.tx.Commit(); err != nil {
		_ = db.AddError(fmt.Errorf("gormstore: commit row-level security transaction: %w", err))
	}
}

func inTransaction(pool gorm.ConnPool) bool {
	switch pool.(type) {
	case *sql.Tx, gorm.TxCommitter:
		return true
	}
	return false
}

func beginSQLTx(ctx context.Context, pool gorm.ConnPool) (*sql.Tx, error) {
	switch p := pool.(type) {
	case gorm.TxBeginner:
		return p.BeginTx(ctx, nil)
	case gorm.ConnPoolBeginner:
		cp, err := p.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		if tx, ok := cp.(*sql.Tx); ok {
			return tx, nil
		}
		if c, ok := cp.(gorm.TxCommitter); ok {
			_ = c.Rollback()
		}
		return nil, fmt.Errorf("connection pool %T began a %T, not a *sql.Tx", pool, cp)
	}
	return nil, fmt.Errorf("connection pool %T cannot begin a transaction", pool)
}
