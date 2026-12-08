package gormstore

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// TenantColumn is the column tenant isolation filters on.
const TenantColumn = "tenant_id"

// Errors reported by tenant isolation, in addition to [tenant.ErrNoTenant].
var (
	// ErrUnscopableQuery reports a statement that reaches a tenant-scoped
	// table in a shape the isolation callbacks cannot rewrite: raw SQL, a
	// string join, or a subquery. Such a statement would run without a tenant
	// predicate, so it is refused instead. Run it under
	// [tenant.WithSystemContext] and scope it by hand if it is deliberate.
	ErrUnscopableQuery = errors.New("gormstore: query reaches a tenant-scoped table in a form isolation cannot scope")

	// ErrUnscopedModel reports a model that maps to a tenant-scoped table
	// but does not implement [tenant.Scoped]. Reading through it would cross
	// tenants; writing through it would create rows no tenant owns.
	ErrUnscopedModel = errors.New("gormstore: model maps to a tenant-scoped table but does not implement tenant.Scoped")
)

// builtinScopedModels are the Kayan models whose tables carry a tenant. Their
// tables are known before the first query, so a statement that names one by
// string -- db.Table("identities") -- is scoped even if no model has been
// seen yet.
func builtinScopedModels() []any {
	return []any{
		&gormIdentity{}, &gormCredential{}, &gormSession{}, &gormAuthToken{},
		&gormAuditEvent{}, &gormDevice{}, &gormEnrollment{}, &gormChallenge{},
		&gormRecoveryCode{}, &RoleAssignment{}, &RoleDefinition{}, &gormSSOSession{},
		&gormRelationTuple{},
	}
}

// isolation holds the state shared by one database's callbacks.
type isolation struct {
	mode   atomic.Int32 // a Tenancy
	rls    atomic.Bool  // EnableRowLevelSecurity installed its callbacks
	mu     sync.RWMutex
	tables map[string]struct{} // lower-case names of tenant-scoped tables
}

func (iso *isolation) learn(table string) {
	table = strings.ToLower(table)
	if table == "" {
		return
	}
	iso.mu.RLock()
	_, known := iso.tables[table]
	iso.mu.RUnlock()
	if known {
		return
	}
	iso.mu.Lock()
	iso.tables[table] = struct{}{}
	iso.mu.Unlock()
}

func (iso *isolation) isScopedTable(table string) bool {
	iso.mu.RLock()
	defer iso.mu.RUnlock()
	_, ok := iso.tables[strings.ToLower(table)]
	return ok
}

// mentionsScopedTable reports the first tenant-scoped table named anywhere in
// a SQL fragment. It matches identifiers, not substrings, so "sessions" does
// not match "sso_sessions". A false positive refuses a query; it never widens
// one.
func (iso *isolation) mentionsScopedTable(sql string) (string, bool) {
	words := strings.FieldsFunc(strings.ToLower(sql), func(r rune) bool {
		return !(r == '_' || r == '$' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	iso.mu.RLock()
	defer iso.mu.RUnlock()
	for _, w := range words {
		if _, ok := iso.tables[w]; ok {
			return w, true
		}
	}
	return "", false
}

// RegisterTenantIsolation installs GORM callbacks that scope every query to
// the tenant in the context.
//
// Isolation is applied by a callback rather than by each repository method
// remembering to add a predicate. Per-method application is how leaks happen:
// the one query somebody forgets is the one that returns another customer's
// rows, and nothing fails until it does.
//
//	db, _ := gorm.Open(postgres.Open(dsn), &gorm.Config{})
//	if err := gormstore.RegisterTenantIsolation(db, &MyUser{}); err != nil { ... }
//
// Kayan's own models are always covered. Pass your own [tenant.Scoped] models
// so their tables are recognised even when a query names the table rather
// than the model.
//
// For statements on a tenant-scoped table:
//
//   - reads, updates, and deletes gain a tenant_id predicate, whether the
//     table was reached through a model or by name with db.Table;
//   - inserts are stamped with the ambient tenant;
//   - a statement with no tenant in the context fails with
//     [tenant.ErrNoTenant] rather than running unscoped;
//   - raw SQL, string joins, and subqueries that reach a scoped table fail
//     with [ErrUnscopableQuery], because no predicate can be injected into
//     them safely;
//   - a model that maps to a scoped table without implementing
//     [tenant.Scoped] fails with [ErrUnscopedModel].
//
// Use [tenant.WithSystemContext] for deliberate cross-tenant work. Inserts
// under a system context must carry their own tenant.
//
// The callbacks are a GORM-level guarantee. SQL that does not pass through
// GORM -- another client, a migration tool, psql -- is not covered.
func RegisterTenantIsolation(db *gorm.DB, models ...any) error {
	iso, err := isolationFor(db)
	if err != nil {
		return err
	}
	if !iso.mode.CompareAndSwap(int32(tenancyUndeclared), int32(MultiTenant)) && Tenancy(iso.mode.Load()) != MultiTenant {
		return ErrTenancyConflict
	}
	for _, model := range models {
		if err := iso.learnModel(db, model); err != nil {
			return err
		}
	}
	return nil
}

// RegisterSingleTenant declares that db serves one tenant, so tenant-scoped
// tables are used without a tenant predicate and rows keep tenant_id = ”.
//
// Every Kayan repository refuses to touch a tenant-scoped table until the
// database declares one of the two modes. Isolation that silently does not
// happen because a registration call was forgotten looks exactly like
// isolation that works -- until a second tenant's data appears. Declaring
// single-tenant makes the choice visible in code review.
//
// A tenant in the context is an error under this mode: a database declared
// single-tenant that is serving tenant-scoped requests is misconfigured, and
// serving them would mix tenants in one table.
func RegisterSingleTenant(db *gorm.DB) error {
	iso, err := isolationFor(db)
	if err != nil {
		return err
	}
	if !iso.mode.CompareAndSwap(int32(tenancyUndeclared), int32(SingleTenant)) && Tenancy(iso.mode.Load()) != SingleTenant {
		return ErrTenancyConflict
	}
	return nil
}

// Tenancy is the isolation mode a database declared.
type Tenancy int32

const (
	tenancyUndeclared Tenancy = iota
	// SingleTenant is declared by [RegisterSingleTenant].
	SingleTenant
	// MultiTenant is declared by [RegisterTenantIsolation].
	MultiTenant
)

// Errors reported about the declared tenancy.
var (
	// ErrTenantIsolationNotRegistered reports a statement on a tenant-scoped
	// table, through a Kayan repository, on a database that declared neither
	// [RegisterTenantIsolation] nor [RegisterSingleTenant].
	ErrTenantIsolationNotRegistered = errors.New("gormstore: tenancy not declared on this database; call RegisterTenantIsolation or RegisterSingleTenant")

	// ErrTenantInSingleTenantDB reports a tenant in the context of a
	// statement on a database declared single-tenant.
	ErrTenantInSingleTenantDB = errors.New("gormstore: a tenant is in the context but the database was declared single-tenant")

	// ErrTenancyConflict reports a second, different tenancy declaration.
	ErrTenancyConflict = errors.New("gormstore: the database already declared a different tenancy")
)

// pluginName is the key the isolation state is stored under in
// gorm.Config.Plugins. GORM shares the config, and the callbacks on it,
// across every session derived from one gorm.Open, so the state lives there
// rather than in a package-level map that would keep every database alive.
const pluginName = "kayan:tenant_isolation"

// isolationMu serialises installation: gorm.Config.Plugins is a plain map.
var isolationMu sync.Mutex

// Name implements gorm.Plugin.
func (iso *isolation) Name() string { return pluginName }

// Initialize implements gorm.Plugin by installing the callbacks.
func (iso *isolation) Initialize(db *gorm.DB) error {
	for _, model := range builtinScopedModels() {
		if err := iso.learnModel(db, model); err != nil {
			return err
		}
	}

	callbacks := []struct {
		name     string
		fn       func(*gorm.DB)
		register func(string, func(*gorm.DB)) error
	}{
		{"kayan:tenant_query", iso.scopeQuery, db.Callback().Query().Before("gorm:query").Register},
		{"kayan:tenant_update", iso.scopeQuery, db.Callback().Update().Before("gorm:update").Register},
		{"kayan:tenant_update_pin", iso.pinTenantOnUpdate, db.Callback().Update().Before("gorm:update").Register},
		{"kayan:tenant_delete", iso.scopeQuery, db.Callback().Delete().Before("gorm:delete").Register},
		{"kayan:tenant_row", iso.scopeQuery, db.Callback().Row().Before("gorm:row").Register},
		{"kayan:tenant_raw", iso.scopeQuery, db.Callback().Raw().Before("gorm:raw").Register},
		{"kayan:tenant_create", iso.stampTenant, db.Callback().Create().Before("gorm:create").Register},
		{"kayan:tenant_upsert_check", checkUpsert, db.Callback().Create().After("gorm:create").Register},
	}
	for _, cb := range callbacks {
		if err := cb.register(cb.name, cb.fn); err != nil {
			return fmt.Errorf("gormstore: register %s: %w", cb.name, err)
		}
	}
	installMySQLUpsertGuard(db)
	return nil
}

// isolationFor returns the database's isolation state, installing the
// callbacks the first time. Repository constructors call it, so a database
// used by Kayan always has the callbacks -- in the undeclared mode they
// refuse scoped statements rather than run them unscoped.
func isolationFor(db *gorm.DB) (*isolation, error) {
	isolationMu.Lock()
	defer isolationMu.Unlock()
	if p, ok := db.Config.Plugins[pluginName]; ok {
		return p.(*isolation), nil
	}
	iso := &isolation{tables: make(map[string]struct{})}
	if err := db.Use(iso); err != nil {
		return nil, fmt.Errorf("gormstore: install tenant isolation: %w", err)
	}
	return iso, nil
}

// guard installs the isolation callbacks for a repository constructor.
//
// Constructors return no error, and failing here means GORM refused to
// register a callback -- a programming error that would otherwise leave the
// database unguarded.
func guard(db *gorm.DB) {
	if db == nil {
		return
	}
	if _, err := isolationFor(db); err != nil {
		panic(err)
	}
}

func (iso *isolation) learnModel(db *gorm.DB, model any) error {
	if _, ok := tenant.AsScoped(model); !ok {
		return fmt.Errorf("gormstore: %T does not implement tenant.Scoped", model)
	}
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		return fmt.Errorf("gormstore: parse %T: %w", model, err)
	}
	iso.learn(stmt.Schema.Table)
	return nil
}

// migrator returns db under a system context for schema work. GORM's
// migrator inspects an existing table with SELECT * ... LIMIT 1, which the
// isolation callbacks would otherwise scope or refuse; migration spans every
// tenant by nature.
func migrator(db *gorm.DB) *gorm.DB {
	ctx := db.Statement.Context
	if ctx == nil {
		ctx = context.Background()
	}
	return db.WithContext(tenant.WithSystemContext(ctx))
}

// proceed applies the declared tenancy before any multi-tenant logic, and
// reports whether that logic should run.
func (iso *isolation) proceed(db *gorm.DB) bool {
	switch Tenancy(iso.mode.Load()) {
	case MultiTenant:
		return true
	case SingleTenant:
		if tenant.IDFromContext(db.Statement.Context) != "" && iso.touchesScoped(db) {
			_ = db.AddError(ErrTenantInSingleTenantDB)
		}
		return false
	default:
		// An explicit system context is deliberate cross-tenant work, which
		// needs no declared tenancy; everything else does.
		if !tenant.IsSystemContext(db.Statement.Context) && iso.touchesScoped(db) {
			_ = db.AddError(ErrTenantIsolationNotRegistered)
		}
		return false
	}
}

// touchesScoped reports whether a statement reaches a tenant-scoped table in
// any form.
func (iso *isolation) touchesScoped(db *gorm.DB) bool {
	if iso.unscopable(db.Statement) != nil {
		return true
	}
	kind, err := iso.classify(db)
	return err != nil || kind == targetScoped
}

// target describes how a statement relates to the scoped tables.
type target int

const (
	targetUnscoped target = iota // touches no scoped table through its model or table
	targetScoped                 // its model or table is scoped: add a predicate
)

// classify decides whether the statement's own table is scoped, and refuses
// statements whose model contradicts the table it maps to.
func (iso *isolation) classify(db *gorm.DB) (target, error) {
	stmt := db.Statement

	if scopedModel(stmt) {
		if stmt.Table != "" {
			iso.learn(stmt.Table)
		}
		return targetScoped, nil
	}

	if stmt.Schema != nil {
		// A parsed model that is not Scoped. Its table decides: an unscoped
		// struct over a scoped table is the BYOS misconfiguration that reads
		// every tenant's identities.
		if iso.isScopedTable(stmt.Table) {
			return targetUnscoped, fmt.Errorf("%w: %s on table %q", ErrUnscopedModel, stmt.Schema.Name, stmt.Table)
		}
		return targetUnscoped, nil
	}

	// No model schema: a map destination, db.Table, or raw SQL.
	if stmt.TableExpr != nil {
		if _, ok := iso.mentionsScopedTable(stmt.TableExpr.SQL); ok {
			return targetScoped, nil
		}
	} else if iso.isScopedTable(stmt.Table) {
		return targetScoped, nil
	}
	return targetUnscoped, nil
}

// unscopable reports a reference to a scoped table that no predicate on the
// statement's own table would cover.
func (iso *isolation) unscopable(stmt *gorm.Statement) error {
	refuse := func(where, table string) error {
		return fmt.Errorf("%w: %s references %q", ErrUnscopableQuery, where, table)
	}

	if stmt.SQL.Len() > 0 && !isDDL(stmt.SQL.String()) {
		if scopedModel(stmt) {
			return refuse("raw SQL scanned into a scoped model", stmt.Table)
		}
		if table, ok := iso.mentionsScopedTable(stmt.SQL.String()); ok {
			return refuse("raw SQL", table)
		}
	}

	for _, join := range stmt.Joins {
		if table, ok := iso.mentionsScopedTable(join.Name); ok {
			return refuse("join", table)
		}
		if join.Expression != nil {
			if table, ok := iso.expressionReference(join.Expression); ok {
				return refuse("join", table)
			}
		}
	}

	for _, sel := range stmt.Selects {
		if table, ok := iso.subqueryReference(sel); ok {
			return refuse("select subquery", table)
		}
	}

	for _, name := range []string{"WHERE", "GROUP BY", "FROM", "SELECT"} {
		c, ok := stmt.Clauses[name]
		if !ok || c.Expression == nil {
			continue
		}
		if table, ok := iso.expressionReference(c.Expression); ok {
			return refuse(strings.ToLower(name)+" subquery", table)
		}
	}
	return nil
}

// subqueryReference reports a scoped table named inside a SQL fragment that
// contains its own SELECT. A plain qualified column such as
// "identities.id = ?" is the statement's own table and is not a subquery.
func (iso *isolation) subqueryReference(sql string) (string, bool) {
	if !containsWord(sql, "select") {
		return "", false
	}
	return iso.mentionsScopedTable(sql)
}

// expressionReference walks a clause expression for subqueries and string
// fragments that reach a scoped table.
func (iso *isolation) expressionReference(expr clause.Expression) (string, bool) {
	switch e := expr.(type) {
	case clause.Where:
		return iso.expressionsReference(e.Exprs)
	case clause.AndConditions:
		return iso.expressionsReference(e.Exprs)
	case clause.OrConditions:
		return iso.expressionsReference(e.Exprs)
	case clause.NotConditions:
		return iso.expressionsReference(e.Exprs)
	case clause.GroupBy:
		return iso.expressionsReference(e.Having)
	case clause.From:
		for _, j := range e.Joins {
			if j.Expression != nil {
				if table, ok := iso.expressionReference(j.Expression); ok {
					return table, true
				}
			}
			if iso.isScopedTable(j.Table.Name) {
				return j.Table.Name, true
			}
		}
	case clause.Select:
		if e.Expression != nil {
			return iso.expressionReference(e.Expression)
		}
	case clause.Expr:
		if table, ok := iso.subqueryReference(e.SQL); ok {
			return table, true
		}
		return iso.varsReference(e.Vars)
	case clause.NamedExpr:
		if table, ok := iso.subqueryReference(e.SQL); ok {
			return table, true
		}
		return iso.varsReference(e.Vars)
	}
	return "", false
}

func (iso *isolation) expressionsReference(exprs []clause.Expression) (string, bool) {
	for _, expr := range exprs {
		if table, ok := iso.expressionReference(expr); ok {
			return table, true
		}
	}
	return "", false
}

// varsReference finds a *gorm.DB subquery over a scoped table. GORM renders
// such a subquery without running its callbacks, so it would carry no tenant
// predicate.
func (iso *isolation) varsReference(vars []any) (string, bool) {
	for _, v := range vars {
		sub, ok := v.(*gorm.DB)
		if !ok || sub == nil || sub.Statement == nil {
			continue
		}
		s := sub.Statement
		if s.Model != nil && s.Table == "" {
			_ = s.Parse(s.Model)
		}
		if scopedModel(s) || iso.isScopedTable(s.Table) {
			return s.Table, true
		}
		if s.TableExpr != nil {
			if table, ok := iso.mentionsScopedTable(s.TableExpr.SQL); ok {
				return table, true
			}
		}
		if err := iso.unscopable(s); err != nil {
			return s.Table, true
		}
	}
	return "", false
}

// pinTenantOnUpdate stops an update from rewriting tenant_id.
//
// db.Save updates every column, tenant_id included, from the struct it is
// given. A struct whose tenant field was never populated -- the usual case,
// since inserts are stamped by the callback rather than by the caller --
// would otherwise move its row out of the tenant into the empty tenant, which no one can read.
func (iso *isolation) pinTenantOnUpdate(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil || Tenancy(iso.mode.Load()) != MultiTenant {
		return
	}
	if kind, err := iso.classify(db); err != nil || kind != targetScoped {
		return
	}
	ctx := db.Statement.Context
	if tenant.IsSystemContext(ctx) {
		return
	}
	if id, ok := tenant.RequireID(ctx); ok && id != "" {
		db.Statement.SetColumn(TenantColumn, id)
	}
}

// upsertGuardKey marks a statement whose upsert was rewritten by
// guardUpsert, and records how many rows it must affect.
const upsertGuardKey = "kayan:tenant_upsert_rows"

// guardUpsert stops an INSERT ... ON CONFLICT DO UPDATE from taking over a
// row that belongs to another tenant.
//
// The tenant predicate on reads and updates cannot reach the conflict
// target: the database resolves the conflict on the primary or unique key
// alone, then updates the existing row -- tenant_id included -- to the
// inserted values. db.Save falls back to exactly this upsert whenever its
// scoped UPDATE matches no row, so a tenant saving another tenant's ID moved
// that row into its own tenant.
//
// On PostgreSQL and SQLite the update gains a WHERE on the existing row's
// tenant, so a foreign row is left alone and affects no row; checkUpsert
// turns that shortfall into an error. The check is atomic with the write.
//
// MySQL's ON DUPLICATE KEY UPDATE cannot take a condition, so there the
// primary keys being written are checked for a foreign owner first. That
// check is not atomic: a row inserted by another tenant between the check and
// the upsert can still be updated. It also covers only the primary key, so a
// unique key on a scoped table must include tenant_id -- every bundled
// migration's does.
func guardUpsert(db *gorm.DB, id string) {
	c, ok := db.Statement.Clauses["ON CONFLICT"]
	if !ok {
		return
	}
	onConflict, ok := c.Expression.(clause.OnConflict)
	if !ok || onConflict.DoNothing || (!onConflict.UpdateAll && len(onConflict.DoUpdates) == 0) {
		return
	}

	switch db.Dialector.Name() {
	case "mysql":
		guardMySQLUpsert(db, id)
	case "postgres", "sqlite":
		column := clause.Column{Table: db.Statement.Table, Name: TenantColumn}
		onConflict.Where.Exprs = append(onConflict.Where.Exprs, clause.Eq{Column: column, Value: id})
		c.Expression = onConflict
		db.Statement.Clauses["ON CONFLICT"] = c
		db.Statement.Settings.Store(upsertGuardKey, rowCount(db.Statement.ReflectValue))
	default:
		if err := refuseForeignKeys(db, id); err != nil {
			_ = db.AddError(err)
		}
	}
}

// refuseForeignKeys fails when a primary key about to be upserted already
// belongs to another tenant.
func refuseForeignKeys(db *gorm.DB, id string) error {
	sch := db.Statement.Schema
	if sch == nil || len(sch.PrimaryFields) == 0 {
		return fmt.Errorf("%w: upsert into a tenant-scoped table needs a model with a primary key", tenant.ErrCrossTenant)
	}
	for _, f := range sch.PrimaryFields {
		if f.DBName == TenantColumn {
			// The tenant is part of the key, so a conflict cannot cross it.
			return nil
		}
	}

	var rows []clause.Expression
	collect := func(v reflect.Value) {
		eqs := make([]clause.Expression, 0, len(sch.PrimaryFields))
		for _, f := range sch.PrimaryFields {
			value, _ := f.ValueOf(db.Statement.Context, v)
			eqs = append(eqs, clause.Eq{Column: clause.Column{Name: f.DBName}, Value: value})
		}
		rows = append(rows, clause.And(eqs...))
	}
	rv := reflect.Indirect(db.Statement.ReflectValue)
	switch rv.Kind() {
	case reflect.Struct:
		collect(rv)
	case reflect.Slice, reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			collect(reflect.Indirect(rv.Index(i)))
		}
	default:
		return fmt.Errorf("%w: cannot read the primary keys of this upsert", tenant.ErrCrossTenant)
	}
	if len(rows) == 0 {
		return nil
	}

	var owners []string
	// NewDB with the context in the same Session call starts a fresh
	// statement; chaining WithContext afterwards would clone this one,
	// model and all.
	err := db.Session(&gorm.Session{NewDB: true, Context: tenant.WithSystemContext(db.Statement.Context)}).
		Table(db.Statement.Table).
		Where(clause.Or(rows...)).
		Where(clause.Neq{Column: clause.Column{Name: TenantColumn}, Value: id}).
		Limit(1).
		Pluck(TenantColumn, &owners).Error
	if err != nil {
		return fmt.Errorf("gormstore: check upsert ownership: %w", err)
	}
	if len(owners) > 0 {
		return fmt.Errorf("%w: upsert conflicts with a row this tenant does not own", tenant.ErrCrossTenant)
	}
	return nil
}

// checkUpsert fails a guarded upsert that left a row untouched, because the
// only way that happens is a conflict the guard refused to update.
func checkUpsert(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil {
		return
	}
	checkMySQLUpsert(db)
	if db.Error != nil {
		return
	}
	want, ok := db.Statement.Settings.Load(upsertGuardKey)
	if !ok {
		return
	}
	if db.RowsAffected < want.(int64) {
		_ = db.AddError(fmt.Errorf("%w: upsert conflicted with a row this tenant does not own", tenant.ErrCrossTenant))
	}
}

func rowCount(v reflect.Value) int64 {
	for v.Kind() == reflect.Ptr || v.Kind() == reflect.Interface {
		v = v.Elem()
	}
	if v.Kind() == reflect.Slice || v.Kind() == reflect.Array {
		return int64(v.Len())
	}
	return 1
}

// scopeQuery adds the tenant predicate to a statement, or refuses it.
func (iso *isolation) scopeQuery(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil || !iso.proceed(db) {
		return
	}

	ctx := db.Statement.Context
	if tenant.IsSystemContext(ctx) {
		return
	}

	if err := iso.unscopable(db.Statement); err != nil {
		_ = db.AddError(err)
		return
	}

	kind, err := iso.classify(db)
	if err != nil {
		_ = db.AddError(err)
		return
	}
	if kind != targetScoped || db.Statement.SQL.Len() > 0 {
		// Raw SQL that reached this point names no scoped table.
		return
	}

	id, ok := tenant.RequireID(ctx)
	if !ok {
		// Fail the query rather than run it unscoped. An adapter that
		// silently drops the predicate returns every tenant's rows.
		_ = db.AddError(tenant.ErrNoTenant)
		return
	}

	db.Statement.AddClause(clause.Where{
		Exprs: []clause.Expression{scopeClause(db, id)},
	})
}

// stampTenant assigns the ambient tenant to a record being inserted.
func (iso *isolation) stampTenant(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil || !iso.proceed(db) {
		return
	}

	kind, err := iso.classify(db)
	if err != nil {
		_ = db.AddError(err)
		return
	}
	if kind != targetScoped {
		return
	}

	ctx := db.Statement.Context
	if tenant.IsSystemContext(ctx) {
		// A system context has no tenant to stamp. Each row must carry its
		// own: the column defaults to '', so a missing tenant would not be
		// caught by NOT NULL and would land as a row no tenant can see.
		if !recordsCarryTenant(db.Statement.Dest) {
			_ = db.AddError(fmt.Errorf("%w: an insert under a system context must set tenant_id on every row", tenant.ErrNoTenant))
		}
		return
	}

	id, ok := tenant.RequireID(ctx)
	if !ok {
		_ = db.AddError(tenant.ErrNoTenant)
		return
	}

	// Set the column directly so it applies to every row of a batch insert,
	// including maps and slices, which a field assignment would miss.
	db.Statement.SetColumn(TenantColumn, id)
	guardUpsert(db, id)
}

// recordsCarryTenant reports whether every row in an insert destination names
// a tenant. Shapes it cannot inspect count as missing.
func recordsCarryTenant(dest any) bool {
	if scoped, ok := tenant.AsScoped(dest); ok {
		return scoped.TenantID() != ""
	}

	v := reflect.ValueOf(dest)
	for v.Kind() == reflect.Ptr || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}

	switch v.Kind() {
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return false
		}
		value := v.MapIndex(reflect.ValueOf(TenantColumn))
		if !value.IsValid() {
			return false
		}
		s, ok := value.Interface().(string)
		return ok && s != ""
	case reflect.Slice, reflect.Array:
		if v.Len() == 0 {
			return false
		}
		for i := 0; i < v.Len(); i++ {
			elem := v.Index(i)
			if elem.Kind() != reflect.Ptr && elem.Kind() != reflect.Interface && elem.Kind() != reflect.Map && elem.CanAddr() {
				elem = elem.Addr()
			}
			if !recordsCarryTenant(elem.Interface()) {
				return false
			}
		}
		return true
	}
	return false
}

// scopeClause builds the tenant predicate, qualified by table name so it stays
// unambiguous once a join is involved.
//
// The column is a constant and the tenant ID is bound, so neither reaches the
// SQL grammar.
func scopeClause(db *gorm.DB, id string) clause.Expression {
	column := clause.Column{Name: TenantColumn}
	if table := db.Statement.Table; table != "" {
		column.Table = table
	}
	return clause.Eq{Column: column, Value: id}
}

// scopedModel reports whether the statement's model or destination belongs
// to a tenant.
func scopedModel(stmt *gorm.Statement) bool {
	if stmt.Model != nil {
		if _, ok := tenant.AsScoped(stmt.Model); ok {
			return true
		}
		if scopedElement(stmt.Model) {
			return true
		}
	}
	if stmt.Dest != nil {
		if _, ok := tenant.AsScoped(stmt.Dest); ok {
			return true
		}
		// A destination slice carries the element type, so check that too.
		if scopedElement(stmt.Dest) {
			return true
		}
	}
	return false
}

// scopedElement reports whether dest is a slice whose element implements
// [tenant.Scoped].
func scopedElement(dest any) bool {
	v := reflect.ValueOf(dest)
	for v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Slice {
		return false
	}

	element := v.Type().Elem()
	if element.Kind() != reflect.Ptr {
		element = reflect.PointerTo(element)
	}
	if element.Elem().Kind() != reflect.Struct {
		return false
	}
	_, ok := tenant.AsScoped(reflect.New(element.Elem()).Interface())
	return ok
}

// isDDL reports a schema statement. DDL reads and writes no rows, so naming
// a scoped table in it cannot cross tenants; refusing it would only break
// AutoMigrate on an isolated database.
func isDDL(sql string) bool {
	fields := strings.Fields(sql)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToUpper(fields[0]) {
	case "CREATE", "ALTER", "DROP", "COMMENT", "PRAGMA":
		return true
	}
	return false
}

func containsWord(sql, word string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(sql), func(r rune) bool {
		return !(r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if w == word {
			return true
		}
	}
	return false
}
