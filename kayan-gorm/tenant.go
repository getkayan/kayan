package gormstore

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// TenantColumn is the column tenant isolation filters on.
const TenantColumn = "tenant_id"

// RegisterTenantIsolation installs GORM callbacks that scope every query to
// the tenant in the context.
//
// Isolation is applied by a callback rather than by each repository method
// remembering to add a predicate. Per-method application is how leaks happen:
// the one query somebody forgets is the one that returns another customer's
// rows, and nothing fails until it does.
//
//	db, _ := gorm.Open(postgres.Open(dsn), &gorm.Config{})
//	if err := gormstore.RegisterTenantIsolation(db); err != nil { ... }
//
// Only models implementing [tenant.Scoped] are affected, so tables with no
// tenant dimension are untouched. For those that are scoped:
//
//   - reads, updates, and deletes gain a tenant_id predicate;
//   - inserts are stamped with the ambient tenant;
//   - a query with no tenant in the context fails, rather than running
//     unscoped.
//
// Use [tenant.WithSystemContext] for deliberate cross-tenant work.
func RegisterTenantIsolation(db *gorm.DB) error {
	callbacks := []struct {
		name     string
		register func(string, func(*gorm.DB)) error
	}{
		{"kayan:tenant_query", db.Callback().Query().Before("gorm:query").Register},
		{"kayan:tenant_update", db.Callback().Update().Before("gorm:update").Register},
		{"kayan:tenant_update_pin", db.Callback().Update().Before("gorm:update").Register},
		{"kayan:tenant_delete", db.Callback().Delete().Before("gorm:delete").Register},
		{"kayan:tenant_row", db.Callback().Row().Before("gorm:row").Register},
	}

	for _, cb := range callbacks {
		fn := scopeQuery
		if cb.name == "kayan:tenant_update_pin" {
			fn = pinTenantOnUpdate
		}
		if err := cb.register(cb.name, fn); err != nil {
			return fmt.Errorf("gormstore: register %s: %w", cb.name, err)
		}
	}

	if err := db.Callback().Create().Before("gorm:create").Register("kayan:tenant_create", stampTenant); err != nil {
		return fmt.Errorf("gormstore: register kayan:tenant_create: %w", err)
	}
	if err := db.Callback().Create().After("gorm:create").Register("kayan:tenant_upsert_check", checkUpsert); err != nil {
		return fmt.Errorf("gormstore: register kayan:tenant_upsert_check: %w", err)
	}
	return nil
}

// pinTenantOnUpdate stops an update from rewriting tenant_id.
//
// db.Save updates every column, tenant_id included, from the struct it is
// given. A struct whose tenant field was never populated -- the usual case,
// since inserts are stamped by the callback rather than by the caller --
// would otherwise move its row out of the tenant into the empty tenant, which no one can read.
func pinTenantOnUpdate(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil || !isScopedModel(db) {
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

// scopeQuery adds the tenant predicate to a statement.
func scopeQuery(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil {
		return
	}
	if !isScopedModel(db) {
		return
	}

	ctx := db.Statement.Context
	if tenant.IsSystemContext(ctx) {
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
func stampTenant(db *gorm.DB) {
	if db.Statement == nil || db.Error != nil {
		return
	}
	if !isScopedModel(db) {
		return
	}

	ctx := db.Statement.Context
	if tenant.IsSystemContext(ctx) {
		// A system context has no tenant to stamp. The caller is responsible
		// for setting one, and the NOT NULL constraint catches it otherwise.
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

// isScopedModel reports whether the statement's model belongs to a tenant.
func isScopedModel(db *gorm.DB) bool {
	if db.Statement.Model != nil {
		if _, ok := tenant.AsScoped(db.Statement.Model); ok {
			return true
		}
	}
	if db.Statement.Dest != nil {
		if _, ok := tenant.AsScoped(db.Statement.Dest); ok {
			return true
		}
		// A destination slice carries the element type, so check that too.
		if scopedElement(db.Statement.Dest) {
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
	_, ok := tenant.AsScoped(reflect.New(element.Elem()).Interface())
	return ok
}

// ErrTenantIsolationNotRegistered reports that a tenant-scoped model was used
// on a database with no isolation callbacks.
var ErrTenantIsolationNotRegistered = errors.New("gormstore: tenant isolation is not registered on this database")
