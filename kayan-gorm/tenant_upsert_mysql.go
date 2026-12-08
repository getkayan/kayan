package gormstore

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// MySQL upserts.
//
// ON DUPLICATE KEY UPDATE takes no WHERE, so the PostgreSQL and SQLite guard
// -- a WHERE tenant_id = ? on the conflict update -- does not exist there.
// A check before the write alone leaves a window: another tenant can insert
// the same key between the check and the upsert, which then overwrites that
// tenant's row and, with tenant_id among the updated columns, moves it into
// the caller's tenant.
//
// So the update itself is made conditional. Every assignment becomes
//
//	col = CASE WHEN tenant_id = ? THEN VALUES(col) ELSE col END
//
// MySQL applies assignments left to right, each seeing the ones before it,
// but no assignment can change tenant_id to anything other than the caller's
// tenant, so every condition reads the row's original owner. A row another
// tenant owns is left exactly as it was, in the same statement as the
// conflict that found it -- there is no window.
//
// An untouched row is indistinguishable from an unchanged one by the affected
// row count, so ownership is checked again after the write, on the same
// connection (inside GORM's default transaction, the row is still locked by
// the upsert). A key held by another tenant fails the statement with
// tenant.ErrCrossTenant, and the transaction rolls back.

// upsertOwnerKey marks a MySQL upsert whose assignments must be conditional
// on the row belonging to the tenant it holds.
const upsertOwnerKey = "kayan:tenant_upsert_owner"

// installMySQLUpsertGuard wraps the dialect's ON CONFLICT builder. It runs
// after GORM has expanded UpdateAll into assignments, so it sees exactly the
// columns the statement would update.
func installMySQLUpsertGuard(db *gorm.DB) {
	if db.Dialector.Name() != "mysql" {
		return
	}
	original, ok := db.ClauseBuilders["ON CONFLICT"]
	if !ok {
		return
	}
	db.ClauseBuilders["ON CONFLICT"] = func(c clause.Clause, builder clause.Builder) {
		if stmt, ok := builder.(*gorm.Statement); ok {
			if owner, ok := stmt.Settings.Load(upsertOwnerKey); ok {
				if onConflict, ok := c.Expression.(clause.OnConflict); ok {
					updates := make(clause.Set, len(onConflict.DoUpdates))
					for i, assignment := range onConflict.DoUpdates {
						updates[i] = clause.Assignment{
							Column: assignment.Column,
							Value:  ownedValue{owner: owner.(string), column: assignment.Column, value: assignment.Value},
						}
					}
					onConflict.DoUpdates = updates
					c.Expression = onConflict
				}
			}
		}
		original(c, builder)
	}
}

// ownedValue renders an assignment's value so it applies only to a row the
// owner holds.
type ownedValue struct {
	owner  string
	column clause.Column
	value  any
}

func (v ownedValue) Build(builder clause.Builder) {
	// clause.Builder writes into the statement's strings.Builder, which never
	// fails.
	write := func(s string) { _, _ = builder.WriteString(s) }
	write("CASE WHEN ")
	builder.WriteQuoted(clause.Column{Name: TenantColumn})
	write(" = ")
	builder.AddVar(builder, v.owner)
	write(" THEN ")
	if column, ok := v.value.(clause.Column); ok && column.Table == "excluded" {
		column.Table = ""
		write("VALUES(")
		builder.WriteQuoted(column)
		write(")")
	} else {
		builder.AddVar(builder, v.value)
	}
	write(" ELSE ")
	builder.WriteQuoted(clause.Column{Name: v.column.Name})
	write(" END")
}

// guardMySQLUpsert prepares a MySQL upsert: an early refusal for the common
// case, and the conditional assignments for the race.
func guardMySQLUpsert(db *gorm.DB, id string) {
	if err := refuseForeignKeys(db, id); err != nil {
		_ = db.AddError(err)
		return
	}
	db.Statement.Settings.Store(upsertOwnerKey, id)
}

// checkMySQLUpsert reports a key another tenant took between the early check
// and the write. The conditional update left that row alone; this makes the
// caller hear about it instead of believing the write landed.
func checkMySQLUpsert(db *gorm.DB) {
	owner, ok := db.Statement.Settings.Load(upsertOwnerKey)
	if !ok {
		return
	}
	if err := refuseForeignKeys(db, owner.(string)); err != nil {
		_ = db.AddError(err)
	}
}
