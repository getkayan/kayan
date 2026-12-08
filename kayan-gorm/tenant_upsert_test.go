package gormstore

import (
	"context"
	"errors"
	"testing"

	"github.com/getkayan/kayan/core/tenant"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// readAsSystem returns a record regardless of tenant, so a test can see where
// a write actually landed.
func readAsSystem(t *testing.T, db *gorm.DB, id string) scopedRecord {
	t.Helper()
	var r scopedRecord
	if err := db.WithContext(tenant.WithSystemContext(context.Background())).
		First(&r, "id = ?", id).Error; err != nil {
		t.Fatalf("read %s as system: %v", id, err)
	}
	return r
}

// upsertCases run against a database whose dialect decides which guard
// applies: the conditional DO UPDATE (sqlite, postgres) or the ownership
// pre-check (every other dialect).
func runUpsertCases(t *testing.T, newDB func(*testing.T) *gorm.DB) {
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")
	ctxB := tenant.WithTenantID(context.Background(), "tenant-b")

	// db.Save's scoped UPDATE matches nothing for a foreign ID, and GORM then
	// falls back to INSERT ... ON CONFLICT DO UPDATE. Without a guard that
	// upsert rewrote the foreign row, tenant_id included, into tenant-b.
	t.Run("Save cannot take over another tenant's row", func(t *testing.T) {
		db := newDB(t)
		err := db.WithContext(ctxB).Save(&scopedRecord{ID: "a1", Email: "hijacked@b.test"}).Error
		if !errors.Is(err, tenant.ErrCrossTenant) {
			t.Fatalf("error = %v, want tenant.ErrCrossTenant", err)
		}
		got := readAsSystem(t, db, "a1")
		if got.TenantId != "tenant-a" || got.Email != "alice@a.test" {
			t.Fatalf("row a1 = %+v; tenant-b's Save modified tenant-a's record", got)
		}
	})

	t.Run("explicit upsert cannot take over another tenant's row", func(t *testing.T) {
		db := newDB(t)
		err := db.WithContext(ctxB).Clauses(clause.OnConflict{UpdateAll: true}).
			Create(&scopedRecord{ID: "a2", Email: "hijacked@b.test"}).Error
		if !errors.Is(err, tenant.ErrCrossTenant) {
			t.Fatalf("error = %v, want tenant.ErrCrossTenant", err)
		}
		got := readAsSystem(t, db, "a2")
		if got.TenantId != "tenant-a" || got.Email != "amir@a.test" {
			t.Fatalf("row a2 = %+v; tenant-b's upsert modified tenant-a's record", got)
		}
	})

	// Save updates every column from the struct. The caller never sets the
	// tenant field, so without pinning the update wrote tenant_id = ''.
	t.Run("Save of an own row keeps its tenant", func(t *testing.T) {
		db := newDB(t)
		if err := db.WithContext(ctxA).Save(&scopedRecord{ID: "a1", Email: "renamed@a.test"}).Error; err != nil {
			t.Fatalf("Save: %v", err)
		}
		got := readAsSystem(t, db, "a1")
		if got.TenantId != "tenant-a" || got.Email != "renamed@a.test" {
			t.Fatalf("row a1 = %+v, want tenant-a with the new email", got)
		}
	})

	t.Run("Save of an unchanged own row succeeds", func(t *testing.T) {
		db := newDB(t)
		if err := db.WithContext(ctxA).Save(&scopedRecord{ID: "a1", Email: "alice@a.test"}).Error; err != nil {
			t.Fatalf("Save: %v", err)
		}
	})

	t.Run("Save of a new ID inserts it", func(t *testing.T) {
		db := newDB(t)
		if err := db.WithContext(ctxB).Save(&scopedRecord{ID: "b2", Email: "new@b.test"}).Error; err != nil {
			t.Fatalf("Save: %v", err)
		}
		if got := readAsSystem(t, db, "b2"); got.TenantId != "tenant-b" {
			t.Fatalf("row b2 landed in %q, want tenant-b", got.TenantId)
		}
	})

	t.Run("Save cannot move an own row to another tenant", func(t *testing.T) {
		db := newDB(t)
		err := db.WithContext(ctxA).Save(&scopedRecord{ID: "a1", TenantId: "tenant-b", Email: "moved@a.test"}).Error
		if err != nil {
			t.Fatalf("Save: %v", err)
		}
		if got := readAsSystem(t, db, "a1"); got.TenantId != "tenant-a" {
			t.Fatalf("row a1 moved to %q; a caller must not choose the tenant", got.TenantId)
		}
	})
}

func TestUpsertIsTenantGuarded(t *testing.T) {
	runUpsertCases(t, seedTenants)
}

// renamedDialector reports another dialect's name, which routes the upsert
// through the guard that dialect gets.
type renamedDialector struct {
	gorm.Dialector
	name string
}

func (d renamedDialector) Name() string { return d.name }

// TestUpsertIsTenantGuardedWithoutConditionalUpdate covers the ownership
// checks before and after the write that the MySQL path relies on, on SQLite
// renamed as MySQL. The conditional assignments that close the race are
// MySQL syntax and run only against real MySQL, in
// TestMySQLUpsertRaceIntegration.
func TestUpsertIsTenantGuardedWithoutConditionalUpdate(t *testing.T) {
	runUpsertCases(t, func(t *testing.T) *gorm.DB {
		t.Helper()
		db, err := gorm.Open(renamedDialector{sqlite.Open(":memory:"), "mysql"}, &gorm.Config{})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := db.AutoMigrate(&scopedRecord{}); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		if err := RegisterTenantIsolation(db); err != nil {
			t.Fatalf("register isolation: %v", err)
		}
		for _, r := range []struct{ id, tenant, email string }{
			{"a1", "tenant-a", "alice@a.test"},
			{"a2", "tenant-a", "amir@a.test"},
			{"b1", "tenant-b", "bob@b.test"},
		} {
			ctx := tenant.WithTenantID(context.Background(), r.tenant)
			if err := db.WithContext(ctx).Create(&scopedRecord{ID: r.id, Email: r.email}).Error; err != nil {
				t.Fatalf("seed %s: %v", r.id, err)
			}
		}
		return db
	})
}
