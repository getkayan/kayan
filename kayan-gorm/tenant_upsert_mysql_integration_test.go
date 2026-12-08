//go:build integration

package gormstore

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

func openMySQL(t *testing.T) *gorm.DB {
	t.Helper()
	if os.Getenv("KAYAN_TEST_DIALECT") != DialectMySQL || os.Getenv("DATABASE_URL") == "" {
		t.Skip("KAYAN_TEST_DIALECT=mysql and DATABASE_URL are required")
	}
	db, err := gorm.Open(mysql.Open(os.Getenv("DATABASE_URL")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// freshScopedRecords recreates the table and seeds tenant-a and tenant-b.
func freshScopedRecords(t *testing.T) *gorm.DB {
	t.Helper()
	db := openMySQL(t)
	if err := db.Migrator().DropTable(&scopedRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&scopedRecord{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Migrator().DropTable(&scopedRecord{}) })
	if err := RegisterTenantIsolation(db); err != nil {
		t.Fatal(err)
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
}

func TestMySQLUpsertGuardIntegration(t *testing.T) {
	openMySQL(t)
	runUpsertCases(t, freshScopedRecords)
}

// TestMySQLUpsertRaceIntegration covers the window the ownership check
// before the write leaves open: another tenant inserts the same key after
// the check and before the upsert. ON DUPLICATE KEY UPDATE then rewrote that
// tenant's row, tenant_id included, into the caller's tenant.
//
// The race is made deterministic by a callback that inserts the competing
// row, over a second connection, between the check and the write.
func TestMySQLUpsertRaceIntegration(t *testing.T) {
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")
	ctxB := tenant.WithTenantID(context.Background(), "tenant-b")

	for name, upsert := range map[string]func(db *gorm.DB) error{
		"Save": func(db *gorm.DB) error {
			return db.WithContext(ctxB).Save(&scopedRecord{ID: "contested", Email: "mallory@b.test"}).Error
		},
		"OnConflict UpdateAll": func(db *gorm.DB) error {
			return db.WithContext(ctxB).Clauses(clause.OnConflict{UpdateAll: true}).
				Create(&scopedRecord{ID: "contested", Email: "mallory@b.test"}).Error
		},
		"OnConflict DoUpdates": func(db *gorm.DB) error {
			return db.WithContext(ctxB).Clauses(clause.OnConflict{DoUpdates: clause.AssignmentColumns([]string{"email", "tenant_id"})}).
				Create(&scopedRecord{ID: "contested", Email: "mallory@b.test"}).Error
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := freshScopedRecords(t)
			other := openMySQL(t)
			if err := RegisterTenantIsolation(other); err != nil {
				t.Fatal(err)
			}
			if err := db.Callback().Create().Before("gorm:create").After("kayan:tenant_create").
				Register("test:race", func(tx *gorm.DB) {
					if tenant.IDFromContext(tx.Statement.Context) != "tenant-b" {
						return
					}
					if err := other.WithContext(ctxA).Create(&scopedRecord{ID: "contested", Email: "alice@a.test"}).Error; err != nil {
						t.Errorf("tenant-a's competing insert: %v", err)
					}
				}); err != nil {
				t.Fatal(err)
			}

			err := upsert(db)
			if !errors.Is(err, tenant.ErrCrossTenant) {
				t.Errorf("error = %v, want tenant.ErrCrossTenant", err)
			}
			got := readAsSystem(t, other, "contested")
			if got.TenantId != "tenant-a" || got.Email != "alice@a.test" {
				t.Fatalf("contested row = %+v; tenant-b's upsert took over tenant-a's row", got)
			}
		})
	}
}
