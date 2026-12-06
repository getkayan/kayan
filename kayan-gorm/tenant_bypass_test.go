package gormstore

import (
	"context"
	"errors"
	"testing"

	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/gorm"
)

// TestQueryShapesCannotBypassIsolation covers statements that reach a scoped
// table without going through a scoped model. Each one used to run with no
// tenant predicate and return, count, or modify every tenant's rows while
// isolation reported nothing.
//
// Shapes the callbacks can rewrite must be scoped; shapes they cannot must be
// refused. Either way tenant-a must never see tenant-b's row.
func TestQueryShapesCannotBypassIsolation(t *testing.T) {
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")

	scoped := []struct {
		name string
		run  func(db *gorm.DB) (int64, error)
	}{
		{"Table with map destination", func(db *gorm.DB) (int64, error) {
			var rows []map[string]any
			err := db.WithContext(ctxA).Table("scoped_records").Find(&rows).Error
			return int64(len(rows)), err
		}},
		{"Table with alias", func(db *gorm.DB) (int64, error) {
			var rows []map[string]any
			err := db.WithContext(ctxA).Table("scoped_records AS s").Find(&rows).Error
			return int64(len(rows)), err
		}},
		{"Table with Count", func(db *gorm.DB) (int64, error) {
			var n int64
			err := db.WithContext(ctxA).Table("scoped_records").Count(&n).Error
			return n, err
		}},
		{"Table with Pluck", func(db *gorm.DB) (int64, error) {
			var emails []string
			err := db.WithContext(ctxA).Table("scoped_records").Pluck("email", &emails).Error
			return int64(len(emails)), err
		}},
		{"Table with Updates", func(db *gorm.DB) (int64, error) {
			res := db.WithContext(ctxA).Table("scoped_records").Where("1 = 1").Updates(map[string]any{"email": "x"})
			return res.RowsAffected, res.Error
		}},
	}
	for _, tc := range scoped {
		t.Run("scoped/"+tc.name, func(t *testing.T) {
			db := seedTenants(t)
			n, err := tc.run(db)
			if err != nil {
				t.Fatalf("error = %v; this shape can be scoped and must succeed", err)
			}
			if n != 2 {
				t.Fatalf("touched %d rows, want tenant-a's 2", n)
			}
		})
	}

	refused := []struct {
		name string
		run  func(db *gorm.DB) (int64, error)
	}{
		{"Raw scanned into a scoped model", func(db *gorm.DB) (int64, error) {
			var rows []scopedRecord
			err := db.WithContext(ctxA).Raw("SELECT * FROM scoped_records").Scan(&rows).Error
			return int64(len(rows)), err
		}},
		{"Raw scanned into maps", func(db *gorm.DB) (int64, error) {
			var rows []map[string]any
			err := db.WithContext(ctxA).Raw("SELECT * FROM scoped_records").Scan(&rows).Error
			return int64(len(rows)), err
		}},
		{"Raw with quoted, schema-qualified table", func(db *gorm.DB) (int64, error) {
			var rows []map[string]any
			err := db.WithContext(ctxA).Raw(`SELECT * FROM "main"."Scoped_Records"`).Scan(&rows).Error
			return int64(len(rows)), err
		}},
		{"Exec", func(db *gorm.DB) (int64, error) {
			res := db.WithContext(ctxA).Exec("UPDATE scoped_records SET email = 'x'")
			return res.RowsAffected, res.Error
		}},
		{"string join from an unscoped model", func(db *gorm.DB) (int64, error) {
			var rows []unscopedRecord
			err := db.WithContext(ctxA).
				Joins("JOIN scoped_records ON scoped_records.id = unscoped_records.id").
				Find(&rows).Error
			return int64(len(rows)), err
		}},
		{"string join from a scoped model", func(db *gorm.DB) (int64, error) {
			var rows []scopedRecord
			err := db.WithContext(ctxA).
				Joins("JOIN scoped_records other ON other.email = scoped_records.email").
				Find(&rows).Error
			return int64(len(rows)), err
		}},
		{"string subquery in WHERE", func(db *gorm.DB) (int64, error) {
			var rows []unscopedRecord
			err := db.WithContext(ctxA).
				Where("id IN (SELECT id FROM scoped_records)").
				Find(&rows).Error
			return int64(len(rows)), err
		}},
		{"gorm.DB subquery in WHERE", func(db *gorm.DB) (int64, error) {
			var rows []unscopedRecord
			sub := db.Model(&scopedRecord{}).Select("id")
			err := db.WithContext(ctxA).Where("id IN (?)", sub).Find(&rows).Error
			return int64(len(rows)), err
		}},
		{"subquery in SELECT", func(db *gorm.DB) (int64, error) {
			var rows []map[string]any
			err := db.WithContext(ctxA).Model(&unscopedRecord{}).
				Select("(SELECT count(*) FROM scoped_records) AS n").
				Find(&rows).Error
			return int64(len(rows)), err
		}},
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			db := seedTenants(t)
			if err := db.Create(&unscopedRecord{ID: "b1", Name: "shares an id with tenant-b's row"}).Error; err != nil {
				t.Fatalf("seed unscoped: %v", err)
			}
			n, err := tc.run(db)
			if !errors.Is(err, ErrUnscopableQuery) {
				t.Fatalf("error = %v (rows %d), want ErrUnscopableQuery", err, n)
			}
			// Refused means not run: tenant-b's row must be untouched.
			var b scopedRecord
			if err := db.WithContext(tenant.WithSystemContext(context.Background())).
				First(&b, "id = ?", "b1").Error; err != nil {
				t.Fatalf("read b1: %v", err)
			}
			if b.Email != "bob@b.test" {
				t.Fatalf("tenant-b's row was modified: %+v", b)
			}
		})
	}
}

// TestRefusedShapesRunUnderSystemContext proves the refusal has the
// documented way out, rather than making raw SQL unusable.
func TestRefusedShapesRunUnderSystemContext(t *testing.T) {
	db := seedTenants(t)
	ctx := tenant.WithSystemContext(context.Background())

	var rows []scopedRecord
	if err := db.WithContext(ctx).Raw("SELECT * FROM scoped_records WHERE tenant_id = ?", "tenant-a").Scan(&rows).Error; err != nil {
		t.Fatalf("Raw under system context: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
}

// TestHarmlessShapesAreNotRefused guards against the refusals spreading to
// statements that only look similar.
func TestHarmlessShapesAreNotRefused(t *testing.T) {
	db := seedTenants(t)
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")

	t.Run("qualified column on the scoped model", func(t *testing.T) {
		var rows []scopedRecord
		if err := db.WithContext(ctxA).Where("scoped_records.email LIKE ?", "%@a.test").Find(&rows).Error; err != nil {
			t.Fatalf("error = %v", err)
		}
		if len(rows) != 2 {
			t.Fatalf("got %d rows, want 2", len(rows))
		}
	})

	t.Run("raw SQL on an unscoped table", func(t *testing.T) {
		var rows []unscopedRecord
		if err := db.WithContext(ctxA).Raw("SELECT * FROM unscoped_records").Scan(&rows).Error; err != nil {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("a table whose name contains a scoped one", func(t *testing.T) {
		// "sso_sessions" must not match "sessions".
		if err := db.Exec("CREATE TABLE IF NOT EXISTS my_sessions_archive (id TEXT)").Error; err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := db.WithContext(ctxA).Exec("DELETE FROM my_sessions_archive").Error; err != nil {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("AutoMigrate after registration", func(t *testing.T) {
		if err := db.WithContext(ctxA).AutoMigrate(&scopedRecord{}, &gormIdentity{}); err != nil {
			t.Fatalf("AutoMigrate: %v", err)
		}
	})
}

// unscopedOverScoped maps a struct with no tenant to a scoped table: the
// BYOS mistake that reads every tenant's identities.
type unscopedOverScoped struct {
	ID    string `gorm:"primaryKey"`
	Email string
}

func (unscopedOverScoped) TableName() string { return "scoped_records" }

func TestUnscopedModelOverScopedTableIsRefused(t *testing.T) {
	db := seedTenants(t)
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")

	var rows []unscopedOverScoped
	err := db.WithContext(ctxA).Find(&rows).Error
	if !errors.Is(err, ErrUnscopedModel) {
		t.Fatalf("error = %v (rows %d), want ErrUnscopedModel", err, len(rows))
	}

	err = db.WithContext(ctxA).Create(&unscopedOverScoped{ID: "orphan"}).Error
	if !errors.Is(err, ErrUnscopedModel) {
		t.Fatalf("create error = %v, want ErrUnscopedModel", err)
	}
}

// TestSystemContextInsertNeedsTenant covers the unowned row. The callback
// does not stamp under a system context, and tenant_id defaults to ”, so
// NOT NULL never caught a missing tenant: the row landed owned by nobody.
func TestSystemContextInsertNeedsTenant(t *testing.T) {
	db := newTenantDB(t)
	ctx := tenant.WithSystemContext(context.Background())

	cases := map[string]any{
		"struct":          &scopedRecord{ID: "s1"},
		"slice":           &[]scopedRecord{{ID: "s2", TenantId: "tenant-a"}, {ID: "s3"}},
		"map via model":   map[string]any{"id": "s4"},
		"empty tenant id": &scopedRecord{ID: "s5", TenantId: ""},
	}
	for name, dest := range cases {
		t.Run(name, func(t *testing.T) {
			q := db.WithContext(ctx)
			if _, ok := dest.(map[string]any); ok {
				q = q.Model(&scopedRecord{})
			}
			if err := q.Create(dest).Error; !errors.Is(err, tenant.ErrNoTenant) {
				t.Fatalf("error = %v, want tenant.ErrNoTenant", err)
			}
		})
	}

	t.Run("explicit tenant is accepted", func(t *testing.T) {
		if err := db.WithContext(ctx).Create(&scopedRecord{ID: "s6", TenantId: "tenant-a"}).Error; err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := db.WithContext(ctx).Model(&scopedRecord{}).
			Create(map[string]any{"id": "s7", "tenant_id": "tenant-b"}).Error; err != nil {
			t.Fatalf("Create map: %v", err)
		}
	})
}
