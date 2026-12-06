package gormstore

import (
	"context"
	"errors"
	"testing"

	"github.com/getkayan/kayan/core/identity"
	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/gorm"
)

func migratedRepo(t *testing.T) (*gorm.DB, *Repository) {
	t.Helper()
	db := setupSQLiteDB(t)
	repo := NewRepository(db)
	if err := repo.AutoMigrateDev(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db, repo
}

// TestUndeclaredTenancyIsRefused covers the forgotten registration. Before,
// a multi-tenant deployment that never called RegisterTenantIsolation got
// no callbacks at all: every repository ran unscoped and nothing failed, so
// it looked exactly like isolation that works.
func TestUndeclaredTenancyIsRefused(t *testing.T) {
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")

	t.Run("create", func(t *testing.T) {
		_, repo := migratedRepo(t)
		err := repo.CreateIdentity(ctxA, &identity.Identity{ID: "id-a"})
		if !errors.Is(err, ErrTenantIsolationNotRegistered) {
			t.Fatalf("error = %v, want ErrTenantIsolationNotRegistered", err)
		}
	})

	t.Run("read", func(t *testing.T) {
		_, repo := migratedRepo(t)
		_, err := repo.GetIdentity(context.Background(), func() any { return &identity.Identity{} }, "id-a")
		if !errors.Is(err, ErrTenantIsolationNotRegistered) {
			t.Fatalf("error = %v, want ErrTenantIsolationNotRegistered", err)
		}
	})

	t.Run("table by name on the same database", func(t *testing.T) {
		db, _ := migratedRepo(t)
		var rows []map[string]any
		err := db.WithContext(ctxA).Table("identities").Find(&rows).Error
		if !errors.Is(err, ErrTenantIsolationNotRegistered) {
			t.Fatalf("error = %v, want ErrTenantIsolationNotRegistered", err)
		}
	})

	t.Run("a session derived before the constructor", func(t *testing.T) {
		db := setupSQLiteDB(t)
		derived := db.WithContext(ctxA)
		repo := NewRepository(db)
		if err := repo.AutoMigrateDev(); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		var rows []map[string]any
		err := derived.Table("identities").Find(&rows).Error
		if !errors.Is(err, ErrTenantIsolationNotRegistered) {
			t.Fatalf("error = %v, want ErrTenantIsolationNotRegistered", err)
		}
	})

	t.Run("system context is allowed", func(t *testing.T) {
		db, _ := migratedRepo(t)
		var rows []map[string]any
		if err := db.WithContext(tenant.WithSystemContext(context.Background())).
			Table("identities").Find(&rows).Error; err != nil {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("unscoped tables are unaffected", func(t *testing.T) {
		db, _ := migratedRepo(t)
		var rows []gormRelationTuple
		if err := db.Find(&rows).Error; err != nil {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestSingleTenantDeclaration(t *testing.T) {
	t.Run("repositories work without a tenant", func(t *testing.T) {
		db, repo := migratedRepo(t)
		declareSingleTenant(t, db)
		core := func() any { return &identity.Identity{} }
		if err := repo.CreateIdentity(context.Background(), &identity.Identity{ID: "id-1"}); err != nil {
			t.Fatalf("create: %v", err)
		}
		if _, err := repo.GetIdentity(context.Background(), core, "id-1"); err != nil {
			t.Fatalf("get: %v", err)
		}
	})

	// A database declared single-tenant that receives tenant-scoped
	// requests is misconfigured; serving them would put every tenant's rows
	// in one unpartitioned table.
	t.Run("a tenant in the context is refused", func(t *testing.T) {
		db, repo := migratedRepo(t)
		declareSingleTenant(t, db)
		err := repo.CreateIdentity(tenant.WithTenantID(context.Background(), "tenant-a"), &identity.Identity{ID: "id-1"})
		if !errors.Is(err, ErrTenantInSingleTenantDB) {
			t.Fatalf("error = %v, want ErrTenantInSingleTenantDB", err)
		}
	})
}

func TestTenancyDeclarationsDoNotConflict(t *testing.T) {
	t.Run("single then multi", func(t *testing.T) {
		db := setupSQLiteDB(t)
		if err := RegisterSingleTenant(db); err != nil {
			t.Fatal(err)
		}
		if err := RegisterTenantIsolation(db); !errors.Is(err, ErrTenancyConflict) {
			t.Fatalf("error = %v, want ErrTenancyConflict", err)
		}
	})

	t.Run("multi then single", func(t *testing.T) {
		db := setupSQLiteDB(t)
		if err := RegisterTenantIsolation(db); err != nil {
			t.Fatal(err)
		}
		if err := RegisterSingleTenant(db); !errors.Is(err, ErrTenancyConflict) {
			t.Fatalf("error = %v, want ErrTenancyConflict", err)
		}
	})

	t.Run("repeating a declaration is fine", func(t *testing.T) {
		db := setupSQLiteDB(t)
		for i := 0; i < 2; i++ {
			if err := RegisterTenantIsolation(db.Session(&gorm.Session{})); err != nil {
				t.Fatalf("declaration %d: %v", i+1, err)
			}
		}
	})
}

func TestNewStorageDeclaresTenancy(t *testing.T) {
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")
	core := func() any { return &identity.Identity{} }

	storage, err := NewStorage("sqlite", "file:newstorage?mode=memory&cache=shared", StorageOptions{Tenancy: MultiTenant})
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	repo := storage.(*Repository)
	if err := repo.CreateIdentity(ctxA, &identity.Identity{ID: "id-a"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err = repo.GetIdentity(tenant.WithTenantID(context.Background(), "tenant-b"), core, "id-a")
	if err == nil {
		t.Fatal("tenant-b read tenant-a's identity through NewStorage")
	}
}
