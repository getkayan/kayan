package gormstore

import (
	"context"
	"testing"

	"github.com/getkayan/kayan/core/rebac"
	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/gorm"
)

var bobViewsDoc = rebac.Tuple{
	Subject:  rebac.SubjectRef{Object: rebac.ObjectRef{Type: "user", ID: "bob"}},
	Relation: "viewer",
	Object:   rebac.ObjectRef{Type: "document", ID: "doc-1"},
}

func countTuplesAsSystem(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	if err := db.WithContext(tenant.WithSystemContext(context.Background())).
		Model(&gormRelationTuple{}).Count(&n).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

// TestReBACTuplesAreTenantScoped is a cross-tenant authorization test.
//
// Relation tuples carried no tenant, and a tuple's ID was its text alone. A
// grant written in tenant A -- "bob is a viewer of doc-1" -- therefore
// answered TupleExists in tenant B, where the same user and document IDs name
// different people and different documents. And tenant B writing the same
// tuple hit the ID conflict and was silently dropped, so revoking it in A
// later revoked B's grant too.
func TestReBACTuplesAreTenantScoped(t *testing.T) {
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")
	ctxB := tenant.WithTenantID(context.Background(), "tenant-b")

	setup := func(t *testing.T) (*gorm.DB, *ReBACRepository) {
		t.Helper()
		db := setupSQLiteDB(t)
		repo := NewReBACRepository(db)
		if err := repo.AutoMigrate(); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		if err := RegisterTenantIsolation(db); err != nil {
			t.Fatalf("register isolation: %v", err)
		}
		if err := repo.WriteTuple(ctxA, bobViewsDoc); err != nil {
			t.Fatalf("write in tenant-a: %v", err)
		}
		return db, repo
	}

	t.Run("another tenant's grant does not exist here", func(t *testing.T) {
		_, repo := setup(t)
		ok, err := repo.TupleExists(ctxB, bobViewsDoc)
		if err != nil {
			t.Fatalf("TupleExists: %v", err)
		}
		if ok {
			t.Fatal("tenant-b sees tenant-a's grant: a cross-tenant authorization")
		}
	})

	t.Run("another tenant's grants are not listed", func(t *testing.T) {
		_, repo := setup(t)
		got, err := repo.ReadTuples(ctxB, rebac.TupleFilter{ObjectType: "document"})
		if err != nil {
			t.Fatalf("ReadTuples: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("tenant-b read %d of tenant-a's tuples", len(got))
		}
	})

	t.Run("the same tuple can be granted in both tenants", func(t *testing.T) {
		db, repo := setup(t)
		if err := repo.WriteTuple(ctxB, bobViewsDoc); err != nil {
			t.Fatalf("write in tenant-b: %v", err)
		}
		if n := countTuplesAsSystem(t, db); n != 2 {
			t.Fatalf("stored %d tuples, want one per tenant", n)
		}
		ok, err := repo.TupleExists(ctxB, bobViewsDoc)
		if err != nil || !ok {
			t.Fatalf("tenant-b's own grant: exists=%v err=%v", ok, err)
		}
	})

	t.Run("revoking in one tenant leaves the other's grant", func(t *testing.T) {
		_, repo := setup(t)
		if err := repo.WriteTuple(ctxB, bobViewsDoc); err != nil {
			t.Fatalf("write in tenant-b: %v", err)
		}
		if err := repo.DeleteTuple(ctxB, bobViewsDoc); err != nil {
			t.Fatalf("delete in tenant-b: %v", err)
		}
		ok, err := repo.TupleExists(ctxA, bobViewsDoc)
		if err != nil || !ok {
			t.Fatalf("tenant-a's grant after tenant-b revoked its own: exists=%v err=%v", ok, err)
		}
	})

	t.Run("filtered delete stays in its tenant", func(t *testing.T) {
		_, repo := setup(t)
		if err := repo.DeleteTuples(ctxB, rebac.TupleFilter{ObjectType: "document"}); err != nil {
			t.Fatalf("DeleteTuples: %v", err)
		}
		ok, err := repo.TupleExists(ctxA, bobViewsDoc)
		if err != nil || !ok {
			t.Fatalf("tenant-b's DeleteTuples removed tenant-a's grant: exists=%v err=%v", ok, err)
		}
	})

	t.Run("writing twice in one tenant is idempotent", func(t *testing.T) {
		db, repo := setup(t)
		if err := repo.WriteTuples(ctxA, []rebac.Tuple{bobViewsDoc, bobViewsDoc}); err != nil {
			t.Fatalf("rewrite: %v", err)
		}
		if n := countTuplesAsSystem(t, db); n != 1 {
			t.Fatalf("stored %d tuples, want 1", n)
		}
	})
}

// TestReBACRunsOnTheVersionedSchema covers the table-name mismatch: the
// model read and wrote rebac_relation_tuples, while every bundled migration
// creates relation_tuples. A deployment on the versioned migrations -- the
// documented production path -- had no ReBAC storage at all.
func TestReBACRunsOnTheVersionedSchema(t *testing.T) {
	db := declareSingleTenant(t, setupSQLiteDB(t))
	applyMigrations(t, db, ".up.sql")
	repo := NewReBACRepository(db)

	ctx := context.Background()
	if err := repo.WriteTuple(ctx, bobViewsDoc); err != nil {
		t.Fatalf("WriteTuple on the migrated schema: %v", err)
	}
	ok, err := repo.TupleExists(ctx, bobViewsDoc)
	if err != nil || !ok {
		t.Fatalf("TupleExists: exists=%v err=%v", ok, err)
	}
}
