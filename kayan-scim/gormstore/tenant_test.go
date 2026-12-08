package gormstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/getkayan/kayan/core/tenant"
	scim "github.com/getkayan/kayan/kayan-scim"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

// These are cross-tenant tests. Neither SCIM users nor SCIM groups carried a
// tenant, so in a multi-tenant deployment each tenant's provisioning
// connector read, renamed, and deleted every other tenant's directory -- and
// a connector syncing tenant B would happily delete tenant A's users as
// "not in the source of truth".

var (
	scimTenantA = tenant.WithTenantID(context.Background(), "tenant-a")
	scimTenantB = tenant.WithTenantID(context.Background(), "tenant-b")
)

// tenantUser is a caller-owned model that records its tenant.
type tenantUser struct {
	ID       string `gorm:"primaryKey"`
	Email    string
	TenantID string `gorm:"index"`
}

func (u *tenantUser) GetID() any  { return u.ID }
func (u *tenantUser) SetID(v any) { u.ID, _ = v.(string) }

func newTenantRepo(t *testing.T) *ScimRepository {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	pool, _ := db.DB()
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	if err := db.AutoMigrate(&tenantUser{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	repo := NewScimRepository(db, scim.NewMapper(
		func() any { return &tenantUser{} },
		scim.MapperConfig{
			FieldMappings: map[string]string{"userName": "Email"},
			TenantField:   "TenantID",
		},
	))
	if err := repo.AutoMigrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return repo
}

func scimUser(id, name string) *scim.User {
	u := scim.NewUser()
	u.ID = id
	u.UserName = name
	return u
}

func TestScimUsersAreTenantScoped(t *testing.T) {
	setup := func(t *testing.T) *ScimRepository {
		t.Helper()
		repo := newTenantRepo(t)
		if err := repo.CreateScimUser(scimTenantA, scimUser("u-1", "alice@a.test")); err != nil {
			t.Fatalf("create in tenant-a: %v", err)
		}
		return repo
	}
	aliceIntact := func(t *testing.T, repo *ScimRepository) {
		t.Helper()
		got, err := repo.GetScimUser(scimTenantA, "u-1")
		if err != nil {
			t.Fatalf("tenant-a's user is gone: %v", err)
		}
		if got.UserName != "alice@a.test" {
			t.Fatalf("tenant-a's user now reads %q", got.UserName)
		}
	}

	t.Run("the tenant is recorded", func(t *testing.T) {
		repo := setup(t)
		var row tenantUser
		if err := repo.db.First(&row, "id = ?", "u-1").Error; err != nil {
			t.Fatal(err)
		}
		if row.TenantID != "tenant-a" {
			t.Fatalf("stored tenant %q, want tenant-a", row.TenantID)
		}
	})

	t.Run("another tenant cannot read it", func(t *testing.T) {
		repo := setup(t)
		if got, err := repo.GetScimUser(scimTenantB, "u-1"); err == nil {
			t.Fatalf("tenant-b read tenant-a's user %q", got.UserName)
		}
		if got, err := repo.FindScimUserByUserName(scimTenantB, "alice@a.test"); err == nil {
			t.Fatalf("tenant-b found tenant-a's user %q by name", got.UserName)
		}
		users, total, err := repo.ListScimUsers(scimTenantB, "", 1, 10)
		if err != nil || total != 0 || len(users) != 0 {
			t.Fatalf("tenant-b listed %d of %d users (err %v), want none", len(users), total, err)
		}
		// The sorted listing is a separate query path; it was missed once.
		users, total, err = repo.ListScimUsersSorted(scimTenantB, scim.ListOptions{StartIndex: 1, Count: 10, SortBy: "userName"})
		if err != nil || total != 0 || len(users) != 0 {
			t.Fatalf("tenant-b listed %d of %d users sorted (err %v), want none", len(users), total, err)
		}
	})

	// Save fell back to an upsert on the primary key, so an update naming
	// another tenant's user ID rewrote that user and moved it across.
	t.Run("another tenant's update does not take it over", func(t *testing.T) {
		repo := setup(t)
		_ = repo.UpdateScimUser(scimTenantB, scimUser("u-1", "mallory@b.test"))
		aliceIntact(t, repo)
	})

	t.Run("another tenant cannot delete it", func(t *testing.T) {
		repo := setup(t)
		if err := repo.DeleteScimUser(scimTenantB, "u-1"); err != nil {
			t.Fatal(err)
		}
		aliceIntact(t, repo)
	})

	t.Run("the owning tenant can update it", func(t *testing.T) {
		repo := setup(t)
		if err := repo.UpdateScimUser(scimTenantA, scimUser("u-1", "alice@new.test")); err != nil {
			t.Fatal(err)
		}
		got, err := repo.GetScimUser(scimTenantA, "u-1")
		if err != nil || got.UserName != "alice@new.test" {
			t.Fatalf("got %+v, err %v", got, err)
		}
	})
}

// TestUnmappedTenantFieldIsRefused covers a deployment that serves tenants
// but never told the store where its users' tenant lives. Answering would
// mean answering from every tenant's directory.
func TestUnmappedTenantFieldIsRefused(t *testing.T) {
	repo := newTestRepo(t)
	calls := map[string]func() error{
		"create": func() error { return repo.CreateScimUser(scimTenantA, scimUser("u-1", "a@a.test")) },
		"get":    func() error { _, err := repo.GetScimUser(scimTenantA, "u-1"); return err },
		"find":   func() error { _, err := repo.FindScimUserByUserName(scimTenantA, "a@a.test"); return err },
		"list":   func() error { _, _, err := repo.ListScimUsers(scimTenantA, "", 1, 10); return err },
		"sorted": func() error {
			_, _, err := repo.ListScimUsersSorted(scimTenantA, scim.ListOptions{StartIndex: 1, Count: 10, SortBy: "userName"})
			return err
		},
		"update": func() error { return repo.UpdateScimUser(scimTenantA, scimUser("u-1", "a@a.test")) },
		"delete": func() error { return repo.DeleteScimUser(scimTenantA, "u-1") },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrTenantFieldUnmapped) {
				t.Fatalf("error = %v, want ErrTenantFieldUnmapped", err)
			}
		})
	}

	t.Run("a context with no tenant still works", func(t *testing.T) {
		if err := repo.CreateScimUser(context.Background(), scimUser("u-2", "b@b.test")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestScimGroupsAreTenantScoped(t *testing.T) {
	setup := func(t *testing.T) *ScimRepository {
		t.Helper()
		repo := newTenantRepo(t)
		if err := repo.CreateScimGroup(scimTenantA, &scim.Group{Resource: scim.Resource{ID: "g-1"}, DisplayName: "Admins"}); err != nil {
			t.Fatalf("create in tenant-a: %v", err)
		}
		return repo
	}
	adminsIntact := func(t *testing.T, repo *ScimRepository) {
		t.Helper()
		got, err := repo.GetScimGroup(scimTenantA, "g-1")
		if err != nil {
			t.Fatalf("tenant-a's group is gone: %v", err)
		}
		if got.DisplayName != "Admins" {
			t.Fatalf("tenant-a's group is now %q", got.DisplayName)
		}
	}

	t.Run("another tenant cannot read it", func(t *testing.T) {
		repo := setup(t)
		if _, err := repo.GetScimGroup(scimTenantB, "g-1"); !errors.Is(err, scim.ErrNotFound) {
			t.Fatalf("error = %v, want scim.ErrNotFound", err)
		}
		groups, total, err := repo.ListScimGroups(scimTenantB, "", 1, 10)
		if err != nil || total != 0 || len(groups) != 0 {
			t.Fatalf("tenant-b listed %d of %d groups (err %v), want none", len(groups), total, err)
		}
		groups, total, err = repo.ListScimGroupsSorted(scimTenantB, scim.ListOptions{StartIndex: 1, Count: 10, SortBy: "displayName"})
		if err != nil || total != 0 || len(groups) != 0 {
			t.Fatalf("tenant-b listed %d of %d groups sorted (err %v), want none", len(groups), total, err)
		}
	})

	t.Run("another tenant can use the same display name", func(t *testing.T) {
		repo := setup(t)
		if err := repo.CreateScimGroup(scimTenantB, &scim.Group{DisplayName: "Admins"}); err != nil {
			t.Fatalf("tenant-b creating its own Admins: %v", err)
		}
	})

	t.Run("another tenant cannot rename or delete it", func(t *testing.T) {
		repo := setup(t)
		if err := repo.UpdateScimGroup(scimTenantB, &scim.Group{Resource: scim.Resource{ID: "g-1"}, DisplayName: "Owned"}); !errors.Is(err, scim.ErrNotFound) {
			t.Fatalf("update error = %v, want scim.ErrNotFound", err)
		}
		if err := repo.UpdateScimGroupIfMatch(scimTenantB, &scim.Group{Resource: scim.Resource{ID: "g-1"}, DisplayName: "Owned"}, "*"); !errors.Is(err, scim.ErrPreconditionFailed) {
			t.Fatalf("conditional update error = %v, want scim.ErrPreconditionFailed", err)
		}
		if err := repo.DeleteScimGroupIfMatch(scimTenantB, "g-1", "*"); !errors.Is(err, scim.ErrPreconditionFailed) {
			t.Fatalf("conditional delete error = %v, want scim.ErrPreconditionFailed", err)
		}
		if err := repo.DeleteScimGroup(scimTenantB, "g-1"); err != nil {
			t.Fatal(err)
		}
		adminsIntact(t, repo)
	})
}
