package redisstore

import (
	"context"
	"testing"

	"github.com/getkayan/kayan/core/session"
	"github.com/getkayan/kayan/core/tenant"
)

// TestRedisSSOSessionsAreTenantScoped: identity IDs are unique only within a
// tenant. Keyed by the identity alone, "user-1" signing in to tenant B joined
// tenant A's "user-1" SSO session -- B's applications joined A's session, and
// a logout in either tenant ended both.
func TestRedisSSOSessionsAreTenantScoped(t *testing.T) {
	store, closeStore := newTestSSOStore(t)
	defer closeStore()
	mgr := session.NewSSOManager(store)
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")
	ctxB := tenant.WithTenantID(context.Background(), "tenant-b")

	a, err := mgr.CreateSession(ctxA, "user-1", "app-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := mgr.CreateSession(ctxB, "user-1", "app-b")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == b.ID {
		t.Fatal("tenant-b's user-1 joined tenant-a's user-1 SSO session")
	}
	if _, err := mgr.GetSession(ctxB, a.ID); err == nil {
		t.Fatal("tenant-b read tenant-a's SSO session by ID")
	}
	if _, err := mgr.Logout(ctxB, b.ID); err != nil {
		t.Fatal(err)
	}
	got, err := mgr.GetSessionByIdentity(ctxA, "user-1")
	if err != nil || got.ID != a.ID || len(got.AppSessions) != 1 {
		t.Fatalf("tenant-a's session after tenant-b's logout: %+v, err %v", got, err)
	}
}

// TestTenantPrefixIsUnambiguous: a tenant ID containing the separator must not
// reach another tenant's keys.
func TestTenantPrefixIsUnambiguous(t *testing.T) {
	a := tenantPrefix(tenant.WithTenantID(context.Background(), "a:identity:x"), "p:") + "identity:y"
	b := tenantPrefix(tenant.WithTenantID(context.Background(), "a"), "p:") + "identity:x:identity:y"
	if a == b {
		t.Fatalf("two tenants share key %q", a)
	}
}
