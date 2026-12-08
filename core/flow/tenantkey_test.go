package flow

import (
	"context"
	"testing"
	"time"

	"github.com/getkayan/kayan/core/tenant"
)

// These are cross-tenant tests. Identifiers are unique only within a tenant,
// and lockout and rate limiting were keyed by the identifier alone, so any
// tenant could lock out or throttle the same username in every other tenant.

var (
	lockCtxA = tenant.WithTenantID(context.Background(), "tenant-a")
	lockCtxB = tenant.WithTenantID(context.Background(), "tenant-b")
)

func TestLockoutIsTenantScoped(t *testing.T) {
	strategy := NewLockoutStrategy(&mockAuthStrategy{shouldFail: true}, NewMemoryLockoutStore(), 3, time.Hour, time.Hour)
	for i := 0; i < 4; i++ {
		_, _ = strategy.Authenticate(lockCtxA, "alice@example.com", "wrong")
	}
	if _, err := strategy.Authenticate(lockCtxA, "alice@example.com", "wrong"); !isLockError(err) {
		t.Fatalf("tenant-a was not locked: %v", err)
	}

	ok := NewLockoutStrategy(&mockAuthStrategy{}, strategy.store, 3, time.Hour, time.Hour)
	if _, err := ok.Authenticate(lockCtxB, "alice@example.com", "right"); err != nil {
		t.Fatalf("tenant-b's alice was locked out by tenant-a's failures: %v", err)
	}
}

func TestRateLimitIsTenantScoped(t *testing.T) {
	limiter := NewMemoryRateLimiter()
	strategy := NewRateLimitStrategy(&mockAuthStrategy{}, limiter, RateLimitConfig{Limit: 2, Window: time.Hour})
	for i := 0; i < 2; i++ {
		if _, err := strategy.Authenticate(lockCtxA, "alice@example.com", "x"); err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if _, err := strategy.Authenticate(lockCtxA, "alice@example.com", "x"); err == nil {
		t.Fatal("tenant-a was not rate limited")
	}
	if _, err := strategy.Authenticate(lockCtxB, "alice@example.com", "x"); err != nil {
		t.Fatalf("tenant-b's alice was throttled by tenant-a's traffic: %v", err)
	}
}

// TestTenantKeyKeepsSingleTenantKeys: a deployment with no tenant keeps its
// existing counters across the upgrade.
func TestTenantKeyKeepsSingleTenantKeys(t *testing.T) {
	if got := tenantKey(context.Background(), "alice"); got != "alice" {
		t.Fatalf("tenantKey with no tenant = %q, want the bare key", got)
	}
	a := tenantKey(tenant.WithTenantID(context.Background(), "a:b"), "c")
	b := tenantKey(tenant.WithTenantID(context.Background(), "a"), "b:c")
	if a == b {
		t.Fatalf("two tenants share key %q", a)
	}
}

func isLockError(err error) bool {
	return err != nil && len(err.Error()) >= 17 && err.Error()[:17] == "account is locked"
}
