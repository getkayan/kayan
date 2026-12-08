package flow

import (
	"context"
	"strconv"

	"github.com/getkayan/kayan/core/tenant"
)

// tenantKey confines a limiter or lockout key to the tenant in ctx.
//
// Identifiers are unique only within a tenant. Keyed by the identifier
// alone, failed sign-ins for alice@example.com in one tenant locked out
// alice@example.com in every other, and one tenant's traffic spent another's
// rate limit -- a denial of service any tenant could aim at any other.
//
// A context with no tenant keeps the bare key, so a single-tenant
// deployment's existing counters carry over. The tenant ID is length-prefixed
// so no tenant ID can spell another tenant's key.
func tenantKey(ctx context.Context, key string) string {
	id := tenant.IDFromContext(ctx)
	if id == "" {
		return key
	}
	return "tenant:" + strconv.Itoa(len(id)) + ":" + id + ":" + key
}
