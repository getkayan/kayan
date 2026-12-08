package redisstore

import (
	"context"
	"strconv"

	"github.com/getkayan/kayan/core/tenant"
)

// tenantPrefix returns the key prefix for the tenant in ctx.
//
// A context with no tenant gets a partition of its own, which is where a
// single-tenant deployment lives. The tenant ID is length-prefixed, so a
// tenant whose ID contains the separator cannot construct a key that lands
// in another tenant's partition.
func tenantPrefix(ctx context.Context, prefix string) string {
	id := tenant.IDFromContext(ctx)
	return prefix + "t" + strconv.Itoa(len(id)) + ":" + id + ":"
}
