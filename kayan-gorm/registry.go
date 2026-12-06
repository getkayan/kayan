package gormstore

import (
	"fmt"
	"sync"

	"github.com/getkayan/kayan/core/domain"
	"gorm.io/gorm"
)

// DialectorOpener is an alias for a function that returns a gorm.Dialector for a given DSN.
type DialectorOpener = func(string) gorm.Dialector

var (
	registryMu sync.RWMutex
	providers  = make(map[string]any)
)

// Register adds a new storage provider to the registry.
// Provider can be a DialectorOpener (for GORM) or a custom factory function
// matching func(string, any) (domain.Storage, error).
func Register(name string, provider any) {
	registryMu.Lock()
	defer registryMu.Unlock()
	providers[name] = provider
}

// StorageOptions configures [NewStorage] for a GORM dialect. Pass it, or a
// pointer to it, as the extra argument.
type StorageOptions struct {
	// Gorm is the GORM configuration. Nil means the defaults.
	Gorm *gorm.Config

	// Tenancy declares how the database is shared: [SingleTenant] or
	// [MultiTenant]. Left zero, the repository refuses every statement on a
	// tenant-scoped table with [ErrTenantIsolationNotRegistered].
	Tenancy Tenancy

	// ScopedModels are caller-defined [tenant.Scoped] models, registered
	// with [RegisterTenantIsolation] when Tenancy is MultiTenant.
	ScopedModels []any
}

// NewStorage creates a new storage implementation based on the registered name.
//
// For a GORM dialect, extra is a [StorageOptions] -- which is how the
// database declares its tenancy -- or, for compatibility, a *gorm.Config.
func NewStorage(name string, dsn string, extra any, models ...any) (domain.Storage, error) {
	registryMu.RLock()
	provider, ok := providers[name]
	registryMu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("gorm: unknown storage provider %q", name)
	}

	// Case 1: Standard GORM DialectorOpener
	if opener, ok := provider.(DialectorOpener); ok {
		var opts StorageOptions
		switch e := extra.(type) {
		case StorageOptions:
			opts = e
		case *StorageOptions:
			if e != nil {
				opts = *e
			}
		case *gorm.Config:
			opts.Gorm = e
		}
		if opts.Gorm == nil {
			opts.Gorm = &gorm.Config{}
		}

		db, err := gorm.Open(opener(dsn), opts.Gorm)
		if err != nil {
			return nil, err
		}

		switch opts.Tenancy {
		case SingleTenant:
			err = RegisterSingleTenant(db)
		case MultiTenant:
			err = RegisterTenantIsolation(db, opts.ScopedModels...)
		}
		if err != nil {
			return nil, err
		}

		repo := NewRepository(db)
		if err := repo.AutoMigrate(models...); err != nil {
			return nil, err
		}

		return repo, nil
	}

	// Case 2: Custom Factory Function
	if factory, ok := provider.(func(string, any) (domain.Storage, error)); ok {
		return factory(dsn, extra)
	}

	return nil, fmt.Errorf("gorm: provider %q registered with incompatible type (expected DialectorOpener or generic factory)", name)
}
