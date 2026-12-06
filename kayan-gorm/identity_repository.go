package gormstore

import (
	"context"
	"fmt"

	"github.com/getkayan/kayan/core/domain"
	"github.com/getkayan/kayan/core/identity"
	"gorm.io/gorm"
)

// IdentityRepository handles identity and credential persistence.
type IdentityRepository struct {
	db *gorm.DB
}

// NewIdentityRepository creates a new IdentityRepository.
func NewIdentityRepository(db *gorm.DB) *IdentityRepository {
	guard(db)
	return &IdentityRepository{db: db}
}

// The core identity.Identity has no tenant field, so it cannot implement
// tenant.Scoped and the isolation callbacks would pass it through unscoped:
// created with an empty tenant_id, read back by any tenant. Every method
// below therefore stores it through gormIdentity, which carries the tenant,
// and converts at the boundary. Caller-defined models are used as given.

func (r *IdentityRepository) CreateIdentity(ctx context.Context, ident any) error {
	if core, ok := ident.(*identity.Identity); ok {
		gi := fromCoreIdentity(core)
		if err := r.db.WithContext(ctx).Create(gi).Error; err != nil {
			return storageError("create identity", err)
		}
		core.CreatedAt, core.UpdatedAt = gi.CreatedAt, gi.UpdatedAt
		return nil
	}
	return storageError("create identity", r.db.WithContext(ctx).Create(ident).Error)
}

func (r *IdentityRepository) CreateCredential(ctx context.Context, cred any) error {
	// Convert to gormCredential if it's identity.Credential
	if c, ok := cred.(*identity.Credential); ok {
		gc := fromCoreCredential(c)
		return storageError("create credential", r.db.WithContext(ctx).Create(gc).Error)
	}
	return storageError("create credential", r.db.WithContext(ctx).Create(cred).Error)
}

func (r *IdentityRepository) GetIdentity(ctx context.Context, factory func() any, id any) (any, error) {
	ident := factory()
	if core, ok := ident.(*identity.Identity); ok {
		var gi gormIdentity
		if err := r.db.WithContext(ctx).First(&gi, "id = ?", id).Error; err != nil {
			return nil, storageError("get identity", err)
		}
		gi.copyInto(core)
		return core, nil
	}
	if err := r.db.WithContext(ctx).First(ident, "id = ?", id).Error; err != nil {
		return nil, storageError("get identity", err)
	}
	return ident, nil
}

func (r *IdentityRepository) FindIdentity(ctx context.Context, factory func() any, query map[string]any) (any, error) {
	ident := factory()
	if core, ok := ident.(*identity.Identity); ok {
		var gi gormIdentity
		if err := r.db.WithContext(ctx).Where(query).First(&gi).Error; err != nil {
			return nil, storageError("find identity", err)
		}
		gi.copyInto(core)
		return core, nil
	}
	if err := r.db.WithContext(ctx).Where(query).First(ident).Error; err != nil {
		return nil, storageError("find identity", err)
	}
	return ident, nil
}

func (r *IdentityRepository) ListIdentities(ctx context.Context, factory func() any, page, limit int) ([]any, error) {
	// Create a slice to hold results
	results := make([]any, 0)
	offset := (page - 1) * limit
	if offset < 0 {
		offset = 0
	}

	if _, ok := factory().(*identity.Identity); ok {
		var models []gormIdentity
		if err := r.db.WithContext(ctx).Offset(offset).Limit(limit).Find(&models).Error; err != nil {
			return nil, storageError("list identities", err)
		}
		for i := range models {
			core := factory().(*identity.Identity)
			models[i].copyInto(core)
			results = append(results, core)
		}
		return results, nil
	}

	// A caller-defined model is scanned row by row. The rows are read after
	// GORM's callbacks return, so under row-level security they must come
	// from a transaction the tenant was set in.
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		rows, err := tx.Model(factory()).Offset(offset).Limit(limit).Rows()
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			ident := factory()
			if err := tx.ScanRows(rows, ident); err != nil {
				return err
			}
			results = append(results, ident)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, storageError("list identities", err)
	}
	return results, nil
}

func (r *IdentityRepository) UpdateIdentity(ctx context.Context, ident any) error {
	// Convert to gormIdentity if it's identity.Identity
	if i, ok := ident.(*identity.Identity); ok {
		gi := fromCoreIdentity(i)
		return storageError("update identity", r.db.WithContext(ctx).Save(gi).Error)
	}
	// Fallback to generic save
	return storageError("update identity", r.db.WithContext(ctx).Save(ident).Error)
}

func (r *IdentityRepository) DeleteIdentity(ctx context.Context, factory func() any, id any) error {
	if _, ok := factory().(*identity.Identity); ok {
		return storageError("delete identity", r.db.WithContext(ctx).Delete(&gormIdentity{}, "id = ?", id).Error)
	}
	return storageError("delete identity", r.db.WithContext(ctx).Delete(factory(), "id = ?", id).Error)
}

func (r *IdentityRepository) GetCredentialByIdentifier(ctx context.Context, identifier string, method string) (*identity.Credential, error) {
	var cred gormCredential
	query := r.db.WithContext(ctx).Where("identifier = ?", identifier)
	if method != "" {
		query = query.Where("type = ?", method)
	}

	if err := query.First(&cred).Error; err != nil {
		return nil, storageError("get credential", err)
	}

	return toCoreCredential(&cred), nil
}

func (r *IdentityRepository) UpdateCredentialSecret(ctx context.Context, identityID, method, secret string) error {
	result := r.db.WithContext(ctx).Model(&gormCredential{}).
		Where("identity_id = ? AND type = ?", identityID, method).
		Update("secret", secret)
	if result.Error != nil {
		return storageError("update credential", result.Error)
	}
	if result.RowsAffected == 0 {
		return fmt.Errorf("gormstore: update credential: %w", domain.ErrNotFound)
	}
	return nil
}
