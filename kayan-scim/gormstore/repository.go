// Package gormstore persists SCIM resources with GORM.
//
// It is one implementation of [scim.ScimStorage]. Any other backend — Mongo,
// a filesystem, a bespoke service — satisfies the same interface and drops in
// without changes elsewhere.
package gormstore

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/getkayan/kayan/core/tenant"
	scim "github.com/getkayan/kayan/kayan-scim"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

// ErrTenantFieldUnmapped reports a user operation that carries a tenant
// against a user model with no [scim.MapperConfig.TenantField]. Serving it
// would answer from, and write into, every tenant's directory at once.
var ErrTenantFieldUnmapped = errors.New("scim gormstore: request has a tenant but MapperConfig.TenantField is not set")

// Tenancy
//
// Groups are this package's own model and always carry a tenant. Users carry
// one when the deployment maps TenantField. Either way a row records the
// tenant in the context that wrote it and every statement is confined to the
// tenant in the context that runs it. A context with no tenant is a partition
// of its own -- where a single-tenant deployment runs -- and shares no rows
// with any tenant. tenant.WithSystemContext spans tenants.

// scopeGroups confines a group statement to the caller's tenant.
func scopeGroups(ctx context.Context, db *gorm.DB) *gorm.DB {
	db = db.WithContext(ctx)
	if tenant.IsSystemContext(ctx) {
		return db
	}
	return db.Where("tenant_id = ?", tenant.IDFromContext(ctx))
}

// scopeUsers confines a user statement to the caller's tenant, or refuses it
// when the model has no tenant to confine by.
func (r *ScimRepository) scopeUsers(ctx context.Context) (*gorm.DB, error) {
	return r.scopeUsersOn(ctx, r.db.WithContext(ctx))
}

func (r *ScimRepository) scopeUsersOn(ctx context.Context, db *gorm.DB) (*gorm.DB, error) {
	column, _, err := r.userTenantField()
	if err != nil {
		return nil, err
	}
	if column == "" {
		if !tenant.IsSystemContext(ctx) && tenant.IDFromContext(ctx) != "" {
			return nil, ErrTenantFieldUnmapped
		}
		return db, nil
	}
	if tenant.IsSystemContext(ctx) {
		return db, nil
	}
	return db.Where(clause.Eq{Column: clause.Column{Name: column}, Value: tenant.IDFromContext(ctx)}), nil
}

// stampUser writes the caller's tenant into model's tenant field, when the
// deployment mapped one.
func (r *ScimRepository) stampUser(ctx context.Context, model any) error {
	column, field, err := r.userTenantField()
	if err != nil || column == "" {
		return err
	}
	return field.Set(ctx, reflect.ValueOf(model), tenant.IDFromContext(ctx))
}

// userTenantField resolves TenantField through GORM's own naming, so the
// column matches what AutoMigrate created.
func (r *ScimRepository) userTenantField() (string, *schema.Field, error) {
	name := r.mapper.Config().TenantField
	if name == "" {
		return "", nil, nil
	}
	stmt := &gorm.Statement{DB: r.db}
	if err := stmt.Parse(r.mapper.ToModelPlaceholder()); err != nil {
		return "", nil, fmt.Errorf("scim gormstore: parse user model: %w", err)
	}
	field := stmt.Schema.LookUpField(name)
	if field == nil || field.DBName == "" {
		return "", nil, fmt.Errorf("scim gormstore: TenantField %q is not a column of the user model", name)
	}
	return field.DBName, field, nil
}

type ScimRepository struct {
	db     *gorm.DB
	mapper *scim.Mapper
}

func NewScimRepository(db *gorm.DB, mapper *scim.Mapper) *ScimRepository {
	return &ScimRepository{
		db:     db,
		mapper: mapper,
	}
}

func (r *ScimRepository) CreateScimUser(ctx context.Context, user *scim.User) error {
	model, err := r.mapper.ToModel(user)
	if err != nil {
		return err
	}
	if _, err := r.scopeUsers(ctx); err != nil {
		return err
	}
	if err := r.stampUser(ctx, model); err != nil {
		return err
	}
	if err := r.db.WithContext(ctx).Create(model).Error; err != nil {
		return err
	}
	// Map back to update ID and other fields
	updated, err := r.mapper.FromModel(model)
	if err != nil {
		return err
	}
	*user = *updated
	return nil
}

func (r *ScimRepository) GetScimUser(ctx context.Context, id string) (*scim.User, error) {
	model, err := r.getIdentityModel(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.mapper.FromModel(model)
}

func (r *ScimRepository) FindScimUserByUserName(ctx context.Context, userName string) (*scim.User, error) {
	// Look up which struct field userName maps to
	structField, ok := r.mapper.Config().FieldMappings["userName"]
	if !ok {
		return nil, scim.NewError("500", "internal", "userName mapping missing")
	}

	db, err := r.scopeUsers(ctx)
	if err != nil {
		return nil, err
	}
	model := r.mapper.ToModelPlaceholder()
	if err := db.Where(fmt.Sprintf("%s = ?", structField), userName).First(model).Error; err != nil {
		return nil, scim.ErrNotFound
	}
	return r.mapper.FromModel(model)
}

// UpdateScimUser writes every mapped field of an existing user.
//
// It is an UPDATE confined to the caller's tenant, not Save. Save falls back
// to an upsert on the primary key when the UPDATE matches nothing, so a write
// naming another tenant's user ID replaced that user and moved it into the
// caller's tenant. The manager reads the user first, so an ID outside the
// tenant never gets this far through it.
func (r *ScimRepository) UpdateScimUser(ctx context.Context, user *scim.User) error {
	db, err := r.scopeUsers(ctx)
	if err != nil {
		return err
	}
	model, err := r.mapper.ToModel(user)
	if err != nil {
		return err
	}
	if err := r.stampUser(ctx, model); err != nil {
		return err
	}
	return db.Model(model).Where("id = ?", user.ID).Select("*").Updates(model).Error
}

func (r *ScimRepository) DeleteScimUser(ctx context.Context, id string) error {
	db, err := r.scopeUsers(ctx)
	if err != nil {
		return err
	}
	model := r.mapper.ToModelPlaceholder() // Should yield an empty model
	return db.Delete(model, "id = ?", id).Error
}

func (r *ScimRepository) ListScimUsers(ctx context.Context, filter string, startIndex, count int) (users []*scim.User, total int, err error) {
	err = r.readUsers(ctx, func(db *gorm.DB) error {
		users, total, err = r.listUsers(db, filter, startIndex, count)
		return err
	})
	return users, total, err
}

// readUsers runs a user listing inside one transaction.
//
// The listings read through Rows, and under kayan-gorm's row-level security
// the tenant is set per transaction: Rows outside one is refused, because the
// rows are read after the statement's own transaction would have to end.
// The count and the page also come from one snapshot this way.
func (r *ScimRepository) readUsers(ctx context.Context, fn func(db *gorm.DB) error) error {
	if _, err := r.scopeUsers(ctx); err != nil {
		return err
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		db, err := r.scopeUsersOn(ctx, tx)
		if err != nil {
			return err
		}
		return fn(db)
	})
}

func (r *ScimRepository) listUsers(db *gorm.DB, filter string, startIndex, count int) ([]*scim.User, int, error) {
	m := r.mapper.ToModelPlaceholder()
	query := db.Model(m)
	if filter != "" {
		expr, err := scim.ParseFilter(filter)
		if err != nil {
			return nil, 0, err
		}
		query, err = applyFilter(query, expr, r.columnForPath)
		if err != nil {
			return nil, 0, err
		}
	}

	// Count before paging, so the caller learns how many resources match
	// rather than how many are on this page.
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	// OFFSET and LIMIT without ORDER BY sample an unordered set. SQL
	// guarantees no order without one, and in practice the order shifts as
	// rows are inserted, updated, or the planner picks a different index. A
	// connector paging a directory then sees some users twice and never sees
	// others -- and has no way to detect it, because each page looks well
	// formed. Ordering by the primary key makes the window stable.
	rows, err := query.Order("id").Offset(startIndex - 1).Limit(count).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	users := make([]*scim.User, 0)
	for rows.Next() {
		inst := r.mapper.ToModelPlaceholder()
		if err := r.db.ScanRows(rows, inst); err != nil {
			return nil, 0, fmt.Errorf("scim gormstore: scan resource: %w", err)
		}
		u, err := r.mapper.FromModel(inst)
		if err == nil && u != nil {
			users = append(users, u)
		}
	}

	return users, int(total), nil
}

// Group implementations (Basic GORM implementations)

func (r *ScimRepository) CreateScimGroup(ctx context.Context, group *scim.Group) error {
	// A group created without an ID needs one assigned. Without this, every
	// such group shares the empty primary key and the second insert fails on
	// a constraint the caller cannot see.
	if group.ID == "" {
		group.ID = uuid.NewString()
	}

	g := &gormGroup{
		ID:          group.ID,
		TenantID:    tenant.IDFromContext(ctx),
		DisplayName: group.DisplayName,
		Version:     1,
	}
	return r.db.WithContext(ctx).Create(g).Error
}

func (r *ScimRepository) GetScimGroup(ctx context.Context, id string) (*scim.Group, error) {
	var g gormGroup
	if err := scopeGroups(ctx, r.db).First(&g, "id = ?", id).Error; err != nil {
		return nil, scim.ErrNotFound
	}
	res := &scim.Group{
		DisplayName: g.DisplayName,
	}
	res.ID = g.ID
	scim.ApplyGroupMeta(res, r.mapper.Config().ResourceBaseURL, g.CreatedAt, g.UpdatedAt, g.Version)
	return res, nil
}

func (r *ScimRepository) UpdateScimGroup(ctx context.Context, group *scim.Group) error {
	// The version advances on an unconditional write too. A client that read
	// the group, then had it changed underneath by this path, must not find
	// its stale ETag still matching.
	result := scopeGroups(ctx, r.db).Model(&gormGroup{}).Where("id = ?", group.ID).
		Updates(map[string]any{
			"display_name": group.DisplayName,
			"version":      gorm.Expr("version + 1"),
		})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return scim.ErrNotFound
	}
	return nil
}

func (r *ScimRepository) DeleteScimGroup(ctx context.Context, id string) error {
	return scopeGroups(ctx, r.db).Delete(&gormGroup{}, "id = ?", id).Error
}

func (r *ScimRepository) ListScimGroups(ctx context.Context, filter string, startIndex, count int) ([]*scim.Group, int, error) {
	query := scopeGroups(ctx, r.db).Model(&gormGroup{})
	if filter != "" {
		expr, err := scim.ParseFilter(filter)
		if err != nil {
			return nil, 0, err
		}
		query, err = applyFilter(query, expr, groupColumnForPath)
		if err != nil {
			return nil, 0, err
		}
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	// Ordered for the same reason as ListScimUsers: an unordered OFFSET is
	// not a page, it is a sample.
	var groups []gormGroup
	if err := query.Order("id").Offset(startIndex - 1).Limit(count).Find(&groups).Error; err != nil {
		return nil, 0, err
	}

	res := make([]*scim.Group, len(groups))
	for i, g := range groups {
		group := &scim.Group{
			DisplayName: g.DisplayName,
		}
		group.ID = g.ID
		scim.ApplyGroupMeta(group, r.mapper.Config().ResourceBaseURL, g.CreatedAt, g.UpdatedAt, g.Version)
		res[i] = group
	}
	return res, int(total), nil
}

func (r *ScimRepository) getIdentityModel(ctx context.Context, id string) (any, error) {
	db, err := r.scopeUsers(ctx)
	if err != nil {
		return nil, err
	}
	model := r.mapper.ToModelPlaceholder()
	if err := db.First(model, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return model, nil
}

// gormGroup is the persisted form of a SCIM group.
type gormGroup struct {
	ID string `gorm:"primaryKey"`
	// TenantID owns the group. Display names are unique per tenant, so one
	// tenant naming a group "Admins" neither blocks nor reveals another's.
	TenantID    string `gorm:"uniqueIndex:idx_scim_groups_tenant_display_name,priority:1"`
	DisplayName string `gorm:"uniqueIndex:idx_scim_groups_tenant_display_name,priority:2"`
	// CreatedAt and UpdatedAt back meta.created and meta.lastModified. GORM
	// maintains both by name. A provisioning connector compares lastModified
	// to decide what changed since its last sync, so without them every cycle
	// either re-reads everything or concludes nothing moved.
	CreatedAt time.Time
	UpdatedAt time.Time
	// Version is the optimistic-concurrency counter behind meta.version. It is
	// incremented inside the same UPDATE that checks it, so two overlapping
	// membership edits cannot both succeed against the same starting state.
	Version uint64 `gorm:"not null;default:1"`
}

func (gormGroup) TableName() string { return "scim_groups" }

// AutoMigrate creates the tables this repository needs.
//
// For development only. Production deployments should run versioned
// migrations; see the module README.
func (r *ScimRepository) AutoMigrate() error {
	return r.db.AutoMigrate(&gormGroup{})
}

// columnForPath resolves a SCIM attribute path to a database column on the
// caller's user model.
//
// The mapping is the one supplied at construction, so an attribute the
// deployment did not map is refused rather than guessed at. That also keeps a
// filter from reaching a column the deployment never meant to expose.
func (r *ScimRepository) columnForPath(path scim.Path) (string, error) {
	attribute := path.Attribute
	if path.SubAttribute != "" {
		attribute += "." + path.SubAttribute
	}

	for scimPath, field := range r.mapper.Config().FieldMappings {
		if strings.EqualFold(scimPath, attribute) {
			return toColumnName(field), nil
		}
	}

	return "", scim.NewError("400", "invalidFilter",
		fmt.Sprintf("attribute %q is not filterable in this deployment", attribute))
}

// groupColumnForPath resolves a path against the group model.
func groupColumnForPath(path scim.Path) (string, error) {
	if path.SubAttribute != "" {
		return "", scim.NewError("400", "invalidFilter", "group filters do not support sub-attributes")
	}

	switch strings.ToLower(path.Attribute) {
	case "id":
		return "id", nil
	case "displayname":
		return "display_name", nil
	default:
		return "", scim.NewError("400", "invalidFilter",
			fmt.Sprintf("attribute %q is not filterable on groups", path.Attribute))
	}
}

// toColumnName converts a Go field name to GORM's default snake_case column.
func toColumnName(field string) string {
	var b strings.Builder
	for i, r := range field {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r + 32)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
