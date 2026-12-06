package gormstore

import (
	"fmt"
	"time"

	"github.com/getkayan/kayan/core/rebac"
	"gorm.io/gorm/clause"
)

// gormRelationTuple stores relationship tuples in the database.
//
// It matches the relation_tuples table the bundled migrations create, indexes
// included, so AutoMigrateDev and the versioned schema agree. Every index
// leads with tenant_id: a tuple belongs to one tenant, and the same user and
// document IDs in another tenant name different people and documents.
type gormRelationTuple struct {
	ID              string    `gorm:"primaryKey"`
	TenantID_       string    `gorm:"column:tenant_id;not null;default:'';uniqueIndex:idx_relation_tuples_unique,priority:1;index:idx_relation_tuples_object,priority:1;index:idx_relation_tuples_subject,priority:1"`
	ObjectType      string    `gorm:"not null;uniqueIndex:idx_relation_tuples_unique,priority:2;index:idx_relation_tuples_object,priority:2"`
	ObjectID        string    `gorm:"not null;uniqueIndex:idx_relation_tuples_unique,priority:3;index:idx_relation_tuples_object,priority:3"`
	Relation        string    `gorm:"not null;uniqueIndex:idx_relation_tuples_unique,priority:4;index:idx_relation_tuples_object,priority:4;index:idx_relation_tuples_subject,priority:4"`
	SubjectType     string    `gorm:"not null;uniqueIndex:idx_relation_tuples_unique,priority:5;index:idx_relation_tuples_subject,priority:2"`
	SubjectID       string    `gorm:"not null;uniqueIndex:idx_relation_tuples_unique,priority:6;index:idx_relation_tuples_subject,priority:3"`
	SubjectRelation string    `gorm:"not null;default:'';uniqueIndex:idx_relation_tuples_unique,priority:7"`
	CreatedAt       time.Time `gorm:"autoCreateTime"`
}

// TableName returns the table name for GORM.
func (gormRelationTuple) TableName() string {
	return "relation_tuples"
}

func (t *gormRelationTuple) TenantID() string      { return t.TenantID_ }
func (t *gormRelationTuple) SetTenantID(id string) { t.TenantID_ = id }

// tupleUniqueColumns is the conflict target for writes: the unique index,
// which includes the tenant.
var tupleUniqueColumns = []clause.Column{
	{Name: "tenant_id"}, {Name: "object_type"}, {Name: "object_id"}, {Name: "relation"},
	{Name: "subject_type"}, {Name: "subject_id"}, {Name: "subject_relation"},
}

// toCoreRelationTuple converts a GORM model to the core domain type.
func toCoreRelationTuple(gt *gormRelationTuple) rebac.Tuple {
	return rebac.Tuple{
		Subject: rebac.SubjectRef{
			Object: rebac.ObjectRef{
				Type: gt.SubjectType,
				ID:   gt.SubjectID,
			},
			Relation: gt.SubjectRelation,
		},
		Relation: gt.Relation,
		Object: rebac.ObjectRef{
			Type: gt.ObjectType,
			ID:   gt.ObjectID,
		},
	}
}

// fromCoreRelationTuple converts a core domain type to a GORM model.
func fromCoreRelationTuple(t rebac.Tuple, id string) *gormRelationTuple {
	return &gormRelationTuple{
		ID:              id,
		SubjectType:     t.Subject.Object.Type,
		SubjectID:       t.Subject.Object.ID,
		SubjectRelation: t.Subject.Relation,
		Relation:        t.Relation,
		ObjectType:      t.Object.Type,
		ObjectID:        t.Object.ID,
	}
}

// generateTupleID derives a tuple's primary key from its tenant and content,
// so rewriting a tuple is idempotent and the same tuple in two tenants gets
// two rows. The tenant is length-prefixed so no tenant/tuple pair can produce
// another pair's ID.
func generateTupleID(tenantID string, t rebac.Tuple) string {
	if tenantID == "" {
		return t.String()
	}
	return fmt.Sprintf("%d:%s:%s", len(tenantID), tenantID, t.String())
}

// tupleMatch selects one tuple by its columns. Lookups go through the
// columns rather than the ID so the tenant predicate does the scoping.
func tupleMatch(t rebac.Tuple) map[string]any {
	return map[string]any{
		"object_type":      t.Object.Type,
		"object_id":        t.Object.ID,
		"relation":         t.Relation,
		"subject_type":     t.Subject.Object.Type,
		"subject_id":       t.Subject.Object.ID,
		"subject_relation": t.Subject.Relation,
	}
}
