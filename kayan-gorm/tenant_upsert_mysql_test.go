package gormstore

import (
	"context"
	"database/sql"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/getkayan/kayan/core/tenant"
	_ "github.com/glebarez/go-sqlite"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// TestMySQLUpsertAssignmentsAreConditional pins the SQL the MySQL guard
// renders. It runs without a MySQL server: the dialector builds the
// statement in dry-run mode. The behaviour against a real server is covered
// by TestMySQLUpsertRaceIntegration.
func TestMySQLUpsertAssignmentsAreConditional(t *testing.T) {
	// The connection is never used in dry-run mode; it only satisfies the
	// dialector, which otherwise dials.
	unused, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer unused.Close()
	db, err := gorm.Open(mysql.New(mysql.Config{Conn: unused, SkipInitializeWithVersion: true}),
		&gorm.Config{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := RegisterTenantIsolation(db, &scopedRecord{}); err != nil {
		t.Fatal(err)
	}
	ctx := tenant.WithTenantID(context.Background(), "tenant-b")

	for name, stmt := range map[string]*gorm.DB{
		"UpdateAll": db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).
			Create(&scopedRecord{ID: "x", Email: "e"}),
		"DoUpdates": db.WithContext(ctx).Clauses(clause.OnConflict{DoUpdates: clause.AssignmentColumns([]string{"email"})}).
			Create(&scopedRecord{ID: "x", Email: "e"}),
	} {
		t.Run(name, func(t *testing.T) {
			if stmt.Error != nil {
				t.Fatal(stmt.Error)
			}
			sql := stmt.Statement.SQL.String()
			want := "`email`=CASE WHEN `tenant_id` = ? THEN VALUES(`email`) ELSE `email` END"
			if !strings.Contains(sql, want) {
				t.Fatalf("SQL = %s\nwant an assignment like %s", sql, want)
			}
			if strings.Contains(sql, "`email`=VALUES(`email`)") {
				t.Fatalf("an unconditional assignment survived: %s", sql)
			}
		})
	}

	t.Run("a plain insert is untouched", func(t *testing.T) {
		stmt := db.WithContext(ctx).Create(&scopedRecord{ID: "y", Email: "e"})
		if strings.Contains(stmt.Statement.SQL.String(), "CASE WHEN") {
			t.Fatalf("SQL = %s", stmt.Statement.SQL.String())
		}
	})
}

// TestRowLevelSecurityMigrationCoversVerifiedTables keeps the policy
// migration and the list EnableRowLevelSecurity verifies in step. A table the
// migration covers but startup does not check is one whose dropped policy
// would go unnoticed; one startup checks but the migration omits makes
// EnableRowLevelSecurity fail on every correctly migrated database.
func TestRowLevelSecurityMigrationCoversVerifiedTables(t *testing.T) {
	files, err := RowLevelSecurityMigrations()
	if err != nil {
		t.Fatal(err)
	}
	want := append([]string(nil), rowLevelSecurityTables...)
	sort.Strings(want)
	quoted := regexp.MustCompile(`'([a-z_]+)'`)
	for _, name := range []string{"0001_tenant_row_level_security.up.sql", "0001_tenant_row_level_security.down.sql"} {
		body, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		array := string(body)[strings.Index(string(body), "ARRAY["):]
		array = array[:strings.Index(array, "]")]
		var got []string
		for _, m := range quoted.FindAllStringSubmatch(array, -1) {
			got = append(got, m[1])
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s covers %v, startup verifies %v", name, got, want)
		}
	}
}
