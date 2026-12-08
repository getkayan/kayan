//go:build integration

package gormstore

import (
	"io/fs"
	"os"
	"sort"
	"strings"
	"testing"

	scim "github.com/getkayan/kayan/kayan-scim"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestVersionedMigrationChainIntegration applies the bundled migrations to a
// real PostgreSQL or MySQL, runs every store method against them, and rolls
// them back. SQLite accepts types and defaults the other two refuse, so the
// unit tests cannot vouch for these files.
func TestVersionedMigrationChainIntegration(t *testing.T) {
	dialect, dsn := os.Getenv("KAYAN_TEST_DIALECT"), os.Getenv("DATABASE_URL")
	if dialect == "" || dsn == "" {
		t.Skip("KAYAN_TEST_DIALECT and DATABASE_URL are required")
	}
	var dialector gorm.Dialector
	switch dialect {
	case DialectPostgres:
		dialector = postgres.Open(dsn)
	case DialectMySQL:
		dialector = mysql.Open(dsn)
	default:
		t.Fatalf("unsupported integration dialect %q", dialect)
	}
	db, err := gorm.Open(dialector, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}

	files, err := Migrations(dialect)
	if err != nil {
		t.Fatal(err)
	}
	names, _ := MigrationNames(dialect)
	var up, down []string
	for _, name := range names {
		if strings.HasSuffix(name, ".up.sql") {
			up = append(up, name)
		} else {
			down = append(down, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(down)))
	apply := func(list []string) {
		t.Helper()
		for _, name := range list {
			body, err := fs.ReadFile(files, name)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Exec(string(body)).Error; err != nil {
				t.Fatalf("apply %s: %v", name, err)
			}
		}
	}

	apply(up)
	t.Cleanup(func() {
		apply(down)
		_ = db.Migrator().DropTable(&tenantUser{})
	})
	// Users are the deployment's own table; AutoMigrate stands in for its
	// migration.
	if err := db.AutoMigrate(&tenantUser{}); err != nil {
		t.Fatal(err)
	}
	exerciseStore(t, NewScimRepository(db, scim.NewMapper(func() any { return &tenantUser{} },
		scim.MapperConfig{FieldMappings: map[string]string{"userName": "Email"}, TenantField: "TenantID"})))
}
