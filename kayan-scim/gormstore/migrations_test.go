package gormstore

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	scim "github.com/getkayan/kayan/kayan-scim"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestMigrationsAreBundledForEveryDialect(t *testing.T) {
	for _, dialect := range []string{DialectPostgres, DialectMySQL, DialectSQLite} {
		t.Run(dialect, func(t *testing.T) {
			names, err := MigrationNames(dialect)
			if err != nil {
				t.Fatal(err)
			}
			ups, downs := map[string]bool{}, map[string]bool{}
			for _, name := range names {
				switch {
				case strings.HasSuffix(name, ".up.sql"):
					ups[strings.TrimSuffix(name, ".up.sql")] = true
				case strings.HasSuffix(name, ".down.sql"):
					downs[strings.TrimSuffix(name, ".down.sql")] = true
				default:
					t.Errorf("%s is neither an up nor a down migration", name)
				}
			}
			if len(ups) == 0 {
				t.Fatal("no migrations are bundled")
			}
			for version := range ups {
				if !downs[version] {
					t.Errorf("%s has no down migration", version)
				}
			}
		})
	}
	if _, err := Migrations("oracle"); err == nil {
		t.Error("an unbundled dialect was accepted")
	}
}

func TestRowLevelSecurityCoversEveryTable(t *testing.T) {
	files, err := RowLevelSecurityMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(RowLevelSecurityTables(), ","); got != "scim_groups" {
		t.Fatalf("RowLevelSecurityTables() = %s, want scim_groups", got)
	}
	body, err := fs.ReadFile(files, "0001_scim_row_level_security.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "FORCE ROW LEVEL SECURITY") {
		t.Error("the policy is not forced, so the table owner would bypass it")
	}
}

func migratedSQLite(t *testing.T, suffix string, db *gorm.DB) *gorm.DB {
	t.Helper()
	if db == nil {
		var err error
		if db, err = gorm.Open(sqlite.Open(":memory:"), &gorm.Config{}); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := Migrations(DialectSQLite)
	names, _ := MigrationNames(DialectSQLite)
	if suffix == ".down.sql" {
		for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
			names[i], names[j] = names[j], names[i]
		}
	}
	comments := regexp.MustCompile(`(?m)--.*$`)
	for _, name := range names {
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range strings.Split(comments.ReplaceAllString(string(body), ""), ";") {
			if statement = strings.TrimSpace(statement); statement != "" {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatalf("%s: %v\n%s", name, err, statement)
				}
			}
		}
	}
	return db
}

func TestSQLiteMigrationsApplyAndRollBack(t *testing.T) {
	db := migratedSQLite(t, ".up.sql", nil)
	if !db.Migrator().HasColumn("scim_groups", "tenant_id") {
		t.Fatal("scim_groups has no tenant_id")
	}
	migratedSQLite(t, ".down.sql", db)
	if db.Migrator().HasTable("scim_groups") {
		t.Fatal("scim_groups survived the down migration")
	}
}

// TestMigrationsMatchTheModels keeps the SQL and gormGroup in step, columns
// and indexes both. AutoMigrate never drops the old display-name index, so
// the index name matters: a mismatch leaves two.
func TestMigrationsMatchTheModels(t *testing.T) {
	fromSQL := migratedSQLite(t, ".up.sql", nil)
	fromModels, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := fromModels.AutoMigrate(&gormGroup{}); err != nil {
		t.Fatal(err)
	}
	set := func(db *gorm.DB, indexes bool) map[string]bool {
		out := map[string]bool{}
		if indexes {
			list, err := db.Migrator().GetIndexes("scim_groups")
			if err != nil {
				t.Fatal(err)
			}
			for _, idx := range list {
				if !strings.HasPrefix(idx.Name(), "sqlite_autoindex") {
					out[idx.Name()] = true
				}
			}
			return out
		}
		cols, err := db.Migrator().ColumnTypes("scim_groups")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cols {
			out[c.Name()] = true
		}
		return out
	}
	for _, indexes := range []bool{false, true} {
		a, b := set(fromSQL, indexes), set(fromModels, indexes)
		for name := range a {
			if !b[name] {
				t.Errorf("the migration creates %s but the model does not", name)
			}
		}
		for name := range b {
			if !a[name] {
				t.Errorf("the model declares %s but the migration does not create it", name)
			}
		}
	}
}

// TestStoreRunsOnTheMigratedSchema drives the group methods against the SQL
// schema, including the version counter's default.
func TestStoreRunsOnTheMigratedSchema(t *testing.T) {
	db := migratedSQLite(t, ".up.sql", nil)
	if err := db.AutoMigrate(&tenantUser{}); err != nil {
		t.Fatal(err)
	}
	repo := NewScimRepository(db, scim.NewMapper(func() any { return &tenantUser{} },
		scim.MapperConfig{FieldMappings: map[string]string{"userName": "Email"}, TenantField: "TenantID"}))
	exerciseStore(t, repo)
}

// exerciseStore is shared with the integration test.
func exerciseStore(t *testing.T, repo *ScimRepository) {
	t.Helper()
	group := &scim.Group{DisplayName: "Admins"}
	if err := repo.CreateScimGroup(scimTenantA, group); err != nil {
		t.Fatalf("CreateScimGroup: %v", err)
	}
	if err := repo.CreateScimGroup(scimTenantB, &scim.Group{DisplayName: "Admins"}); err != nil {
		t.Fatalf("the same display name in a second tenant: %v", err)
	}
	if err := repo.CreateScimGroup(scimTenantA, &scim.Group{DisplayName: "Admins"}); err == nil {
		t.Fatal("a duplicate display name within one tenant was accepted")
	}
	got, err := repo.GetScimGroup(scimTenantA, group.ID)
	if err != nil {
		t.Fatalf("GetScimGroup: %v", err)
	}
	group.DisplayName = "Owners"
	if err := repo.UpdateScimGroupIfMatch(scimTenantA, group, got.Meta.Version); err != nil {
		t.Fatalf("UpdateScimGroupIfMatch with the current version: %v", err)
	}
	if err := repo.UpdateScimGroupIfMatch(scimTenantA, group, got.Meta.Version); err != scim.ErrPreconditionFailed {
		t.Fatalf("a stale version: err = %v, want ErrPreconditionFailed", err)
	}
	groups, total, err := repo.ListScimGroupsSorted(scimTenantA, scim.ListOptions{StartIndex: 1, Count: 10, SortBy: "displayName"})
	if err != nil || total != 1 || len(groups) != 1 {
		t.Fatalf("ListScimGroupsSorted: %d of %d, err %v", len(groups), total, err)
	}

	if err := repo.CreateScimUser(scimTenantA, scimUser("u-1", "alice@a.test")); err != nil {
		t.Fatalf("CreateScimUser: %v", err)
	}
	users, total, err := repo.ListScimUsers(scimTenantA, `userName eq "alice@a.test"`, 1, 10)
	if err != nil || total != 1 || len(users) != 1 {
		t.Fatalf("ListScimUsers: %d of %d, err %v", len(users), total, err)
	}
	// ne and co narrow; on a database that misreads the column quoting they
	// silently match every row or none.
	for filter, want := range map[string]int{
		`userName ne "alice@a.test"`: 0,
		`userName co "lice@a"`:       1,
		`userName sw "bob"`:          0,
	} {
		if _, total, err := repo.ListScimUsers(scimTenantA, filter, 1, 10); err != nil || total != want {
			t.Fatalf("%s: %d users, err %v, want %d", filter, total, err, want)
		}
	}
	if users, total, err = repo.ListScimUsers(scimTenantB, "", 1, 10); err != nil || total != 0 || len(users) != 0 {
		t.Fatalf("tenant-b listed %d of %d users, err %v", len(users), total, err)
	}
	if err := repo.DeleteScimGroup(scimTenantA, group.ID); err != nil {
		t.Fatal(err)
	}
}
