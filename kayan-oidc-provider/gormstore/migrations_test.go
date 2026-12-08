package gormstore

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getkayan/kayan/kayan-oidc-provider/oauth2"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

var oauthTables = []string{
	"oauth2_clients", "oauth2_auth_codes", "oauth2_refresh_tokens", "oauth2_device_authorizations",
}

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

// TestRowLevelSecurityCoversEveryTable keeps the policy migration, its down,
// and the list handed to EnableRowLevelSecurity in step. A table missing from
// the list is a table startup never checks.
func TestRowLevelSecurityCoversEveryTable(t *testing.T) {
	files, err := RowLevelSecurityMigrations()
	if err != nil {
		t.Fatal(err)
	}
	listed := strings.Join(RowLevelSecurityTables(), ",")
	if listed != strings.Join(oauthTables, ",") {
		t.Fatalf("RowLevelSecurityTables() = %s, want every OAuth table", listed)
	}
	for _, name := range []string{"0001_oauth2_row_level_security.up.sql", "0001_oauth2_row_level_security.down.sql"} {
		body, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range oauthTables {
			if !strings.Contains(string(body), "'"+table+"'") {
				t.Errorf("%s does not cover %s", name, table)
			}
		}
	}
}

func migratedSQLite(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	applySQLite(t, db, ".up.sql")
	return db
}

func applySQLite(t *testing.T, db *gorm.DB, suffix string) {
	t.Helper()
	files, _ := Migrations(DialectSQLite)
	names, _ := MigrationNames(DialectSQLite)
	if suffix == ".down.sql" {
		for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
			names[i], names[j] = names[j], names[i]
		}
	}
	for _, name := range names {
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range strings.Split(stripSQLComments(string(body)), ";") {
			if statement = strings.TrimSpace(statement); statement != "" {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatalf("%s: %v\n%s", name, err, statement)
				}
			}
		}
	}
}

func stripSQLComments(sql string) string {
	return regexp.MustCompile(`(?m)--.*$`).ReplaceAllString(sql, "")
}

func TestSQLiteMigrationsApplyAndRollBack(t *testing.T) {
	db := migratedSQLite(t)
	for _, table := range oauthTables {
		if !db.Migrator().HasColumn(table, "tenant_id") {
			t.Errorf("%s has no tenant_id: the store cannot confine it", table)
		}
	}
	applySQLite(t, db, ".down.sql")
	for _, table := range oauthTables {
		if db.Migrator().HasTable(table) {
			t.Errorf("%s survived the down migration", table)
		}
	}
}

// TestMigrationsMatchTheModels: AutoMigrate builds the schema from the
// models, production from the SQL. A column one has and the other lacks is
// silently dropped on every write -- how AuthCode.Nonce went missing once.
func TestMigrationsMatchTheModels(t *testing.T) {
	fromSQL := migratedSQLite(t)
	fromModels := setupRepo(t).db
	for _, table := range oauthTables {
		t.Run(table, func(t *testing.T) {
			sqlCols, modelCols := columns(t, fromSQL, table), columns(t, fromModels, table)
			for c := range modelCols {
				if !sqlCols[c] {
					t.Errorf("the model maps %s.%s but the migration does not create it", table, c)
				}
			}
			for c := range sqlCols {
				if !modelCols[c] {
					t.Errorf("the migration creates %s.%s but no model maps it", table, c)
				}
			}
			sqlIdx, modelIdx := indexes(t, fromSQL, table), indexes(t, fromModels, table)
			for name := range modelIdx {
				if !sqlIdx[name] {
					t.Errorf("the model declares index %s but the migration does not create it", name)
				}
			}
		})
	}
}

func columns(t *testing.T, db *gorm.DB, table string) map[string]bool {
	t.Helper()
	types, err := db.Migrator().ColumnTypes(table)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, c := range types {
		out[c.Name()] = true
	}
	return out
}

func indexes(t *testing.T, db *gorm.DB, table string) map[string]bool {
	t.Helper()
	list, err := db.Migrator().GetIndexes(table)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, idx := range list {
		if !strings.HasPrefix(idx.Name(), "sqlite_autoindex") {
			out[idx.Name()] = true
		}
	}
	return out
}

// TestStoreRunsOnTheMigratedSchema drives every store method against the SQL
// schema rather than the AutoMigrate one.
func TestStoreRunsOnTheMigratedSchema(t *testing.T) {
	repo := NewOAuth2Repository(migratedSQLite(t))
	exerciseStore(t, repo)
}

// exerciseStore is shared with the integration test, which runs it against
// PostgreSQL and MySQL.
func exerciseStore(t *testing.T, repo *OAuth2Repository) {
	t.Helper()
	ctx := ctxTenantA
	now := time.Now().UTC().Truncate(time.Second)

	if err := repo.CreateClient(ctx, &oauth2.Client{ID: "web", RedirectURIs: []string{"https://a.test/cb"}, JWKS: []byte(`{"keys":[]}`)}); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if err := repo.CreateClient(ctxTenantB, &oauth2.Client{ID: "web"}); err != nil {
		t.Fatalf("CreateClient in a second tenant: %v", err)
	}
	if c, err := repo.GetClient(ctx, "web"); err != nil || c.RedirectURIs[0] != "https://a.test/cb" {
		t.Fatalf("GetClient: %+v %v", c, err)
	}

	maxAge := 60
	if err := repo.SaveAuthCode(ctx, &oauth2.AuthCode{Code: "c1", ClientID: "web", IdentityID: "alice",
		AuthTime: now, MaxAgeSeconds: &maxAge, AMR: []string{"pwd"}, ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	if c, err := repo.GetAuthCode(ctx, "c1"); err != nil || *c.MaxAgeSeconds != 60 || !c.AuthTime.Equal(now) {
		t.Fatalf("GetAuthCode: %+v %v", c, err)
	}
	if _, err := repo.GetAuthCode(ctxTenantB, "c1"); err == nil {
		t.Fatal("tenant-b read tenant-a's code")
	}
	if err := repo.DeleteAuthCode(ctx, "c1"); err != nil {
		t.Fatal(err)
	}

	if err := repo.SaveRefreshToken(ctx, &oauth2.RefreshToken{Token: "r1", ClientID: "web", IdentityID: "alice",
		FamilyID: "f1", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	if err := repo.MarkRefreshTokenUsed(ctx, "r1", now); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkRefreshTokenUsed(ctx, "r1", now); err == nil {
		t.Fatal("a token was marked used twice")
	}
	if err := repo.RevokeFamily(ctx, "f1"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.DeleteExpiredRefreshTokens(ctx, now); err != nil {
		t.Fatal(err)
	}

	device := pendingDevice("d1", "CCCCCCCC")
	device.TenantID = "tenant-a"
	device.ExpiresAt = now.Add(10 * time.Minute)
	if err := repo.SaveDeviceAuthorization(ctx, device, now); err != nil {
		t.Fatalf("SaveDeviceAuthorization: %v", err)
	}
	clash := pendingDevice("d2", "CCCCCCCC")
	clash.TenantID = "tenant-b"
	clash.ExpiresAt = now.Add(10 * time.Minute)
	if err := repo.SaveDeviceAuthorization(ctxTenantB, clash, now); err != oauth2.ErrUserCodeCollision {
		t.Fatalf("a user code live in another tenant: err = %v, want ErrUserCodeCollision", err)
	}
	// Polls carry sub-second times the database rounds. The compare-and-set
	// compares against what it read back, so an ordinary poll after the
	// interval must not be answered slow_down.
	firstPoll := now.Add(123456789 * time.Nanosecond)
	if _, slow, err := repo.PollDeviceAuthorization(ctx, "d1", "tv", firstPoll); err != nil || slow {
		t.Fatalf("first poll: slow=%v err=%v", slow, err)
	}
	if _, slow, _ := repo.PollDeviceAuthorization(ctx, "d1", "tv", firstPoll.Add(time.Second)); !slow {
		t.Fatal("a poll inside the interval was not slowed down")
	}
	if _, slow, err := repo.PollDeviceAuthorization(ctx, "d1", "tv", firstPoll.Add(time.Minute)); err != nil || slow {
		t.Fatalf("a poll after the interval: slow=%v err=%v", slow, err)
	}
	if _, err := repo.BeginDeviceVerification(ctx, "CCCCCCCC", "tenant-a", "h1", "alice", now); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := repo.CompleteDeviceAuthorization(ctx, "h1", "alice", oauth2.DeviceAuthorizationApproved,
		oauth2.AuthenticationInfo{AuthTime: now, AMR: []string{"pwd"}}, now); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if _, err := repo.ConsumeDeviceAuthorization(ctx, "d1", "tv", now); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if err := repo.DeleteExpiredDeviceAuthorizations(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}
