//go:build integration

package integration

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/getkayan/kayan/core/tenant"
	kayangorm "github.com/getkayan/kayan/kayan-gorm"
	oauthstore "github.com/getkayan/kayan/kayan-oidc-provider/gormstore"
	"github.com/getkayan/kayan/kayan-oidc-provider/oauth2"
	scim "github.com/getkayan/kayan/kayan-scim"
	scimstore "github.com/getkayan/kayan/kayan-scim/gormstore"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	schema   = "kayan_cross_rls"
	appRole  = "kayan_cross_rls_app"
	appRolPW = "kayan_cross_rls_app_pw"
)

var (
	ctxA = tenant.WithTenantID(context.Background(), "tenant-a")
	ctxB = tenant.WithTenantID(context.Background(), "tenant-b")
	sys  = tenant.WithSystemContext(context.Background())
)

// scimUser is a deployment's own SCIM user table.
type scimUser struct {
	ID       string `gorm:"primaryKey"`
	Email    string
	TenantID string
}

func (scimUser) TableName() string { return "scim_users" }
func (u *scimUser) GetID() any     { return u.ID }
func (u *scimUser) SetID(v any)    { u.ID, _ = v.(string) }
func quiet() *gorm.Config          { return &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)} }
func coveredTables() []string {
	return append(oauthstore.RowLevelSecurityTables(), scimstore.RowLevelSecurityTables()...)
}

// databases applies every store's migrations and row-level security
// migration as an administrator, and returns that connection and one as an
// ordinary application role with row-level security enabled across all of
// them.
func databases(t *testing.T) (admin, app *gorm.DB) {
	t.Helper()
	dsn := os.Getenv("KAYAN_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KAYAN_TEST_PG_DSN not set")
	}
	admin, err := gorm.Open(postgres.Open(dsn), quiet())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if err := admin.Exec(sql).Error; err != nil {
			t.Fatalf("%s: %v", strings.SplitN(sql, "\n", 2)[0], err)
		}
	}
	exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE")
	exec("CREATE SCHEMA " + schema)
	exec(`DO $$ BEGIN
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '` + appRole + `') THEN
			CREATE ROLE ` + appRole + ` LOGIN PASSWORD '` + appRolPW + `' NOSUPERUSER NOBYPASSRLS;
		END IF;
	END $$`)

	sqlDB, _ := admin.DB()
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	run := func(sql string) {
		t.Helper()
		if _, err := conn.ExecContext(context.Background(), sql); err != nil {
			t.Fatalf("%s: %v", strings.SplitN(sql, "\n", 2)[0], err)
		}
	}
	apply := func(files fs.FS, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		entries, _ := fs.ReadDir(files, ".")
		var names []string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".up.sql") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			body, _ := fs.ReadFile(files, name)
			run(string(body))
		}
	}
	run("SET search_path TO " + schema)
	apply(kayangorm.Migrations(kayangorm.DialectPostgres))
	apply(kayangorm.RowLevelSecurityMigrations())
	apply(oauthstore.Migrations(oauthstore.DialectPostgres))
	apply(oauthstore.RowLevelSecurityMigrations())
	apply(scimstore.Migrations(scimstore.DialectPostgres))
	apply(scimstore.RowLevelSecurityMigrations())
	// The deployment's own user table, with the shared policy, as the SCIM
	// documentation tells it to add.
	run(`CREATE TABLE scim_users (id TEXT PRIMARY KEY, email TEXT, tenant_id TEXT NOT NULL DEFAULT '');
		ALTER TABLE scim_users ENABLE ROW LEVEL SECURITY;
		ALTER TABLE scim_users FORCE ROW LEVEL SECURITY;
		CREATE POLICY kayan_tenant_isolation ON scim_users
			USING (current_setting('kayan.system', true) = 'on'
			       OR tenant_id = NULLIF(current_setting('kayan.tenant_id', true), ''))
			WITH CHECK (current_setting('kayan.system', true) = 'on'
			       OR tenant_id = NULLIF(current_setting('kayan.tenant_id', true), ''))`)

	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + appRole)
	exec("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + appRole)

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(appRole, appRolPW)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	app, err = gorm.Open(postgres.Open(u.String()), quiet())
	if err != nil {
		t.Fatal(err)
	}
	appSQL, _ := app.DB()
	appSQL.SetMaxOpenConns(1)
	t.Cleanup(func() {
		_ = appSQL.Close()
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
		_ = admin.Exec("DROP OWNED BY " + appRole).Error
		_ = admin.Exec("DROP ROLE IF EXISTS " + appRole).Error
		if s, err := admin.DB(); err == nil {
			_ = s.Close()
		}
	})

	if err := kayangorm.RegisterTenantIsolation(app); err != nil {
		t.Fatal(err)
	}
	if err := kayangorm.EnableRowLevelSecurity(context.Background(), app, coveredTables()...); err != nil {
		t.Fatalf("EnableRowLevelSecurity: %v", err)
	}
	return admin, app
}

// countAs counts a table's rows over raw SQL -- no store, no callbacks --
// inside a transaction with the tenant variable set, as the policy sees it.
func countAs(t *testing.T, app *gorm.DB, table, tenantID string) int {
	t.Helper()
	sqlDB, _ := app.DB()
	tx, err := sqlDB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SELECT set_config('kayan.tenant_id', $1, true)", tenantID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCrossStoreRowLevelSecurityIntegration runs the OAuth and SCIM stores on
// one PostgreSQL database under kayan-gorm's row-level security, as a
// multi-tenant deployment would.
func TestCrossStoreRowLevelSecurityIntegration(t *testing.T) {
	admin, app := databases(t)
	oauth := oauthstore.NewOAuth2Repository(app)
	directory := scimstore.NewScimRepository(app, scim.NewMapper(func() any { return &scimUser{} },
		scim.MapperConfig{FieldMappings: map[string]string{"userName": "Email"}, TenantField: "TenantID"}))
	now := time.Now().UTC()

	t.Run("OAuth rows are confined by the database", func(t *testing.T) {
		if err := oauth.CreateClient(ctxA, &oauth2.Client{ID: "web"}); err != nil {
			t.Fatalf("CreateClient: %v", err)
		}
		if err := oauth.CreateClient(ctxB, &oauth2.Client{ID: "web"}); err != nil {
			t.Fatalf("CreateClient: %v", err)
		}
		if n := countAs(t, app, "oauth2_clients", "tenant-a"); n != 1 {
			t.Fatalf("raw SQL as tenant-a sees %d clients, want 1", n)
		}
		if n := countAs(t, app, "oauth2_clients", ""); n != 0 {
			t.Fatalf("raw SQL with no tenant sees %d clients, want 0", n)
		}
	})

	t.Run("expiry purge still spans tenants", func(t *testing.T) {
		for _, ctx := range []context.Context{ctxA, ctxB} {
			if err := oauth.SaveRefreshToken(ctx, &oauth2.RefreshToken{
				Token: "rt-" + tenant.IDFromContext(ctx), ClientID: "web", IdentityID: "u",
				ExpiresAt: now.Add(-time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
		}
		n, err := oauth.DeleteExpiredRefreshTokens(ctxA, now)
		if err != nil || n != 2 {
			t.Fatalf("purged %d (err %v), want both tenants' expired tokens", n, err)
		}
	})

	// User codes are unique across tenants. Under the policy a tenant cannot
	// see another's row, so the collision check must look as the system.
	t.Run("a user code live in another tenant is reported as a collision", func(t *testing.T) {
		mk := func(code, tid string) *oauth2.DeviceAuthorization {
			return &oauth2.DeviceAuthorization{DeviceCode: code, UserCode: "XYZWXYZW", ClientID: "tv",
				TenantID: tid, ExpiresAt: now.Add(10 * time.Minute), Interval: 5 * time.Second,
				Status: oauth2.DeviceAuthorizationPending}
		}
		if err := oauth.SaveDeviceAuthorization(ctxA, mk("d-a", "tenant-a"), now); err != nil {
			t.Fatal(err)
		}
		err := oauth.SaveDeviceAuthorization(ctxB, mk("d-b", "tenant-b"), now)
		if !errors.Is(err, oauth2.ErrUserCodeCollision) {
			t.Fatalf("error = %v, want ErrUserCodeCollision", err)
		}
	})

	t.Run("SCIM listings run and stay in their tenant", func(t *testing.T) {
		u := scim.NewUser()
		u.ID, u.UserName = "u-1", "alice@a.test"
		if err := directory.CreateScimUser(ctxA, u); err != nil {
			t.Fatalf("CreateScimUser: %v", err)
		}
		if err := directory.CreateScimGroup(ctxA, &scim.Group{DisplayName: "Admins"}); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			ctx  context.Context
			want int
		}{{ctxA, 1}, {ctxB, 0}} {
			users, total, err := directory.ListScimUsers(c.ctx, "", 1, 10)
			if err != nil || total != c.want || len(users) != c.want {
				t.Fatalf("ListScimUsers: %d of %d, err %v, want %d", len(users), total, err, c.want)
			}
			sorted, total, err := directory.ListScimUsersSorted(c.ctx, scim.ListOptions{StartIndex: 1, Count: 10, SortBy: "userName"})
			if err != nil || total != c.want || len(sorted) != c.want {
				t.Fatalf("ListScimUsersSorted: %d of %d, err %v, want %d", len(sorted), total, err, c.want)
			}
		}
		if n := countAs(t, app, "scim_groups", "tenant-b"); n != 0 {
			t.Fatalf("raw SQL as tenant-b sees %d groups, want 0", n)
		}
	})

	t.Run("system context spans tenants", func(t *testing.T) {
		clients, err := oauth.ListClients(sys)
		if err != nil || len(clients) != 2 {
			t.Fatalf("system listed %d clients (err %v), want 2", len(clients), err)
		}
	})

	// The extra tables are verified at startup, not trusted.
	t.Run("a store table without its policy is refused at startup", func(t *testing.T) {
		if err := admin.Exec("ALTER TABLE " + schema + ".scim_groups NO FORCE ROW LEVEL SECURITY").Error; err != nil {
			t.Fatal(err)
		}
		defer admin.Exec("ALTER TABLE " + schema + ".scim_groups FORCE ROW LEVEL SECURITY")

		fresh, err := gorm.Open(app.Dialector, quiet())
		if err != nil {
			t.Fatal(err)
		}
		if err := kayangorm.RegisterTenantIsolation(fresh); err != nil {
			t.Fatal(err)
		}
		err = kayangorm.EnableRowLevelSecurity(context.Background(), fresh, coveredTables()...)
		if !errors.Is(err, kayangorm.ErrRowLevelSecurityUnavailable) || !strings.Contains(err.Error(), "scim_groups") {
			t.Fatalf("error = %v, want ErrRowLevelSecurityUnavailable naming scim_groups", err)
		}
	})
}
