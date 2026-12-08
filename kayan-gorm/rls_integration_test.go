package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/getkayan/kayan/core/identity"
	"github.com/getkayan/kayan/core/tenant"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	rlsSchema   = "kayan_rls_test"
	rlsRole     = "kayan_rls_app"
	rlsPassword = "kayan_rls_app_pw"
)

// rlsDatabases prepares a schema with the bundled migrations and the
// row-level security migration applied by an administrator, and returns the
// administrator's connection and one as an ordinary application role.
//
// KAYAN_TEST_PG_DSN must be a postgres:// URL for a role that can create
// schemas and roles.
func rlsDatabases(t *testing.T) (admin, app *gorm.DB) {
	t.Helper()
	dsn := os.Getenv("KAYAN_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KAYAN_TEST_PG_DSN not set; skipping PostgreSQL row-level security test")
	}
	// A fresh config per connection: GORM keeps callbacks on the config, so
	// sharing one would give the admin connection the app's callbacks.
	quiet := func() *gorm.Config { return &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)} }

	admin, err := gorm.Open(postgres.Open(dsn), quiet())
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	exec := func(sql string) {
		t.Helper()
		if err := admin.Exec(sql).Error; err != nil {
			t.Fatalf("%s: %v", strings.SplitN(sql, "\n", 2)[0], err)
		}
	}
	exec("DROP SCHEMA IF EXISTS " + rlsSchema + " CASCADE")
	exec("CREATE SCHEMA " + rlsSchema)
	exec(`DO $$ BEGIN
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '` + rlsRole + `') THEN
			CREATE ROLE ` + rlsRole + ` LOGIN PASSWORD '` + rlsPassword + `' NOSUPERUSER NOBYPASSRLS;
		END IF;
	END $$`)

	// Apply each migration with the schema on the search path, in one
	// session so SET applies.
	sqlDB, err := admin.DB()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	apply := func(files fs.FS) {
		t.Helper()
		entries, err := fs.ReadDir(files, ".")
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".up.sql") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			body, err := fs.ReadFile(files, name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.ExecContext(context.Background(), string(body)); err != nil {
				t.Fatalf("apply %s: %v", name, err)
			}
		}
	}
	if _, err := conn.ExecContext(context.Background(), "SET search_path TO "+rlsSchema); err != nil {
		t.Fatal(err)
	}
	main, _ := Migrations(DialectPostgres)
	apply(main)
	rls, err := RowLevelSecurityMigrations()
	if err != nil {
		t.Fatal(err)
	}
	apply(rls)
	_ = conn.Close()

	exec("GRANT USAGE ON SCHEMA " + rlsSchema + " TO " + rlsRole)
	exec("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + rlsSchema + " TO " + rlsRole)

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("KAYAN_TEST_PG_DSN must be a URL: %v", err)
	}
	u.User = url.UserPassword(rlsRole, rlsPassword)
	q := u.Query()
	q.Set("search_path", rlsSchema)
	u.RawQuery = q.Encode()

	app, err = gorm.Open(postgres.Open(u.String()), quiet())
	if err != nil {
		t.Fatalf("open app: %v", err)
	}
	appSQL, _ := app.DB()
	// One connection, so a leak between statements would be visible.
	appSQL.SetMaxOpenConns(1)
	t.Cleanup(func() {
		_ = appSQL.Close()
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + rlsSchema + " CASCADE").Error
		if s, err := admin.DB(); err == nil {
			_ = s.Close()
		}
	})
	return admin, app
}

// rawCount counts identities over the application's *sql.DB, which never
// passes through GORM, with the given variables set in a transaction.
func rawCount(t *testing.T, app *gorm.DB, tenantID, system string) int {
	t.Helper()
	sqlDB, _ := app.DB()
	tx, err := sqlDB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if tenantID != "" || system != "" {
		if _, err := tx.Exec("SELECT set_config('kayan.tenant_id', $1, true), set_config('kayan.system', $2, true)", tenantID, system); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM identities").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPostgresRowLevelSecurity(t *testing.T) {
	admin, app := rlsDatabases(t)
	ctx := context.Background()
	ctxA := tenant.WithTenantID(ctx, "tenant-a")
	ctxB := tenant.WithTenantID(ctx, "tenant-b")
	core := func() any { return &identity.Identity{} }

	if err := RegisterTenantIsolation(app); err != nil {
		t.Fatal(err)
	}
	if err := EnableRowLevelSecurity(ctx, app); err != nil {
		t.Fatalf("EnableRowLevelSecurity: %v", err)
	}
	repo := NewRepository(app)
	for _, seed := range []struct {
		ctx context.Context
		id  string
	}{{ctxA, "id-a1"}, {ctxA, "id-a2"}, {ctxB, "id-b1"}} {
		if err := repo.CreateIdentity(seed.ctx, &identity.Identity{ID: seed.id}); err != nil {
			t.Fatalf("create %s: %v", seed.id, err)
		}
	}

	t.Run("the repository still works per tenant", func(t *testing.T) {
		if _, err := repo.GetIdentity(ctxA, core, "id-a1"); err != nil {
			t.Fatalf("own identity: %v", err)
		}
		if _, err := repo.GetIdentity(ctxB, core, "id-a1"); err == nil {
			t.Fatal("tenant-b read tenant-a's identity")
		}
		list, err := repo.ListIdentities(ctxA, func() any { return &scopedUserPG{} }, 1, 10)
		if err != nil {
			t.Fatalf("list through Rows: %v", err)
		}
		if len(list) != 2 {
			t.Fatalf("tenant-a listed %d identities, want 2", len(list))
		}
	})

	// The callbacks are not involved below: these statements go straight to
	// database/sql. Only the policy stands between them and other tenants.
	t.Run("SQL outside GORM sees only the tenant it set", func(t *testing.T) {
		if n := rawCount(t, app, "tenant-a", ""); n != 2 {
			t.Fatalf("tenant-a sees %d identities, want 2", n)
		}
		if n := rawCount(t, app, "tenant-b", ""); n != 1 {
			t.Fatalf("tenant-b sees %d identities, want 1", n)
		}
	})

	t.Run("SQL with no tenant set sees nothing", func(t *testing.T) {
		if n := rawCount(t, app, "", ""); n != 0 {
			t.Fatalf("a session with no tenant sees %d identities, want 0", n)
		}
	})

	t.Run("system flag sees every tenant", func(t *testing.T) {
		if n := rawCount(t, app, "", "on"); n != 3 {
			t.Fatalf("system sees %d identities, want 3", n)
		}
	})

	t.Run("a write into another tenant is rejected by the database", func(t *testing.T) {
		sqlDB, _ := app.DB()
		tx, err := sqlDB.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.Exec("SELECT set_config('kayan.tenant_id', 'tenant-a', true)"); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec("INSERT INTO identities (id, tenant_id) VALUES ('forged', 'tenant-b')")
		if err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Fatalf("error = %v, want a row-level security violation", err)
		}
	})

	t.Run("the tenant does not leak to the next statement on the connection", func(t *testing.T) {
		if _, err := repo.GetIdentity(ctxA, core, "id-a1"); err != nil {
			t.Fatal(err)
		}
		sqlDB, _ := app.DB()
		var setting sql.NullString
		if err := sqlDB.QueryRow("SELECT current_setting('kayan.tenant_id', true)").Scan(&setting); err != nil {
			t.Fatal(err)
		}
		if setting.String != "" {
			t.Fatalf("kayan.tenant_id = %q after the transaction ended; it must be local", setting.String)
		}
	})

	t.Run("Rows outside a transaction is refused", func(t *testing.T) {
		rows, err := app.WithContext(ctxA).Model(&gormIdentity{}).Rows()
		if rows != nil {
			_ = rows.Close()
		}
		if !errors.Is(err, ErrRowLevelSecurityNeedsTransaction) {
			t.Fatalf("error = %v, want ErrRowLevelSecurityNeedsTransaction", err)
		}
	})

	t.Run("Save cannot take over another tenant's row", func(t *testing.T) {
		err := app.WithContext(ctxB).Save(&gormIdentity{ID: "id-a1", State: "hijacked"}).Error
		if err == nil {
			t.Fatal("tenant-b's Save of tenant-a's ID succeeded")
		}
		var got gormIdentity
		if err := app.WithContext(tenant.WithSystemContext(ctx)).First(&got, "id = ?", "id-a1").Error; err != nil {
			t.Fatal(err)
		}
		if got.TenantID_ != "tenant-a" || got.State == "hijacked" {
			t.Fatalf("id-a1 = %+v; tenant-b modified it", got)
		}
	})

	t.Run("relation tuples are isolated and idempotent", func(t *testing.T) {
		rebacRepo := NewReBACRepository(app)
		for _, c := range []context.Context{ctxA, ctxA, ctxB} {
			if err := rebacRepo.WriteTuple(c, bobViewsDoc); err != nil {
				t.Fatalf("WriteTuple: %v", err)
			}
		}
		var n int64
		if err := app.WithContext(tenant.WithSystemContext(ctx)).Model(&gormRelationTuple{}).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Fatalf("stored %d tuples, want one per tenant", n)
		}
		if err := rebacRepo.DeleteTuple(ctxB, bobViewsDoc); err != nil {
			t.Fatal(err)
		}
		if ok, err := rebacRepo.TupleExists(ctxA, bobViewsDoc); err != nil || !ok {
			t.Fatalf("tenant-a's grant after tenant-b revoked its own: exists=%v err=%v", ok, err)
		}
		if ok, err := rebacRepo.TupleExists(ctxB, bobViewsDoc); err != nil || ok {
			t.Fatalf("tenant-b's grant after revoking it: exists=%v err=%v", ok, err)
		}
	})

	t.Run("a superuser is refused", func(t *testing.T) {
		var super bool
		if err := admin.Raw("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super).Error; err != nil {
			t.Fatal(err)
		}
		if !super {
			t.Skip("the admin role is not a superuser")
		}
		if err := RegisterTenantIsolation(admin); err != nil {
			t.Fatal(err)
		}
		err := EnableRowLevelSecurity(ctx, admin)
		if !errors.Is(err, ErrRowLevelSecurityUnavailable) {
			t.Fatalf("error = %v, want ErrRowLevelSecurityUnavailable", err)
		}
	})

	t.Run("a table without a forced policy is refused", func(t *testing.T) {
		if err := admin.Exec("ALTER TABLE " + rlsSchema + ".devices NO FORCE ROW LEVEL SECURITY").Error; err != nil {
			t.Fatal(err)
		}
		defer admin.Exec("ALTER TABLE " + rlsSchema + ".devices FORCE ROW LEVEL SECURITY")
		err := verifyRowLevelSecurity(ctx, app, rowLevelSecurityTables)
		if !errors.Is(err, ErrRowLevelSecurityUnavailable) || !strings.Contains(err.Error(), "devices") {
			t.Fatalf("error = %v, want ErrRowLevelSecurityUnavailable naming devices", err)
		}
	})

	// A store outside this module names its tables so startup checks them
	// too. One without a policy must be refused, not skipped.
	t.Run("an additional table without a policy is refused", func(t *testing.T) {
		if err := admin.Exec("CREATE TABLE " + rlsSchema + ".other_store (id text, tenant_id text)").Error; err != nil {
			t.Fatal(err)
		}
		defer admin.Exec("DROP TABLE " + rlsSchema + ".other_store")
		covered := append(append([]string(nil), rowLevelSecurityTables...), "other_store")
		err := verifyRowLevelSecurity(ctx, app, covered)
		if !errors.Is(err, ErrRowLevelSecurityUnavailable) || !strings.Contains(err.Error(), "other_store") {
			t.Fatalf("error = %v, want ErrRowLevelSecurityUnavailable naming other_store", err)
		}
	})
}

// scopedUserPG is a caller-defined model over the identities table, listed
// through the Rows path.
type scopedUserPG struct {
	ID        string `gorm:"primaryKey"`
	TenantID_ string `gorm:"column:tenant_id"`
}

func (scopedUserPG) TableName() string        { return "identities" }
func (u *scopedUserPG) TenantID() string      { return u.TenantID_ }
func (u *scopedUserPG) SetTenantID(id string) { u.TenantID_ = id }

func TestEnableRowLevelSecurityRefusesOtherDialects(t *testing.T) {
	db := setupSQLiteDB(t)
	if err := RegisterTenantIsolation(db); err != nil {
		t.Fatal(err)
	}
	err := EnableRowLevelSecurity(context.Background(), db)
	if !errors.Is(err, ErrRowLevelSecurityUnavailable) {
		t.Fatalf("error = %v, want ErrRowLevelSecurityUnavailable", err)
	}
}
