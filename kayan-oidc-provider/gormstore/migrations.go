package gormstore

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

//go:embed migrations
var migrationFiles embed.FS

// Dialects with bundled migrations.
const (
	DialectPostgres = "postgres"
	DialectMySQL    = "mysql"
	DialectSQLite   = "sqlite"
)

// Migrations returns the SQL migrations for this store's tables in a dialect,
// as a filesystem your migration runner reads (golang-migrate, Atlas, goose,
// dbmate: NNNN_description.up.sql and .down.sql).
//
// They are a sequence separate from kayan-gorm's. Track them in their own
// migrations table -- golang-migrate's x-migrations-table parameter, for
// example -- so the two version counters do not collide.
//
// Prefer them over [OAuth2Repository.AutoMigrate] for anything holding real
// clients and tokens: AutoMigrate cannot change a key, drop a column, or roll
// back.
func Migrations(dialect string) (fs.FS, error) {
	dialect = normalizeDialect(dialect)
	if dialect == "" {
		return nil, fmt.Errorf("oauth2 gormstore: no bundled migrations for that dialect")
	}
	sub, err := fs.Sub(migrationFiles, "migrations/"+dialect)
	if err != nil {
		return nil, fmt.Errorf("oauth2 gormstore: read %s migrations: %w", dialect, err)
	}
	return sub, nil
}

// RowLevelSecurityMigrations returns the optional PostgreSQL migration that
// enforces tenant isolation on this store's tables inside the database. It
// relies on kayan-gorm's EnableRowLevelSecurity to set the session variables
// its policy reads; pass [RowLevelSecurityTables] to that call. Apply it after
// [Migrations], in its own migrations table.
func RowLevelSecurityMigrations() (fs.FS, error) {
	sub, err := fs.Sub(migrationFiles, "migrations/postgres-rls")
	if err != nil {
		return nil, fmt.Errorf("oauth2 gormstore: read row-level security migrations: %w", err)
	}
	return sub, nil
}

// RowLevelSecurityTables lists the tables [RowLevelSecurityMigrations]
// covers, for kayan-gorm's EnableRowLevelSecurity to verify at startup:
//
//	err := kayangorm.EnableRowLevelSecurity(ctx, db, oauthstore.RowLevelSecurityTables()...)
func RowLevelSecurityTables() []string {
	return []string{
		"oauth2_clients", "oauth2_auth_codes", "oauth2_refresh_tokens",
		"oauth2_device_authorizations",
	}
}

// MigrationNames lists the migration files for a dialect in application
// order.
func MigrationNames(dialect string) ([]string, error) {
	files, err := Migrations(dialect)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, fmt.Errorf("oauth2 gormstore: list migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func normalizeDialect(dialect string) string {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "postgres", "postgresql", "pgx":
		return DialectPostgres
	case "mysql", "mariadb":
		return DialectMySQL
	case "sqlite", "sqlite3":
		return DialectSQLite
	default:
		return ""
	}
}
