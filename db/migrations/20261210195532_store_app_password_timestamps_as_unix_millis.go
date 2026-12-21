package migrations

import (
	"context"
	"database/sql"

	"github.com/pressly/goose/v3"
)

func init() {
	// Fork (navidrome-ldap): the app password half of 20261210195531. Its version follows that one directly, because
	// goose refuses to start when an upstream migration is older than the last one applied.
	goose.AddMigrationContext(upStoreAppPasswordTimestamps, downStoreAppPasswordTimestamps)
}

var appPasswordTimestamps = []string{"created_at", "last_used_at", "revoked_at"}

func upStoreAppPasswordTimestamps(ctx context.Context, tx *sql.Tx) error {
	def := func(string) string { return "INTEGER" }
	return convertTimestampColumns(ctx, tx, "user_app_password", appPasswordTimestamps, def, textToMillis)
}

func downStoreAppPasswordTimestamps(ctx context.Context, tx *sql.Tx) error {
	def := func(string) string { return "datetime" }
	return convertTimestampColumns(ctx, tx, "user_app_password", appPasswordTimestamps, def, millisToText)
}
