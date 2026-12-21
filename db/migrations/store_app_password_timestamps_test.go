package migrations

import (
	"database/sql"
	"time"

	_ "github.com/mattn/go-sqlite3"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("upStoreAppPasswordTimestamps", func() {
	It("keeps the instants of existing app passwords, and which of them are revoked", func() {
		ctx := GinkgoT().Context()
		db, err := sql.Open("sqlite3", "file::memory:")
		Expect(err).ToNot(HaveOccurred())
		db.SetMaxOpenConns(1) // every new connection would be an empty database
		DeferCleanup(db.Close)
		tx, err := db.BeginTx(ctx, nil)
		Expect(err).ToNot(HaveOccurred())
		DeferCleanup(func() { _ = tx.Rollback() })

		Expect(upAddUserAppPassword(ctx, tx)).To(Succeed())
		_, err = tx.ExecContext(ctx, `INSERT INTO user_app_password VALUES
			('active', 'u1', 'phone', 'secret', '2026-05-01 14:00:00.123456789+02:00', '2026-05-02 08:30:00.5Z', NULL),
			('revoked', 'u1', 'tablet', 'secret', '2026-05-01 12:00:00+00:00', NULL, '2026-06-01 00:00:00.25-08:00')`)
		Expect(err).ToNot(HaveOccurred())

		Expect(upStoreAppPasswordTimestamps(ctx, tx)).To(Succeed())

		read := func(id string) (times [3]sql.NullInt64) {
			Expect(tx.QueryRowContext(ctx, `SELECT created_at, last_used_at, revoked_at FROM user_app_password WHERE id = ?`, id).
				Scan(&times[0], &times[1], &times[2])).To(Succeed())
			return times
		}
		millis := func(value string) sql.NullInt64 {
			t, err := time.Parse(time.RFC3339, value)
			Expect(err).ToNot(HaveOccurred())
			return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
		}
		Expect(read("active")).To(Equal([3]sql.NullInt64{
			millis("2026-05-01T12:00:00.123Z"), millis("2026-05-02T08:30:00.500Z"), {}}))
		Expect(read("revoked")).To(Equal([3]sql.NullInt64{
			millis("2026-05-01T12:00:00Z"), {}, millis("2026-06-01T08:00:00.250Z")}))
	})
})
