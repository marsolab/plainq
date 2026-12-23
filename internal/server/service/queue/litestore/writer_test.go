package litestore

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/mattn/go-sqlite3"
)

func TestQueueWriteReservesWriterBeforePolicyReads(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "queue.db")+"?_journal_mode=WAL&_busy_timeout=0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err = db.ExecContext(ctx, "CREATE TABLE queue_properties (queue_id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	tx, err := beginQueueWrite(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// A competing writer must wait before either quota or replay reads.
	const insert = "INSERT INTO queue_properties VALUES ('other')"
	_, err = db.ExecContext(ctx, insert)
	var sqliteErr sqlite3.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.Code != sqlite3.ErrBusy {
		t.Fatalf("expected writer reservation, got %v", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, insert); err != nil {
		t.Fatal(err)
	}
}
