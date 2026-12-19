package store

import (
	"testing"
	"time"
)

// An app.db created before RFID support must migrate in place and keep its rows.
func TestMigrateExistingDatabase(t *testing.T) {
	db, err := NewDB(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// The schema as it was before this change.
	_, err = db.conn.Exec(`
	CREATE TABLE tokens (
		id TEXT PRIMARY KEY,
		label TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME,
		revoked BOOLEAN DEFAULT 0,
		one_time_use BOOLEAN DEFAULT 0,
		expired_after_use BOOLEAN DEFAULT 0
	);
	CREATE TABLE scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_id TEXT NOT NULL,
		ts DATETIME DEFAULT CURRENT_TIMESTAMP,
		ip_address TEXT,
		user_agent TEXT,
		country TEXT,
		saved_vcf BOOLEAN DEFAULT 0,
		FOREIGN KEY (token_id) REFERENCES tokens(id)
	);`)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(24 * time.Hour)
	if _, err := db.conn.Exec(
		`INSERT INTO tokens (id, label, created_at, expires_at) VALUES ('oldqr', 'John', ?, ?)`,
		time.Now(), old,
	); err != nil {
		t.Fatal(err)
	}

	// Run the migration twice: the second run must not fail on existing columns.
	for i := 0; i < 2; i++ {
		if err := db.Migrate(); err != nil {
			t.Fatalf("Migrate run %d: %v", i+1, err)
		}
	}

	tok, err := db.GetToken("oldqr")
	if err != nil || tok == nil {
		t.Fatalf("GetToken after migrate: %+v, %v", tok, err)
	}
	if tok.Channel != "qr" {
		t.Errorf("existing row channel = %q, want qr", tok.Channel)
	}
	if tok.Label != "John" || tok.FirstViewedAt != nil || tok.ClosedAt != nil {
		t.Errorf("existing row changed unexpectedly: %+v", tok)
	}
}
