package store

import (
	"database/sql"
	"log"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type DB struct {
	conn *sql.DB
}

type Token struct {
	ID              string
	Label           string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	Revoked         bool
	OneTimeUse      bool
	ExpiredAfterUse bool
	Channel         string     // "qr" or "rfid"
	TagID           string     // RFID tag this handout belongs to (empty for QR)
	RecipientName   string     // name tagged for the recipient (admin only)
	FirstViewedAt   *time.Time // RFID: when the card was first shown
	ClosedAt        *time.Time // RFID: when a newer handout replaced this one
}

// tokenColumns is the column list used by every token query. Keep it in
// sync with scanToken.
const tokenColumns = `id, label, created_at, expires_at, revoked, one_time_use,
	expired_after_use, channel, COALESCE(tag_id, ''), COALESCE(recipient_name, ''),
	first_viewed_at, closed_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanToken(s rowScanner) (*Token, error) {
	t := &Token{}
	var firstViewed, closed sql.NullTime
	err := s.Scan(&t.ID, &t.Label, &t.CreatedAt, &t.ExpiresAt, &t.Revoked,
		&t.OneTimeUse, &t.ExpiredAfterUse, &t.Channel, &t.TagID, &t.RecipientName,
		&firstViewed, &closed)
	if err != nil {
		return nil, err
	}
	if firstViewed.Valid {
		v := firstViewed.Time
		t.FirstViewedAt = &v
	}
	if closed.Valid {
		v := closed.Time
		t.ClosedAt = &v
	}
	return t, nil
}

type Scan struct {
	ID        int64
	TokenID   string
	Timestamp time.Time
	IPAddress string
	UserAgent string
	Country   string
	SavedVCF  bool
}

func NewDB(dataDir string) (*DB, error) {
	dbPath := filepath.Join(dataDir, "app.db")
	log.Printf("[DB] Opening database at: %s", dbPath)

	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Printf("[ERROR] Failed to open database: %v", err)
		return nil, err
	}
	log.Printf("[DB] Database connection established")

	if err := conn.Ping(); err != nil {
		log.Printf("[ERROR] Failed to ping database: %v", err)
		return nil, err
	}
	log.Printf("[DB] Database ping successful")

	return &DB{conn: conn}, nil
}

func (d *DB) Migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS tokens (
		id TEXT PRIMARY KEY,
		label TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME,
		revoked BOOLEAN DEFAULT 0,
		one_time_use BOOLEAN DEFAULT 0,
		expired_after_use BOOLEAN DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_id TEXT NOT NULL,
		ts DATETIME DEFAULT CURRENT_TIMESTAMP,
		ip_address TEXT,
		user_agent TEXT,
		country TEXT,
		saved_vcf BOOLEAN DEFAULT 0,
		FOREIGN KEY (token_id) REFERENCES tokens(id)
	);

	CREATE INDEX IF NOT EXISTS idx_scans_token_id ON scans(token_id);
	CREATE INDEX IF NOT EXISTS idx_tokens_expires_at ON tokens(expires_at);
	`

	if _, err := d.conn.Exec(schema); err != nil {
		return err
	}

	// Columns added after the first release. SQLite has no
	// ADD COLUMN IF NOT EXISTS, so check first. Existing rows get the defaults.
	columns := []struct{ name, def string }{
		{"channel", "TEXT NOT NULL DEFAULT 'qr'"},
		{"tag_id", "TEXT"},
		{"recipient_name", "TEXT"},
		{"first_viewed_at", "DATETIME"},
		{"closed_at", "DATETIME"},
	}
	for _, c := range columns {
		if err := d.addColumnIfMissing("tokens", c.name, c.def); err != nil {
			return err
		}
	}

	_, err := d.conn.Exec(`
	CREATE TABLE IF NOT EXISTS tags (
		id TEXT PRIMARY KEY,
		label TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		active_handout_id TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_tokens_tag_id ON tokens(tag_id);
	`)
	return err
}

func (d *DB) addColumnIfMissing(table, column, def string) error {
	rows, err := d.conn.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	rows.Close()
	if found {
		return nil
	}
	_, err = d.conn.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + def)
	return err
}

func (d *DB) CreateToken(id, label string, ttlDays int, oneTimeUse bool) (*Token, error) {
	now := time.Now()
	expiresAt := now.AddDate(0, 0, ttlDays)

	token := &Token{
		ID:         id,
		Label:      label,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
		OneTimeUse: oneTimeUse,
	}

	_, err := d.conn.Exec(
		`INSERT INTO tokens (id, label, created_at, expires_at, one_time_use)
		 VALUES (?, ?, ?, ?, ?)`,
		token.ID, token.Label, token.CreatedAt, token.ExpiresAt, token.OneTimeUse,
	)
	return token, err
}

func (d *DB) GetToken(id string) (*Token, error) {
	token, err := scanToken(d.conn.QueryRow(
		`SELECT `+tokenColumns+` FROM tokens WHERE id = ?`,
		id,
	))

	if err == sql.ErrNoRows {
		return nil, nil
	}
	return token, err
}

// UpdateTokenLabels changes the admin-facing label and recipient name.
// The token ID, URL and QR image do not change.
func (d *DB) UpdateTokenLabels(id, label, recipientName string) error {
	_, err := d.conn.Exec(
		`UPDATE tokens SET label = ?, recipient_name = ? WHERE id = ?`,
		label, recipientName, id,
	)
	return err
}

func (d *DB) RevokeToken(id string) error {
	_, err := d.conn.Exec(
		`UPDATE tokens SET revoked = 1 WHERE id = ?`,
		id,
	)
	return err
}

func (d *DB) DeleteToken(id string) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}

	// Delete scans first (foreign key constraint)
	_, err = tx.Exec(`DELETE FROM scans WHERE token_id = ?`, id)
	if err != nil {
		tx.Rollback()
		return err
	}

	// Delete token
	_, err = tx.Exec(`DELETE FROM tokens WHERE id = ?`, id)
	if err != nil {
		tx.Rollback()
		return err
	}

	return tx.Commit()
}

func (d *DB) MarkTokenUsed(id string) error {
	_, err := d.conn.Exec(
		`UPDATE tokens SET expired_after_use = 1 WHERE id = ?`,
		id,
	)
	return err
}

func (d *DB) LogScan(tokenID, ipAddress, userAgent, country string, savedVCF bool) error {
	_, err := d.conn.Exec(
		`INSERT INTO scans (token_id, ip_address, user_agent, country, saved_vcf)
		 VALUES (?, ?, ?, ?, ?)`,
		tokenID, ipAddress, userAgent, country, savedVCF,
	)
	return err
}

func (d *DB) GetScans(tokenID string) ([]Scan, error) {
	rows, err := d.conn.Query(
		`SELECT id, token_id, ts, ip_address, user_agent, country, saved_vcf
		 FROM scans WHERE token_id = ? ORDER BY ts DESC`,
		tokenID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scans []Scan
	for rows.Next() {
		var scan Scan
		if err := rows.Scan(&scan.ID, &scan.TokenID, &scan.Timestamp, &scan.IPAddress,
			&scan.UserAgent, &scan.Country, &scan.SavedVCF); err != nil {
			return nil, err
		}
		scans = append(scans, scan)
	}
	return scans, rows.Err()
}

func (d *DB) GetAllTokens() ([]Token, error) {
	rows, err := d.conn.Query(
		`SELECT ` + tokenColumns + ` FROM tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []Token
	for rows.Next() {
		token, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, *token)
	}
	return tokens, rows.Err()
}

func (d *DB) GetScanStats(tokenID string) (map[string]interface{}, error) {
	scans, err := d.GetScans(tokenID)
	if err != nil {
		return nil, err
	}

	stats := map[string]interface{}{
		"total_scans":   len(scans),
		"vcf_downloads": 0,
		"unique_ips":    make(map[string]bool),
		"countries":     make(map[string]int),
	}

	for _, scan := range scans {
		if scan.SavedVCF {
			stats["vcf_downloads"] = stats["vcf_downloads"].(int) + 1
		}
		stats["unique_ips"].(map[string]bool)[scan.IPAddress] = true
		if scan.Country != "" {
			stats["countries"].(map[string]int)[scan.Country]++
		}
	}

	return stats, nil
}

func (d *DB) Close() error {
	return d.conn.Close()
}
