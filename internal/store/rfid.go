package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrTagExists = errors.New("tag already exists")

// Tag is a physical RFID sticker. Its URL is fixed; the handout it points to
// changes each time the sticker is handed to someone new.
type Tag struct {
	ID              string
	Label           string
	CreatedAt       time.Time
	ActiveHandoutID string // empty when the tag has nothing to show
}

// CreateTag registers a new tag slug. The slug is the path written on the sticker.
func (d *DB) CreateTag(id, label string) error {
	var exists int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM tags WHERE id = ?`, id).Scan(&exists)
	if err != nil {
		return err
	}
	if exists > 0 {
		return ErrTagExists
	}
	_, err = d.conn.Exec(`INSERT INTO tags (id, label, created_at) VALUES (?, ?, ?)`,
		id, label, time.Now())
	return err
}

func (d *DB) GetTag(id string) (*Tag, error) {
	t := &Tag{}
	var active sql.NullString
	err := d.conn.QueryRow(
		`SELECT id, COALESCE(label, ''), created_at, active_handout_id FROM tags WHERE id = ?`,
		id,
	).Scan(&t.ID, &t.Label, &t.CreatedAt, &active)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.ActiveHandoutID = active.String
	return t, nil
}

func (d *DB) ListTags() ([]Tag, error) {
	rows, err := d.conn.Query(
		`SELECT id, COALESCE(label, ''), created_at, active_handout_id FROM tags ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tags []Tag
	for rows.Next() {
		var t Tag
		var active sql.NullString
		if err := rows.Scan(&t.ID, &t.Label, &t.CreatedAt, &active); err != nil {
			return nil, err
		}
		t.ActiveHandoutID = active.String
		tags = append(tags, t)
	}
	return tags, rows.Err()
}

// GetActiveHandout returns the handout the tag currently points to, or nil.
// The caller still has to check whether it can be shown.
func (d *DB) GetActiveHandout(tagID string) (*Token, error) {
	token, err := scanToken(d.conn.QueryRow(
		`SELECT `+tokenColumns+` FROM tokens
		 WHERE id = (SELECT active_handout_id FROM tags WHERE id = ?)`,
		tagID,
	))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return token, err
}

// CreateHandout closes the tag's current handout, creates a new one-time
// handout for recipientName, and makes it active. All in one transaction, so
// the tag never points at two handouts.
func (d *DB) CreateHandout(tagID, handoutID, recipientName string, expiresAt time.Time) (*Token, error) {
	tx, err := d.conn.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	now := time.Now()
	if _, err := tx.Exec(
		`UPDATE tokens SET closed_at = ? WHERE tag_id = ? AND closed_at IS NULL`,
		now, tagID,
	); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(recipientName)
	if _, err := tx.Exec(
		`INSERT INTO tokens (id, label, created_at, expires_at, one_time_use, channel, tag_id, recipient_name)
		 VALUES (?, ?, ?, ?, 1, 'rfid', ?, ?)`,
		handoutID, name, now, expiresAt, tagID, name,
	); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(
		`UPDATE tags SET active_handout_id = ? WHERE id = ?`,
		handoutID, tagID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetToken(handoutID)
}

// DeactivateTag closes the active handout and leaves the tag with nothing to show.
func (d *DB) DeactivateTag(tagID string) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now()
	if _, err := tx.Exec(
		`UPDATE tokens SET closed_at = ? WHERE tag_id = ? AND closed_at IS NULL`,
		now, tagID,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tags SET active_handout_id = NULL WHERE id = ?`, tagID); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimFirstView marks a handout as viewed, but only the first time and only
// while it is still open. The single UPDATE is atomic, so two simultaneous
// taps cannot both claim it. It reports whether this call was the claim.
func (d *DB) ClaimFirstView(handoutID string, now time.Time) (bool, error) {
	res, err := d.conn.Exec(
		`UPDATE tokens SET first_viewed_at = ?
		 WHERE id = ? AND first_viewed_at IS NULL AND closed_at IS NULL AND revoked = 0`,
		now, handoutID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
