package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrTokenReused means that a session token was used after its replacement:
// two browsers hold tokens of one session, so one was probably stolen.
var ErrTokenReused = errors.New("a replaced session token was used again")

type SessionLimits struct {
	Lifetime time.Duration // since the login
	Idle     time.Duration // since the last request
}

// SessionPolicy is applied when a session is used, not stored with it, so
// that a configuration change also covers existing sessions.
type SessionPolicy struct {
	Browser    SessionLimits
	Remembered SessionLimits
	// RotateAfter is the age at which a token is replaced.
	RotateAfter time.Duration
	// Grace is how long a replaced token still works once its replacement has
	// been used, for requests already on their way.
	Grace time.Duration
}

type NewSession struct {
	TokenHash  []byte
	UserID     string
	Remembered bool
	IP         string
	UserAgent  string
}

type Session struct {
	ID         string
	User       User // only its ID in Sessions
	CreatedAt  time.Time
	LastSeenAt time.Time
	Remembered bool
	IP         string
	UserAgent  string
	// Rotated means that the new token given to TouchSession now belongs to
	// the session and must be sent to the browser.
	Rotated bool
}

func (p SessionPolicy) limits(s *Session) SessionLimits {
	if s.Remembered {
		return p.Remembered
	}
	return p.Browser
}

// End is when the session ends however much it is used.
func (p SessionPolicy) End(s *Session) time.Time {
	return s.CreatedAt.Add(p.limits(s).Lifetime)
}

// Expires is when the session ends if it is not used again.
func (p SessionPolicy) Expires(s *Session) time.Time {
	end, idle := p.End(s), s.LastSeenAt.Add(p.limits(s).Idle)
	if idle.Before(end) {
		return idle
	}
	return end
}

const (
	insertSession = `INSERT INTO sessions (id, user_id, created_at, last_seen_at, remembered, ip, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?)`
	insertSessionToken = `INSERT INTO session_tokens (token_hash, session_id, created_at) VALUES (?, ?, ?)`
	selectSessions     = `SELECT id, user_id, created_at, last_seen_at, remembered, ip, user_agent FROM sessions`
	selectUserSessions = selectSessions + ` WHERE user_id = ? ORDER BY last_seen_at DESC, id`
	selectSession      = selectSessions + ` WHERE id = ?`
	selectSessionToken = `SELECT seq, session_id, created_at FROM session_tokens WHERE token_hash = ?`
	// NULLs if the token is the session's newest, or none of the later ones
	// was used.
	selectLaterTokens = `SELECT max(created_at), min(used_at) FROM session_tokens WHERE session_id = ? AND seq > ?`
	useSessionToken   = `UPDATE session_tokens SET used_at = ? WHERE seq = ? AND used_at IS NULL`
	updateLastSeen    = `UPDATE sessions SET last_seen_at = ? WHERE id = ?`

	deleteSession         = `DELETE FROM sessions WHERE id = ?`
	deleteSessionByToken  = `DELETE FROM sessions WHERE id = (SELECT session_id FROM session_tokens WHERE token_hash = ?)`
	deleteUserSessions    = `DELETE FROM sessions WHERE user_id = ?`
	deleteOtherSessions   = `DELETE FROM sessions WHERE user_id = ? AND id != ?`
	deleteExpiredSessions = `DELETE FROM sessions
		WHERE created_at <= CASE remembered WHEN 1 THEN ? ELSE ? END
		OR last_seen_at <= CASE remembered WHEN 1 THEN ? ELSE ? END`
)

func (s *Store) CreateSession(ctx context.Context, n NewSession, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		id := newID()
		if _, err := tx.ExecContext(ctx, insertSession, id, n.UserID, unix(now), unix(now), n.Remembered, n.IP, n.UserAgent); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, insertSessionToken, n.TokenHash, id, unix(now))
		return err
	})
}

// TouchSession returns the session of a token and records the activity. When
// the token is due for replacement, nextHash becomes the session's newest
// token and Rotated is set.
//
// A replaced token works until a later one has been used, plus p.Grace: the
// reply that carried the replacement may have been lost. After that, using it
// ends the session and returns it with ErrTokenReused.
func (s *Store) TouchSession(ctx context.Context, tokenHash, nextHash []byte, now time.Time, p SessionPolicy) (*Session, error) {
	var sess *Session
	reused := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var seq, issued int64
		var id string
		err := tx.QueryRowContext(ctx, selectSessionToken, tokenHash).Scan(&seq, &id, &issued)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if sess, err = scanSession(tx.QueryRowContext(ctx, selectSession, id)); err != nil {
			return err
		}
		if unix(p.Expires(sess)) <= unix(now) {
			return ErrNotFound
		}
		u, err := scanUser(tx.QueryRowContext(ctx, selectUserByID, sess.User.ID))
		if err != nil {
			return err
		}
		sess.User = *u

		var laterIssued, laterUsed sql.NullInt64
		if err := tx.QueryRowContext(ctx, selectLaterTokens, id, seq).Scan(&laterIssued, &laterUsed); err != nil {
			return err
		}
		graceStart := unix(now.Add(-p.Grace))
		if laterUsed.Valid && laterUsed.Int64 < graceStart {
			reused = true
			_, err := tx.ExecContext(ctx, deleteSession, id)
			return err
		}

		if _, err := tx.ExecContext(ctx, useSessionToken, unix(now), seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, updateLastSeen, unix(now), id); err != nil {
			return err
		}
		sess.LastSeenAt = now.UTC().Truncate(time.Second)

		switch {
		case !laterIssued.Valid:
			sess.Rotated = issued <= unix(now.Add(-p.RotateAfter))
		case !laterUsed.Valid:
			// The replacement never arrived. It stays on record: if someone
			// does hold it, its use must still be noticed.
			sess.Rotated = laterIssued.Int64 < graceStart
		}
		if sess.Rotated {
			_, err = tx.ExecContext(ctx, insertSessionToken, nextHash, id, unix(now))
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if reused {
		return sess, ErrTokenReused
	}
	return sess, nil
}

// Sessions returns a user's sessions that have not expired, the most recently
// used first.
func (s *Store) Sessions(ctx context.Context, userID string, now time.Time, p SessionPolicy) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, selectUserSessions, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		if p.Expires(sess).After(now) {
			sessions = append(sessions, *sess)
		}
	}
	return sessions, rows.Err()
}

// DeleteSession ends the session that a token belongs to, even if the token
// has been replaced.
func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.db.ExecContext(ctx, deleteSessionByToken, tokenHash)
	return err
}

// DeleteOtherSessions ends every session of the user except keepID, and
// returns how many there were.
func (s *Store) DeleteOtherSessions(ctx context.Context, userID, keepID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, deleteOtherSessions, userID, keepID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time, p SessionPolicy) error {
	_, err := s.db.ExecContext(ctx, deleteExpiredSessions,
		unix(now.Add(-p.Remembered.Lifetime)), unix(now.Add(-p.Browser.Lifetime)),
		unix(now.Add(-p.Remembered.Idle)), unix(now.Add(-p.Browser.Idle)))
	return err
}

func scanSession(row interface{ Scan(...any) error }) (*Session, error) {
	var s Session
	var created, seen int64
	if err := row.Scan(&s.ID, &s.User.ID, &created, &seen, &s.Remembered, &s.IP, &s.UserAgent); err != nil {
		return nil, err
	}
	s.CreatedAt, s.LastSeenAt = time.Unix(created, 0).UTC(), time.Unix(seen, 0).UTC()
	return &s, nil
}
