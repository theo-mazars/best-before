package store

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const day = 24 * time.Hour

var testPolicy = SessionPolicy{
	Browser:     SessionLimits{Lifetime: 12 * time.Hour, Idle: time.Hour},
	Remembered:  SessionLimits{Lifetime: 30 * day, Idle: 7 * day},
	RotateAfter: day,
	Grace:       30 * time.Second,
}

func hash(n byte) []byte { return bytes.Repeat([]byte{n}, 32) }

// sessionTest is a remembered session whose first token is hash(1).
type sessionTest struct {
	t     *testing.T
	s     *Store
	user  *User
	start time.Time
}

func newSessionTest(t *testing.T) *sessionTest {
	t.Helper()
	s, _ := openTest(t)
	st := &sessionTest{t: t, s: s, start: time.Unix(1_800_000_000, 0)}
	var err error
	if st.user, err = s.CreateUser(context.Background(), "theo@example.org", "x", RoleAdmin, nil, st.start); err != nil {
		t.Fatal(err)
	}
	st.create(1, true)
	return st
}

func (st *sessionTest) create(token byte, remembered bool) {
	st.t.Helper()
	n := NewSession{TokenHash: hash(token), UserID: st.user.ID, Remembered: remembered, IP: "10.8.0.4", UserAgent: "test"}
	if err := st.s.CreateSession(context.Background(), n, st.start); err != nil {
		st.t.Fatal(err)
	}
}

// use sends a request after the given time, offering next as the new token.
func (st *sessionTest) use(token, next byte, after time.Duration, wantRotated bool, wantErr error) {
	st.t.Helper()
	sess, err := st.s.TouchSession(context.Background(), hash(token), hash(next), st.start.Add(after), testPolicy)
	if !errors.Is(err, wantErr) {
		st.t.Fatalf("token %d after %v: got %v, want %v", token, after, err, wantErr)
	}
	if err == nil && sess.Rotated != wantRotated {
		st.t.Fatalf("token %d after %v: rotated %v, want %v", token, after, sess.Rotated, wantRotated)
	}
}

func TestRememberedSessionLimits(t *testing.T) {
	st := newSessionTest(t)
	st.use(1, 2, 7*day-time.Second, true, nil)
	st.use(2, 3, 14*day, true, ErrNotFound) // idle for 7 days and a second

	st = newSessionTest(t)
	token := byte(1)
	for d := 1; d < 30; d++ {
		st.use(token, token+1, time.Duration(d)*day, true, nil)
		token++
	}
	st.use(token, 100, 30*day, false, ErrNotFound)
}

func TestSessionLimitsFollowConfiguration(t *testing.T) {
	st := newSessionTest(t)
	ctx := context.Background()
	strict := testPolicy
	strict.Remembered = SessionLimits{Lifetime: 12 * time.Hour, Idle: time.Hour}
	if _, err := st.s.TouchSession(ctx, hash(1), hash(2), st.start.Add(2*time.Hour), strict); !errors.Is(err, ErrNotFound) {
		t.Errorf("idle limit lowered: %v", err)
	}
	st.use(1, 2, 2*time.Hour, false, nil)
}

func TestTokenRotation(t *testing.T) {
	st := newSessionTest(t)
	st.use(1, 2, day-time.Second, false, nil)
	st.use(1, 2, day, true, nil)
	// Requests sent with the first token at the same time still pass, before
	// and shortly after the new one is used.
	st.use(1, 3, day+time.Second, false, nil)
	st.use(2, 3, day+2*time.Second, false, nil)
	st.use(1, 3, day+32*time.Second, false, nil)
	// The next rotation counts from the last one.
	st.use(2, 3, 2*day-time.Second, false, nil)
	st.use(2, 3, 2*day, true, nil)
}

func TestTokenReuseEndsSession(t *testing.T) {
	ctx := context.Background()
	st := newSessionTest(t)
	st.create(50, true)
	st.use(1, 2, day, true, nil)
	st.use(2, 3, day+time.Second, false, nil)
	sess, err := st.s.TouchSession(ctx, hash(1), hash(3), st.start.Add(day+32*time.Second), testPolicy)
	if !errors.Is(err, ErrTokenReused) || sess == nil || sess.User.Email != "theo@example.org" {
		t.Fatalf("reused token: %+v, %v", sess, err)
	}
	st.use(2, 3, day+33*time.Second, false, ErrNotFound)
	st.use(1, 3, day+33*time.Second, false, ErrNotFound)
	st.use(50, 51, day+33*time.Second, true, nil) // another session of the user
}

// A thief may rotate a stolen token many times before its owner is back.
func TestMuchOlderTokenEndsSession(t *testing.T) {
	st := newSessionTest(t)
	for i := byte(1); i <= 5; i++ {
		st.use(i, i+1, time.Duration(i)*day, true, nil)
	}
	st.use(6, 7, 5*day+time.Second, false, nil)
	st.use(1, 7, 5*day+time.Minute, false, ErrTokenReused)
	st.use(6, 7, 5*day+time.Minute, false, ErrNotFound)
}

func TestLostReply(t *testing.T) {
	st := newSessionTest(t)
	st.use(1, 2, day, true, nil) // the reply with token 2 is lost
	st.use(1, 3, day+time.Hour, true, nil)
	st.use(3, 4, day+time.Hour+time.Second, false, nil)
	// Token 2 was delivered after all, to someone else than token 3.
	st.use(2, 4, day+2*time.Hour, false, ErrTokenReused)
	st.use(3, 4, day+2*time.Hour, false, ErrNotFound)
}

func TestDeleteSessionByReplacedToken(t *testing.T) {
	st := newSessionTest(t)
	st.use(1, 2, day, true, nil)
	if err := st.s.DeleteSession(context.Background(), hash(1)); err != nil {
		t.Fatal(err)
	}
	st.use(2, 3, day+time.Second, false, ErrNotFound)
}

func TestSessionsListAndDeleteOthers(t *testing.T) {
	ctx := context.Background()
	st := newSessionTest(t)
	st.create(10, true)
	st.create(20, false)
	other, _ := st.s.CreateUser(ctx, "other@example.org", "x", RoleAdmin, nil, st.start)
	if err := st.s.CreateSession(ctx, NewSession{TokenHash: hash(30), UserID: other.ID, Remembered: true}, st.start); err != nil {
		t.Fatal(err)
	}

	now := st.start.Add(2 * time.Hour)
	cur, err := st.s.TouchSession(ctx, hash(1), hash(2), now, testPolicy)
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.s.Sessions(ctx, st.user.ID, now, testPolicy)
	if err != nil || len(list) != 2 || list[0].ID != cur.ID || list[0].IP != "10.8.0.4" {
		t.Fatalf("sessions, without the idle one: %+v, %v", list, err)
	}

	if n, err := st.s.DeleteOtherSessions(ctx, st.user.ID, cur.ID); err != nil || n != 2 {
		t.Errorf("ended %d sessions, %v", n, err)
	}
	st.use(1, 2, 2*time.Hour, false, nil)
	st.use(10, 2, 2*time.Hour, false, ErrNotFound)
	st.use(30, 2, 2*time.Hour, false, nil)
}

func TestDeleteExpiredSessions(t *testing.T) {
	ctx := context.Background()
	st := newSessionTest(t)
	st.create(2, false)
	count := func() (sessions, tokens int) {
		st.s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM session_tokens)`).Scan(&sessions, &tokens)
		return
	}
	st.s.DeleteExpiredSessions(ctx, st.start.Add(time.Hour-time.Second), testPolicy)
	if n, _ := count(); n != 2 {
		t.Errorf("before an hour: %d sessions", n)
	}
	st.s.DeleteExpiredSessions(ctx, st.start.Add(time.Hour), testPolicy)
	if n, tokens := count(); n != 1 || tokens != 1 {
		t.Errorf("after an hour: %d sessions, %d tokens", n, tokens)
	}
	st.s.DeleteExpiredSessions(ctx, st.start.Add(7*day), testPolicy)
	if n, tokens := count(); n != 0 || tokens != 0 {
		t.Errorf("after 7 days: %d sessions, %d tokens", n, tokens)
	}
}

func TestSchemaSessions(t *testing.T) {
	ctx := context.Background()
	st := newSessionTest(t)
	now := unix(st.start)
	var id string
	st.s.db.QueryRowContext(ctx, `SELECT id FROM sessions`).Scan(&id)
	for name, tc := range map[string]struct {
		query string
		args  []any
		want  string
	}{
		"unknown user":    {insertSession, []any{newID(), newID(), now, now, 0, "", ""}, "FOREIGN KEY"},
		"remembered = 2":  {insertSession, []any{newID(), st.user.ID, now, now, 2, "", ""}, "CHECK"},
		"long user agent": {insertSession, []any{newID(), st.user.ID, now, now, 0, "", strings.Repeat("x", 513)}, "CHECK"},
		"short hash":      {insertSessionToken, []any{[]byte("short"), id, now}, "CHECK"},
		"repeated token":  {insertSessionToken, []any{hash(1), id, now}, "UNIQUE"},
		"unknown session": {insertSessionToken, []any{hash(9), newID(), now}, "FOREIGN KEY"},
	} {
		if _, err := st.s.db.ExecContext(ctx, tc.query, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

// Upgrading keeps the users and ends their sessions.
func TestSessionsMigration(t *testing.T) {
	ctx := context.Background()
	before := fstest.MapFS{}
	names, _ := fs.Glob(migrationFiles, "migrations/000[1-3]_*.sql")
	for _, n := range names {
		data, _ := migrationFiles.ReadFile(n)
		before[n] = &fstest.MapFile{Data: data}
	}
	s := rawStore(t, filepath.Join(t.TempDir(), "test.db"))
	if err := s.migrate(ctx, before); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, "theo@example.org", "x", RoleAdmin, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions VALUES (?, ?, 1, 1, 2)`, hash(1), u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx, migrationFiles); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByID(ctx, u.ID); err != nil {
		t.Errorf("user lost: %v", err)
	}
	if list, err := s.Sessions(ctx, u.ID, time.Unix(1, 0), testPolicy); err != nil || len(list) != 0 {
		t.Errorf("sessions: %+v, %v", list, err)
	}
}
