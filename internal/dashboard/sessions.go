package dashboard

import (
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/theo-mazars/best-before/internal/dashboard/store"
)

func (w *web) sessionPolicy() store.SessionPolicy {
	return store.SessionPolicy{
		Browser:     store.SessionLimits{Lifetime: browserLifetime, Idle: browserIdle},
		Remembered:  store.SessionLimits{Lifetime: w.cfg.SessionLifetime, Idle: w.cfg.SessionIdle},
		RotateAfter: tokenLifetime,
		Grace:       tokenGrace,
	}
}

// startSession logs a user in, whatever the method that authenticated them.
// It ends the session this browser already had.
func (w *web) startSession(rw http.ResponseWriter, r *http.Request, userID string, remember bool) error {
	token, now := rand.Text(), w.now()
	err := w.store.CreateSession(r.Context(), store.NewSession{
		TokenHash:  hashToken(token),
		UserID:     userID,
		Remembered: remember,
		IP:         w.proxies.clientIP(r),
		UserAgent:  cleanUserAgent(r.UserAgent()),
	}, now)
	if err != nil {
		return err
	}
	if c, err := r.Cookie(w.cookieName(r)); err == nil {
		if err := w.store.DeleteSession(r.Context(), hashToken(c.Value)); err != nil {
			return err
		}
	}
	w.setSessionCookie(rw, r, token, &store.Session{CreatedAt: now, Remembered: remember})
	return nil
}

func (w *web) setSessionCookie(rw http.ResponseWriter, r *http.Request, token string, sess *store.Session) {
	var maxAge time.Duration // none: the browser drops the cookie when it closes
	if sess.Remembered {
		maxAge = w.sessionPolicy().End(sess).Sub(w.now())
	}
	w.setCookie(rw, r, w.cookieName(r), token, maxAge)
}

// currentSession authenticates a request: it returns its session, or nil if
// there is none. Every way to authenticate goes through here.
func (w *web) currentSession(rw http.ResponseWriter, r *http.Request) (*store.Session, error) {
	c, err := r.Cookie(w.cookieName(r))
	if err != nil {
		return nil, nil
	}
	next := rand.Text()
	sess, err := w.store.TouchSession(r.Context(), hashToken(c.Value), hashToken(next), w.now(), w.sessionPolicy())
	switch {
	case errors.Is(err, store.ErrTokenReused):
		w.log.Warn("session ended: a replaced login cookie was used again, so it was probably stolen",
			"email", sess.User.Email, "session", sess.ID, "remote", w.proxies.clientIP(r))
		w.clearSession(rw, r)
		return nil, nil
	case errors.Is(err, store.ErrNotFound):
		w.clearSession(rw, r)
		return nil, nil
	case err != nil:
		return nil, err
	}
	if sess.Rotated {
		w.setSessionCookie(rw, r, next, sess)
	}
	return sess, nil
}

// apiSession requires a session, of any role.
func (w *web) apiSession(h func(http.ResponseWriter, *http.Request, *store.Session)) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		sess, err := w.currentSession(rw, r)
		switch {
		case err != nil:
			w.apiFail(rw, r, err)
		case sess == nil:
			writeError(rw, http.StatusUnauthorized, "", "Log in first.")
		default:
			h(rw, r, sess)
		}
	})
}

// apiAdmin requires a session of a user with the admin role.
func (w *web) apiAdmin(h func(http.ResponseWriter, *http.Request, *store.User)) http.Handler {
	return w.apiSession(func(rw http.ResponseWriter, r *http.Request, sess *store.Session) {
		if sess.User.Role != store.RoleAdmin {
			writeError(rw, http.StatusForbidden, "", "This page is for administrators only.")
			return
		}
		h(rw, r, &sess.User)
	})
}

func (w *web) apiLogout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(w.cookieName(r)); err == nil {
		if err := w.store.DeleteSession(r.Context(), hashToken(c.Value)); err != nil {
			w.apiFail(rw, r, err)
			return
		}
	}
	w.clearSession(rw, r)
	rw.WriteHeader(http.StatusNoContent)
}

type sessionRow struct {
	ID         string    `json:"id"`
	Current    bool      `json:"current"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	IP         string    `json:"ip"`
	Browser    string    `json:"browser"`
}

func (w *web) sessions(rw http.ResponseWriter, r *http.Request, current *store.Session) {
	policy := w.sessionPolicy()
	list, err := w.store.Sessions(r.Context(), current.User.ID, w.now(), policy)
	if err != nil {
		w.apiFail(rw, r, err)
		return
	}
	rows := make([]sessionRow, 0, len(list))
	for _, s := range list {
		rows = append(rows, sessionRow{
			ID: s.ID, Current: s.ID == current.ID,
			CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt, ExpiresAt: policy.Expires(&s),
			IP: s.IP, Browser: browserName(s.UserAgent),
		})
	}
	writeJSON(rw, http.StatusOK, rows)
}

func (w *web) endOtherSessions(rw http.ResponseWriter, r *http.Request, current *store.Session) {
	n, err := w.store.DeleteOtherSessions(r.Context(), current.User.ID, current.ID)
	if err != nil {
		w.apiFail(rw, r, err)
		return
	}
	w.log.Info("other sessions ended", "email", current.User.Email, "sessions", n, "remote", w.proxies.clientIP(r))
	rw.WriteHeader(http.StatusNoContent)
}

const maxUserAgent = 512

func cleanUserAgent(ua string) string {
	return strings.ToValidUTF8(ua[:min(len(ua), maxUserAgent)], "")
}

// browserName describes a user agent, e.g. "Firefox on macOS". It is only a
// hint to recognise a session by: browsers can claim to be anything.
func browserName(ua string) string {
	// Most browsers also name the ones they imitate: the order matters.
	browser := firstMatch(ua, [][2]string{
		{"Edg", "Edge"}, {"OPR/", "Opera"}, {"SamsungBrowser/", "Samsung Internet"},
		{"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"},
		{"Chrome/", "Chrome"}, {"CriOS/", "Chrome"}, {"Safari/", "Safari"},
	})
	system := firstMatch(ua, [][2]string{
		{"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Android", "Android"}, {"Windows", "Windows"},
		{"Macintosh", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"},
	})
	switch {
	case browser == "":
		return "Unknown browser"
	case system == "":
		return browser
	}
	return browser + " on " + system
}

func firstMatch(s string, names [][2]string) string {
	for _, n := range names {
		if strings.Contains(s, n[0]) {
			return n[1]
		}
	}
	return ""
}
