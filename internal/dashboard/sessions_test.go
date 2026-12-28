package dashboard

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/theo-mazars/best-before/internal/dashboard/auth"
)

const firefoxMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0"

func responseCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// loginAs logs in from Firefox with "Keep me logged in" ticked or not, in a
// browser that may already have a session.
func (tw *testWeb) loginAs(email string, remember bool, existing *http.Cookie) *http.Cookie {
	tw.t.Helper()
	tw.now = tw.now.Add(30 * time.Second)
	rec := tw.json(http.MethodPost, "/api/ui/login", map[string]any{"email": email, "password": testPassword, "remember": remember}, nil)
	if rec.Code != http.StatusNoContent {
		tw.t.Fatalf("password: HTTP %d %s", rec.Code, rec.Body)
	}
	body := `{"code":"` + auth.TOTPCodeAt(tw.secret, tw.now) + `"}`
	req := httptest.NewRequest(http.MethodPost, "https://dashboard.test/api/ui/login/code", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", firefoxMac)
	req.AddCookie(rec.Result().Cookies()[0])
	if existing != nil {
		req.AddCookie(existing)
	}
	rec = httptest.NewRecorder()
	tw.mux.ServeHTTP(rec, req)
	c := responseCookie(rec, sessionCookie)
	if rec.Code != http.StatusNoContent || c == nil {
		tw.t.Fatalf("code: HTTP %d %s", rec.Code, rec.Body)
	}
	return c
}

func (tw *testWeb) get(c *http.Cookie, want int) *httptest.ResponseRecorder {
	tw.t.Helper()
	rec := tw.do(http.MethodGet, "/api/ui/session", nil, c)
	if rec.Code != want {
		tw.t.Fatalf("HTTP %d, want %d: %s", rec.Code, want, rec.Body)
	}
	return rec
}

func TestKeepMeLoggedIn(t *testing.T) {
	tw := newTestWeb(t, "")
	unticked := tw.loginAs("admin@example.org", false, nil)
	if unticked.MaxAge != 0 || !unticked.Expires.IsZero() {
		t.Errorf("unticked cookie outlives the browser: %+v", unticked)
	}
	ticked := tw.loginAs("admin@example.org", true, nil)
	if ticked.MaxAge != 30*24*3600 || !ticked.Secure || !ticked.HttpOnly || ticked.SameSite != http.SameSiteStrictMode {
		t.Errorf("ticked cookie: %+v", ticked)
	}

	tw.now = tw.now.Add(time.Hour)
	tw.get(unticked, http.StatusUnauthorized)
	tw.get(ticked, http.StatusOK)
}

func TestSessionCookieRotation(t *testing.T) {
	tw := newTestWeb(t, "")
	var log bytes.Buffer
	tw.w.log = slog.New(slog.NewTextHandler(&log, nil))

	old := tw.loginAs("admin@example.org", true, nil)
	if c := responseCookie(tw.get(old, http.StatusOK), sessionCookie); c != nil {
		t.Errorf("fresh token replaced: %+v", c)
	}
	tw.now = tw.now.Add(24 * time.Hour)
	next := responseCookie(tw.get(old, http.StatusOK), sessionCookie)
	if next == nil || next.Value == old.Value || !next.Secure || !next.HttpOnly || next.SameSite != http.SameSiteStrictMode {
		t.Fatalf("replaced cookie: %+v", next)
	}
	// Times are stored in whole seconds.
	if left := 29 * 24 * 3600; next.MaxAge > left || next.MaxAge < left-1 {
		t.Errorf("rotation moved the absolute expiry: Max-Age %d", next.MaxAge)
	}
	tw.get(next, http.StatusOK)
	tw.get(old, http.StatusOK) // a request already on its way
	if strings.Contains(log.String(), "stolen") {
		t.Errorf("false alarm: %s", &log)
	}

	tw.now = tw.now.Add(time.Minute)
	if c := responseCookie(tw.get(old, http.StatusUnauthorized), sessionCookie); c == nil || c.MaxAge >= 0 {
		t.Errorf("cookie not cleared: %+v", c)
	}
	tw.get(next, http.StatusUnauthorized)
	if n := strings.Count(log.String(), "stolen"); n != 1 || !strings.Contains(log.String(), "admin@example.org") {
		t.Errorf("%d warnings: %s", n, &log)
	}
	for _, c := range []*http.Cookie{old, next} {
		if strings.Contains(log.String(), c.Value) {
			t.Error("the log shows a session token")
		}
	}
}

func TestLogoutWithReplacedCookie(t *testing.T) {
	tw := newTestWeb(t, "")
	old := tw.loginAs("admin@example.org", true, nil)
	tw.now = tw.now.Add(24 * time.Hour)
	next := responseCookie(tw.get(old, http.StatusOK), sessionCookie)
	if rec := tw.json(http.MethodPost, "/api/ui/logout", nil, old); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: HTTP %d", rec.Code)
	}
	tw.get(next, http.StatusUnauthorized)
}

func TestNewLoginEndsBrowsersSession(t *testing.T) {
	tw := newTestWeb(t, "")
	first := tw.loginAs("admin@example.org", true, nil)
	elsewhere := tw.loginAs("admin@example.org", true, nil)
	second := tw.loginAs("admin@example.org", true, first)
	tw.get(first, http.StatusUnauthorized)
	tw.get(second, http.StatusOK)
	tw.get(elsewhere, http.StatusOK)
}

func TestSessionsList(t *testing.T) {
	tw := newTestWeb(t, "")
	if rec := tw.do(http.MethodGet, "/api/ui/sessions", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: HTTP %d", rec.Code)
	}
	if rec := tw.do(http.MethodDelete, "/api/ui/sessions/others", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("ending sessions without one: HTTP %d", rec.Code)
	}

	other := tw.loginAs("admin@example.org", false, nil)
	current := tw.loginAs("admin@example.org", true, nil)
	rec := tw.do(http.MethodGet, "/api/ui/sessions", nil, current)
	var rows []sessionRow
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &rows) != nil || len(rows) != 2 {
		t.Fatalf("sessions: HTTP %d %s", rec.Code, rec.Body)
	}
	if r := rows[0]; !r.Current || rows[1].Current || r.Browser != "Firefox on macOS" || r.IP != "192.0.2.1" ||
		r.ExpiresAt.Sub(r.LastSeenAt) != 7*24*time.Hour {
		t.Errorf("sessions: %+v", rows)
	}
	h := hashToken(current.Value)
	for _, s := range []string{current.Value, other.Value, hex.EncodeToString(h), base64.StdEncoding.EncodeToString(h), "Mozilla", "asswordHash", "totp", "TOTP"} {
		if strings.Contains(rec.Body.String(), s) {
			t.Errorf("sessions show %q", s)
		}
	}

	if rec := tw.do(http.MethodDelete, "/api/ui/sessions/others", nil, current, "Sec-Fetch-Site", "cross-site"); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site: HTTP %d", rec.Code)
	}
	tw.get(other, http.StatusOK)
	if rec := tw.do(http.MethodDelete, "/api/ui/sessions/others", nil, current); rec.Code != http.StatusNoContent {
		t.Errorf("ending the others: HTTP %d %s", rec.Code, rec.Body)
	}
	tw.get(other, http.StatusUnauthorized)
	tw.get(current, http.StatusOK)
}

func TestBrowserName(t *testing.T) {
	const webkit = "AppleWebKit/537.36 (KHTML, like Gecko) "
	for ua, want := range map[string]string{
		firefoxMac: "Firefox on macOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + "Chrome/140.0.0.0 Safari/537.36":                                              "Chrome on Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + "Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0":                                "Edge on Windows",
		"Mozilla/5.0 (X11; Linux x86_64) " + webkit + "Chrome/140.0.0.0 Safari/537.36 OPR/120.0.0.0":                                          "Opera on Linux",
		"Mozilla/5.0 (Linux; Android 10; K) " + webkit + "Chrome/140.0.0.0 Mobile Safari/537.36":                                              "Chrome on Android",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile Safari/604.1":    "Safari on iOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.0.0 Mobile Safari/604.1": "Chrome on iOS",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15":               "Safari on macOS",
		"curl/8.7.1": "Unknown browser",
		"":           "Unknown browser",
	} {
		if got := browserName(ua); got != want {
			t.Errorf("%q: got %q, want %q", ua, got, want)
		}
	}
	if got := cleanUserAgent(strings.Repeat("é", 400) + "\xff"); len(got) > maxUserAgent || !strings.HasPrefix(got, "é") {
		t.Errorf("cleaned to %d bytes", len(got))
	}
}
