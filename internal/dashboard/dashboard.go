// Package dashboard implements bestbefore, the central service. It receives
// signed reports from agents, stores them in SQLite, matches inventories
// against vulnerability data (Grype, CISA KEV, endoflife.date, Ubuntu
// security data), serves the web UI and sends alerts and digests.
//
// Every agent report is untrusted input.
package dashboard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/theo-mazars/best-before/internal/config"
	"github.com/theo-mazars/best-before/internal/dashboard/store"
	"github.com/theo-mazars/best-before/internal/dashboard/vulns"
	"github.com/theo-mazars/best-before/internal/protocol"
)

const DefaultConfigPath = "/etc/bestbefore/dashboard.conf"

// ExampleConfig documents every setting; the .deb installs it as the default
// configuration.
//
//go:embed dashboard.conf
var ExampleConfig string

var configKeys = []string{"listen", "public_url", "data_dir", "tls", "tls_cert", "tls_key", "trusted_proxies", "stale_after", "max_report_size", "session_lifetime", "session_idle"}

const (
	TLSBuiltin = "builtin" // self-signed, generated in the data directory
	TLSFiles   = "files"
	TLSOff     = "off"   // loopback only, behind a reverse proxy on the same machine
	TLSProxy   = "proxy" // any address, behind a reverse proxy that terminates TLS
)

type Config struct {
	Listen    string
	PublicURL string
	DataDir   string
	TLS       string
	TLSCert   string
	TLSKey    string
	// TrustedProxies are the reverse proxies whose forwarded headers are
	// believed, with tls = proxy.
	TrustedProxies []netip.Prefix
	StaleAfter     time.Duration
	// MaxReportSize is the largest report accepted, in bytes.
	MaxReportSize int
	// SessionLifetime and SessionIdle limit the sessions of users who chose to
	// stay logged in; the others have fixed, shorter limits.
	SessionLifetime time.Duration
	SessionIdle     time.Duration
}

func LoadConfig(path string) (Config, error) {
	v, err := config.Load(path, configKeys...)
	if err != nil {
		return Config{}, err
	}
	c := Config{
		Listen:    v.Get("listen", "127.0.0.1:8443"),
		PublicURL: v.Get("public_url", ""),
		DataDir:   v.Get("data_dir", "/var/lib/bestbefore"),
		TLS:       v.Get("tls", TLSBuiltin),
		TLSCert:   v.Get("tls_cert", ""),
		TLSKey:    v.Get("tls_key", ""),
	}
	if c.TrustedProxies, err = parseTrustedProxies(v.Get("trusted_proxies", "")); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if c.StaleAfter, err = time.ParseDuration(v.Get("stale_after", "48h")); err != nil || c.StaleAfter <= 0 {
		return Config{}, fmt.Errorf("%s: stale_after must be a duration such as 48h", path)
	}
	if c.MaxReportSize, err = parseReportSize(v.Get("max_report_size", "8MB")); err != nil {
		return Config{}, fmt.Errorf("%s: max_report_size %w", path, err)
	}
	if c.SessionLifetime, err = durationBetween(v.Get("session_lifetime", "720h"), browserLifetime, 90*24*time.Hour); err != nil {
		return Config{}, fmt.Errorf("%s: session_lifetime %w", path, err)
	}
	if c.SessionIdle, err = durationBetween(v.Get("session_idle", "168h"), browserIdle, 30*24*time.Hour); err != nil {
		return Config{}, fmt.Errorf("%s: session_idle %w", path, err)
	}
	if err := c.validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func durationBetween(s string, min, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < min || d > max {
		return 0, fmt.Errorf("must be a duration from %.0fh to %.0fh", min.Hours(), max.Hours())
	}
	return d, nil
}

// parseReportSize reads a size in MB (2^20 bytes). 20 is about what agents
// can send in one message, once encrypted and encoded.
func parseReportSize(s string) (int, error) {
	n, ok := strings.CutSuffix(s, "MB")
	mb, err := strconv.Atoi(strings.TrimSpace(n))
	if !ok || err != nil || mb < 1 || mb > 20 {
		return 0, errors.New("must be a size from 1MB to 20MB")
	}
	return mb << 20, nil
}

func (c Config) validate() error {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.PublicURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("public_url must be an https:// URL (or http:// for local testing)")
		}
	}
	if len(c.TrustedProxies) > 0 && c.TLS != TLSProxy {
		return errors.New("trusted_proxies only applies with tls = proxy")
	}
	switch c.TLS {
	case TLSProxy:
	case TLSBuiltin:
	case TLSFiles:
		if c.TLSCert == "" || c.TLSKey == "" {
			return errors.New("tls = files needs tls_cert and tls_key")
		}
	case TLSOff:
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("tls = off is only allowed on a loopback address, behind a reverse proxy on the same machine")
		}
	default:
		return fmt.Errorf("tls must be %s, %s, %s or %s", TLSBuiltin, TLSFiles, TLSProxy, TLSOff)
	}
	return nil
}

func Run(ctx context.Context, c Config, log *slog.Logger) error {
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return err
	}
	key, err := loadOrCreateIdentity(filepath.Join(c.DataDir, "identity.key"))
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, filepath.Join(c.DataDir, "bestbefore.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	tlsConfig, builtinCert, err := c.tlsConfig()
	if err != nil {
		return err
	}
	identity, err := protocol.NewIdentity(key, builtinCert)
	if err != nil {
		return err
	}

	db := vulns.Open(filepath.Join(c.DataDir, "vulnerability-db"), log)
	defer db.Close()
	secrets := newSealer(key)
	alerts := newAlerter(st, secrets, c, log, time.Now)
	match := newMatching(db, st, log, time.Now)
	match.matched = alerts.poke
	// Stopping waits for the matching in progress, so that it is not mistaken
	// for one that killed the dashboard.
	ctx, cancel := context.WithCancel(ctx)
	matchEnded := make(chan struct{})
	defer func() {
		cancel()
		<-matchEnded
	}()
	go func() {
		defer close(matchEnded)
		match.run(ctx)
	}()
	go alerts.run(ctx)
	go match.updateLoop(ctx)

	trust := &proxies{trusted: c.TrustedProxies}
	in := &ingest{
		proxies:  trust,
		store:    st,
		key:      key,
		identity: identity,
		log:      log,
		now:      time.Now,
		perIP:    newRateLimiter(30, 2*time.Second, time.Now),
		perAgent: newRateLimiter(10, time.Minute, time.Now),
		reported: match.enqueue,
		refused:  alerts.poke,

		maxReport: c.MaxReportSize,
		reading:   newGate(reportsAtOnce, reportWait),
	}
	ui, err := newWeb(st, db, key, c, trust, log, time.Now)
	if err != nil {
		return err
	}
	ui.alerts = alerts
	go ui.cleanSessions(ctx)
	if code, err := ui.setup.start(ctx, st); err != nil {
		return err
	} else if code != "" {
		log.Warn("no admin yet: open "+setupURL(c)+" and enter this setup code", "setup_code", code)
	}

	mux := http.NewServeMux()
	in.routes(mux)
	ui.routes(mux)

	srv := &http.Server{
		Addr:              c.Listen,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	if c.TLS == TLSProxy && len(c.TrustedProxies) == 0 {
		log.Warn("tls = proxy without trusted_proxies: every visitor appears to come from the proxy, so they share its login rate limit, and the login cookie is not marked Secure. Set trusted_proxies to the proxy's address or network.")
	}
	if strings.HasPrefix(c.PublicURL, "http://") {
		log.Warn("public_url uses plain HTTP: reports stay encrypted and signed, but which servers report and when is visible on the network. Use it for local testing only.")
	}

	errc := make(chan error, 1)
	go func() {
		log.Info("dashboard listening", "address", c.Listen, "tls", c.TLS,
			"fingerprint", fmt.Sprintf("%x", key.Public().Fingerprint()))
		if tlsConfig != nil {
			errc <- srv.ListenAndServeTLS("", "")
		} else {
			errc <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// setupURL says where to find the setup page. Without public_url, an
// unspecified listen address such as 0.0.0.0 is not something to open.
func setupURL(c Config) string {
	if c.PublicURL != "" {
		return strings.TrimSuffix(c.PublicURL, "/") + "/setup"
	}
	scheme := "https"
	if c.TLS == TLSOff || c.TLS == TLSProxy {
		scheme = "http"
	}
	host, port, _ := net.SplitHostPort(c.Listen)
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "<this host>"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/setup"
}

// tlsConfig also returns the builtin certificate, which the identity
// document vouches for.
func (c Config) tlsConfig() (*tls.Config, *x509.Certificate, error) {
	var cert tls.Certificate
	var err error
	switch c.TLS {
	case TLSOff, TLSProxy:
		return nil, nil, nil
	case TLSFiles:
		cert, err = tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
	case TLSBuiltin:
		cert, err = builtinCertificate(c.DataDir, c.PublicURL)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("TLS certificate: %w", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if c.TLS == TLSBuiltin {
		return cfg, cert.Leaf, nil
	}
	return cfg, nil, nil
}

func loadOrCreateIdentity(path string) (*protocol.DashboardKey, error) {
	data, err := readPrivateFile(path)
	if err == nil {
		return protocol.ParseDashboardKey(data)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := protocol.GenerateDashboardKey()
	if err != nil {
		return nil, err
	}
	data, err = key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := writePrivateFile(path, data); err != nil {
		return nil, err
	}
	return key, nil
}

// readPrivateFile refuses, like SSH, a file other users can read.
func readPrivateFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users (mode %v); run: chmod 600 %s", path, info.Mode().Perm(), path)
	}
	return os.ReadFile(path)
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
