package store

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// Upgrading keeps the alerts already raised and sent.
func TestReportLimitsMigration(t *testing.T) {
	ctx := context.Background()
	before := fstest.MapFS{}
	names, _ := fs.Glob(migrationFiles, "migrations/000[1-4]_*.sql")
	for _, n := range names {
		data, _ := migrationFiles.ReadFile(n)
		before[n] = &fstest.MapFile{Data: data}
	}
	s := rawStore(t, filepath.Join(t.TempDir(), "test.db"))
	if err := s.migrate(ctx, before); err != nil {
		t.Fatal(err)
	}
	id := newID()
	if _, err := s.db.ExecContext(ctx, insertAgent, id, []byte(newKey(t)), "web-01", "v1", 1, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO alerts VALUES (?, 'stale', '', 10, 20), (?, 'emergency', 'CVE-2026-0001', 30, NULL)`, id, id); err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx, migrationFiles); err != nil {
		t.Fatal(err)
	}
	got, err := s.Alerts(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("alerts: %+v, %v", got, err)
	}
	for _, a := range got {
		if a.AgentID != id || (a.Kind == AlertStale) != (a.NotifiedAt != nil) {
			t.Errorf("alert changed: %+v", a)
		}
	}

	now := time.Now()
	if err := s.RaiseAlert(ctx, &Alert{AgentID: id, Kind: AlertRefused, RaisedAt: now}); err != nil {
		t.Errorf("refused alert: %v", err)
	}
	for _, tt := range []struct {
		query string
		args  []any
	}{
		{insertAlert, []any{id, "refused", "CVE-2026-0001", unix(now)}},
		{`UPDATE agents SET refused_reason = 'because'`, nil},
		{`UPDATE latest_reports SET match_attempts = -1`, nil},
	} {
		if strings.Contains(tt.query, "latest_reports") {
			if err := s.RecordReport(ctx, id, 1, make([]byte, 32), now, "v1", []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.db.ExecContext(ctx, tt.query, tt.args...); err == nil || !strings.Contains(err.Error(), "CHECK") {
			t.Errorf("%s: %v", tt.query, err)
		}
	}
}
