package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theo-mazars/best-before/internal/dashboard/notify"
	"github.com/theo-mazars/best-before/internal/dashboard/store"
	"github.com/theo-mazars/best-before/internal/dashboard/vulns"
	"github.com/theo-mazars/best-before/internal/protocol"
	"github.com/theo-mazars/best-before/internal/report"
)

// peakHeap runs f and returns how much the heap in use grew, in MB.
func peakHeap(f func()) uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	start, peak := m.HeapAlloc, uint64(0)
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > start {
				peak = max(peak, m.HeapAlloc-start)
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	f()
	close(stop)
	<-done
	return peak >> 20
}

func (d *testDashboard) agent(k *protocol.AgentKey) *store.Agent {
	d.t.Helper()
	a, err := d.store.AgentByKey(context.Background(), k.Public())
	if err != nil {
		d.t.Fatal(err)
	}
	return a
}

func TestRefusedReports(t *testing.T) {
	d := newTestDashboard(t)
	d.in.maxReport = 1 << 20
	agent := newAgentKey(t)
	expect(t, "enrol", d.enrol(agent, d.newCode().Secret[:]), protocol.Accepted, "")
	refusals := 0
	d.in.refused = func() { refusals++ }

	padded := func(size int) report.Report {
		r := validReport()
		r.Host.Errors = []string{""}
		b, _ := json.Marshal(r)
		r.Host.Errors[0] = strings.Repeat("x", size-len(b))
		return r
	}
	many := validReport()
	many.Host.APT.Installed = make([]report.InstalledPackage, report.MaxPackages+1)
	old := validReport()
	old.SchemaVersion = 99

	for i, tt := range []struct {
		name    string
		payload any
		reason  string // the agent's
		code    string
	}{
		{"too large", padded(1<<20 + 1), "too large", store.RefusedTooLarge},
		{"far too large", padded(4 << 20), "too large", store.RefusedTooLarge},
		{"too many packages", many, "too many entries", store.RefusedTooMany},
		{"not a report", map[string]int{"surprise": 1}, "invalid report", store.RefusedInvalid},
		{"unknown schema", old, "schema version", store.RefusedInvalid},
	} {
		r, _ := d.send("/api/v1/reports", d.sealReport(agent, uint64(i+1), tt.payload))
		expect(t, tt.name, r, protocol.Rejected, tt.reason)
		a := d.agent(agent)
		if a.RefusedAt == nil || a.RefusedReason != tt.code || refusals != i+1 {
			t.Errorf("%s: refused at %v, %q, %d refusals", tt.name, a.RefusedAt, a.RefusedReason, refusals)
		}
		if _, err := d.store.LatestReport(context.Background(), a.ID); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: something was stored: %v", tt.name, err)
		}
	}

	r, _ := d.send("/api/v1/reports", d.sealReport(agent, 10, padded(1<<20)))
	expect(t, "largest allowed", r, protocol.Accepted, "")
	if a := d.agent(agent); a.RefusedAt != nil || a.RefusedReason != "" {
		t.Errorf("still refused: %+v", a)
	}

	// A replayed or a stranger's message is refused, but says nothing about
	// this server's reports.
	r, _ = d.send("/api/v1/reports", d.sealReport(agent, 10, many))
	expect(t, "replay", r, protocol.Rejected, "sequence")
	if a := d.agent(agent); a.RefusedAt != nil {
		t.Error("a replay counted as a refused report")
	}
}

// The message of the security review: 3.5 MB of empty images.
func TestEmptyImagesMemory(t *testing.T) {
	d := newTestDashboard(t)
	agent := newAgentKey(t)
	d.enrol(agent, d.newCode().Secret[:])
	msg := d.sealReport(agent, 1, json.RawMessage(`{"schema_version":1,"docker":{"images":[`+strings.Repeat(`{},`, 1_170_000)+`{}]}}`))
	peak := peakHeap(func() {
		r, _ := d.send("/api/v1/reports", msg)
		expect(t, "empty images", r, protocol.Rejected, "too many entries")
	})
	if peak > 60 {
		t.Errorf("refusing a %d MB message took %d MB", len(msg)>>20, peak)
	}
}

func TestLargestReportMemory(t *testing.T) {
	d := newTestDashboard(t)
	agent := newAgentKey(t)
	d.enrol(agent, d.newCode().Secret[:])
	r := validReport()
	r.Docker = &report.Docker{Available: true}
	for i := range 11 {
		sys := &report.ImageSystem{PackageManager: "dpkg"}
		for j := range report.MaxPackages {
			sys.Packages = append(sys.Packages, report.InstalledPackage{Name: fmt.Sprintf("package-%d", j), Version: "1.2.3-4", Architecture: "amd64", Source: "source", SourceVersion: "1.2.3-4"})
		}
		r.Docker.Images = append(r.Docker.Images, report.Image{ID: fmt.Sprintf("sha256:%064x", i), System: sys})
	}
	msg := d.sealReport(agent, 1, r)
	r = report.Report{}
	peak := peakHeap(func() {
		rep, _ := d.send("/api/v1/reports", msg)
		expect(t, "large report", rep, protocol.Accepted, "")
	})
	if peak > 200 {
		t.Errorf("a %d MB message took %d MB", len(msg)>>20, peak)
	}
}

func TestStrangersTakeNoMemory(t *testing.T) {
	d := newTestDashboard(t)
	// Sealed with a key the dashboard doesn't know, all but the largest size.
	msg := d.sealReport(newAgentKey(t), 1, strings.Repeat("x", 22<<20))
	peak := peakHeap(func() {
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				rec := httptest.NewRecorder()
				d.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/reports", bytes.NewReader(msg)))
				// Still signed: agents believe no other refusal.
				reply, err := protocol.VerifyReply(d.in.key.Public(), msg, rec.Body.Bytes())
				if err != nil || reply.Status != protocol.Rejected || !strings.Contains(reply.Reason, "unknown agent") {
					t.Errorf("reply %+v, %v", reply, err)
				}
			})
		}
		wg.Wait()
	})
	if peak > 30 {
		t.Errorf("12 messages of %d MB took %d MB", len(msg)>>20, peak)
	}
}

// counted notes how much of a body is read.
type counted struct {
	io.Reader
	n int
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.n += n
	return n, err
}

func TestOversizedEnrolmentRefusedEarly(t *testing.T) {
	d := newTestDashboard(t)
	body := &counted{Reader: bytes.NewReader(make([]byte, 30<<20))}
	rec := httptest.NewRecorder()
	d.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/enrol", body))
	if rec.Code != http.StatusRequestEntityTooLarge || body.n > 256<<10 {
		t.Errorf("HTTP %d after %d bytes", rec.Code, body.n)
	}
}

func TestReportsReadAtOnce(t *testing.T) {
	g := newGate(2, 10*time.Millisecond)
	ctx := context.Background()
	a, okA := g.enter(ctx, "a")
	if _, again := g.enter(ctx, "a"); !okA || again {
		t.Error("one agent holds two places")
	}
	b, okB := g.enter(ctx, "b")
	if _, ok := g.enter(ctx, "c"); !okB || ok {
		t.Error("a third report was let in")
	}
	a()
	if c, ok := g.enter(ctx, "c"); !ok {
		t.Error("no place after one was freed")
	} else {
		c()
	}
	b()
}

// A report whose matching kills the dashboard is not matched at every start.
func TestInterruptedMatching(t *testing.T) {
	at := newAlertTest(t)
	body, _ := json.Marshal(testServerReport())
	record := func(seq uint64) {
		t.Helper()
		if err := at.store.RecordReport(at.ctx, at.agent.ID, seq, bytes.Repeat([]byte{byte(seq)}, 32), at.now, "v1", body); err != nil {
			t.Fatal(err)
		}
	}
	matched := func() bool {
		t.Helper()
		m := newMatching(fakeDB{}, at.store, at.al.log, time.Now)
		m.match(at.ctx, at.agent.ID)
		r, err := at.store.Report(at.ctx, at.agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		return r.Matched
	}

	record(1)
	for range store.MaxMatchAttempts { // started, and killed
		if err := at.store.StartMatch(at.ctx, at.agent.ID, 1); err != nil {
			t.Fatal(err)
		}
	}
	if matched() {
		t.Error("matched again after two interruptions")
	}
	record(2)
	if !matched() {
		t.Error("the next report was not matched")
	}

	// A stop while matching is no interruption.
	record(3)
	for range store.MaxMatchAttempts + 1 {
		ctx, cancel := context.WithCancel(at.ctx)
		newMatching(stoppingDB{cancel: cancel}, at.store, at.al.log, time.Now).match(ctx, at.agent.ID)
	}
	if !matched() {
		t.Error("clean stops counted as interruptions")
	}
}

type stoppingDB struct {
	fakeDB
	cancel func()
}

func (s stoppingDB) Match(ctx context.Context, _ *report.Report) (*vulns.Result, error) {
	s.cancel()
	return nil, ctx.Err()
}

func TestMatchingInOrder(t *testing.T) {
	m := newMatching(fakeDB{}, nil, slog.New(slog.DiscardHandler), time.Now)
	for _, id := range []string{"c", "a", "b", "a", "c"} {
		m.enqueue(id)
	}
	if want := []string{"c", "a", "b"}; !slices.Equal(m.pending, want) {
		t.Errorf("pending %v, want %v", m.pending, want)
	}
}

// picky is a webhook that refuses messages containing a text, or over a size.
type picky struct {
	mu   sync.Mutex
	text string
	max  int
	got  []string // titles
	all  int      // requests
}

func (at *alertTest) addPicky(p *picky) {
	at.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.all++
		if (p.text != "" && bytes.Contains(b, []byte(p.text))) || (p.max > 0 && len(b) > p.max) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var m struct{ Title string }
		json.Unmarshal(b, &m)
		p.got = append(p.got, m.Title)
	}))
	at.t.Cleanup(srv.Close)
	at.hook.srv = srv
	at.addHook(true, true)
}

func (p *picky) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	got := p.got
	p.got = nil
	return got
}

// addServer enrols another server, with one report and these findings.
func (at *alertTest) addServer(n byte, hostname string, findings ...vulns.Finding) *store.Agent {
	at.t.Helper()
	at.store.CreateEnrolmentCode(at.ctx, [32]byte{n}, "", at.now, at.now.Add(time.Hour))
	k, _ := protocol.GenerateAgentKey()
	a, err := at.store.RedeemEnrolmentCode(at.ctx, [32]byte{n}, store.NewAgent{PublicKey: k.Public(), Hostname: hostname}, at.now)
	if err != nil {
		at.t.Fatal(err)
	}
	saved := at.agent
	at.agent = a
	at.report(1, findings...)
	at.agent = saved
	return a
}

// One server's text must never keep the others' alerts, or the digest, from
// being sent.
func TestRefusedMessageBlocksNothing(t *testing.T) {
	huge, spam := criticalOnHost, criticalOnHost
	huge.Version = strings.Repeat("9", 600_000)
	spam.Version = "1.0-refuse-me"
	for name, tt := range map[string]struct {
		p       *picky
		finding vulns.Finding
		want    string
	}{
		"size":    {&picky{max: 100_000}, huge, "Emergency on web-01: 1 vulnerability to fix now"},
		"content": {&picky{text: "refuse-me"}, spam, "Emergency on web-01: 1 vulnerability to fix now"},
		// Even the short message is refused.
		"hostname": {&picky{text: "web-01"}, criticalOnHost, ""},
	} {
		t.Run(name, func(t *testing.T) {
			at := newAlertTest(t)
			p := tt.p
			at.addPicky(p)
			at.report(1, tt.finding)
			at.addServer(2, "web-02", criticalOnHost)
			at.check()
			got := p.take()
			if !slices.Contains(got, "Emergency on web-02: 1 vulnerability to fix now") {
				t.Errorf("web-02's alert was not sent: %q", got)
			}
			if tt.want != "" && !slices.Contains(got, tt.want) {
				t.Errorf("web-01's alert was not sent: %q", got)
			}

			// Refused, it waits; a new alert of another server does not.
			before := p.all
			at.addServer(3, "web-03", criticalOnHost)
			at.check()
			if got := p.take(); !slices.Equal(got, []string{"Emergency on web-03: 1 vulnerability to fix now"}) || p.all != before+1 {
				t.Errorf("next check: %q in %d requests", got, p.all-before)
			}

			at.now = time.Date(2026, 11, 9, 8, 0, 0, 0, time.UTC)
			at.check()
			if got := p.take(); !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "Weekly digest: ") }) {
				t.Errorf("no digest: %q", got)
			}
		})
	}
}

// When nothing can be reached, one try is enough for a round.
func TestUnreachableChannel(t *testing.T) {
	at := newAlertTest(t)
	at.addHook(true, false)
	at.hook.srv.Close()
	at.report(1, criticalOnHost)
	at.addServer(2, "web-02", criticalOnHost)
	at.check()
	if len(at.al.held) != 1 {
		t.Errorf("held: %v", at.al.held)
	}
}

func TestRefusedReportAlert(t *testing.T) {
	at := newAlertTest(t)
	at.addHook(true, false)
	at.report(1)
	at.check()
	refuse := func(seq uint64, reason string) {
		t.Helper()
		if err := at.store.RecordRefusal(at.ctx, at.agent.ID, seq, reason, at.now); err != nil {
			t.Fatal(err)
		}
	}

	refuse(2, store.RefusedTooLarge)
	got := at.check()
	if len(got) != 1 || got[0]["title"] != "web-01: report refused" || got[0]["event"] != notify.EventRefused ||
		!strings.Contains(got[0]["text"].(string), "larger than the maximum size (max_report_size)") {
		t.Fatalf("refused: %v", got)
	}
	// Refused again, for days: no other alert, and it is not "stopped".
	for i := range 4 {
		at.now = at.now.Add(24 * time.Hour)
		refuse(uint64(3+i), store.RefusedTooMany)
		if got := at.check(); len(got) != 0 {
			t.Errorf("day %d: %v", i, titles(got))
		}
	}
	// Then silent.
	at.now = at.now.Add(49 * time.Hour)
	if got := at.check(); len(got) != 1 || got[0]["title"] != "web-01 has stopped reporting" {
		t.Errorf("silent: %v", titles(got))
	}

	at.report(10)
	if got := at.check(); len(got) != 1 || got[0]["title"] != "web-01 is reporting again" {
		t.Errorf("accepted: %v", titles(got))
	}

	// Good and bad reports in turn: one alert a day.
	refuse(11, store.RefusedInvalid)
	if got := at.check(); len(got) != 1 {
		t.Errorf("refused days later: %v", titles(got))
	}
	for i := range 5 {
		at.now = at.now.Add(time.Hour)
		at.report(uint64(12 + 2*i))
		at.check()
		at.now = at.now.Add(time.Hour)
		refuse(uint64(13+2*i), store.RefusedInvalid)
		if got := at.check(); len(got) != 0 {
			t.Errorf("round %d: %v", i, titles(got))
		}
	}
	at.now = at.now.Add(24 * time.Hour)
	if got := at.check(); len(got) != 1 || got[0]["title"] != "web-01: report refused" {
		t.Errorf("a day later: %v", titles(got))
	}
}

func TestRefusedReportInDigest(t *testing.T) {
	at := newAlertTest(t)
	at.report(1)
	at.store.RecordRefusal(at.ctx, at.agent.ID, 2, store.RefusedTooMany, at.now)
	s, _ := at.store.AlertSettings(at.ctx)
	s.DigestUpdates = false
	d, err := at.al.buildDigest(at.ctx, s, at.now.Add(-7*24*time.Hour), at.now)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := d.message()
	if d.AllClear() || !strings.Contains(m.Text(), "latest report refused: over the maximum number") {
		t.Errorf("digest:\n%s\n%s", m.Title, m.Text())
	}
}

func TestDigestIsLimited(t *testing.T) {
	at := newAlertTest(t)
	var fs []vulns.Finding
	for i := range 500 {
		f := highOnHost
		f.Vulnerability = fmt.Sprintf("CVE-2026-%d", 10_000+i)
		fs = append(fs, f)
	}
	at.report(1, fs...)
	s, _ := at.store.AlertSettings(at.ctx)
	s.DigestNewMinSeverity = "high"
	d, err := at.al.buildDigest(at.ctx, s, at.now.Add(-7*24*time.Hour), at.now)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := d.message()
	if !strings.Contains(m.Title, "500 new vulnerabilities") {
		t.Errorf("title: %q", m.Title)
	}
	if n := strings.Count(m.Text(), "CVE-2026-"); n > 2*notify.MaxItems || !strings.Contains(m.Text(), "450 more") {
		t.Errorf("%d vulnerabilities listed:\n%.3000s", n, m.Text())
	}
}

func TestRefusedReportOnPages(t *testing.T) {
	tw := newTestWeb(t, "")
	ctx := context.Background()
	tw.addUser("theo@example.org", store.RoleAdmin)
	admin := tw.session("theo@example.org")
	tw.store.CreateEnrolmentCode(ctx, [32]byte{1}, "", tw.now, tw.now.Add(time.Hour))
	key, _ := protocol.GenerateAgentKey()
	a, _ := tw.store.RedeemEnrolmentCode(ctx, [32]byte{1}, store.NewAgent{PublicKey: key.Public(), Hostname: "web-01"}, tw.now)

	check := func(when string) {
		t.Helper()
		for _, s := range []serverSummary{tw.overview(admin)[0], *tw.server(admin, a.ID).Server} {
			if s.Status != statusAttention || s.RefusedAt == nil || s.RefusedReason != refusalText(store.RefusedTooLarge) {
				t.Errorf("%s: %+v", when, s)
			}
		}
	}
	tw.store.RecordRefusal(ctx, a.ID, 1, store.RefusedTooLarge, tw.now)
	check("first report refused")

	r := testServerReport()
	r.Host.APT.Upgradable = nil
	body, _ := json.Marshal(r)
	tw.store.RecordReport(ctx, a.ID, 2, make([]byte, 32), tw.now, "v0.1.0", body)
	newMatching(fakeDB{}, tw.store, slog.New(slog.DiscardHandler), time.Now).match(ctx, a.ID)
	if s := tw.overview(admin)[0]; s.RefusedAt != nil || s.Status != statusOK {
		t.Errorf("accepted: %+v", s)
	}
	tw.store.RecordRefusal(ctx, a.ID, 3, store.RefusedTooLarge, tw.now)
	check("later report refused")
	if tw.server(admin, a.ID).Host == nil {
		t.Error("the last accepted report is gone")
	}
}

func TestAgentCLI(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	cli := &AgentCLI{UserCLI{Config: Config{DataDir: t.TempDir(), StaleAfter: 48 * time.Hour}, Out: &out}}
	st, err := cli.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var ids []string
	for i, host := range []string{"web-01", "db-01", "db-01"} {
		st.CreateEnrolmentCode(ctx, [32]byte{byte(i)}, "", time.Now(), time.Now().Add(time.Hour))
		k, _ := protocol.GenerateAgentKey()
		a, err := st.RedeemEnrolmentCode(ctx, [32]byte{byte(i)}, store.NewAgent{PublicKey: k.Public(), Hostname: host}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, a.ID)
	}
	st.RecordRefusal(ctx, ids[1], 1, store.RefusedTooMany, time.Now())

	if err := cli.List(ctx); err != nil || strings.Count(out.String(), "db-01") != 2 || !strings.Contains(out.String(), "over the maximum number") {
		t.Errorf("list: %v\n%s", err, out.String())
	}
	if err := cli.Revoke(ctx, "db-01", true); err == nil || !strings.Contains(err.Error(), "2 agents") {
		t.Errorf("ambiguous hostname: %v", err)
	}
	if err := cli.Revoke(ctx, "nobody", true); err == nil {
		t.Error("unknown agent revoked")
	}
	for _, name := range []string{"WEB-01", ids[1], "db-01"} { // db-01 is unique once the other is revoked
		if err := cli.Revoke(ctx, name, true); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := cli.Revoke(ctx, ids[0], true); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("revoked twice: %v", err)
	}
	for _, id := range ids {
		if a, _ := st.AgentByID(ctx, id); !a.Revoked() {
			t.Errorf("%s is not revoked", id)
		}
	}
}
