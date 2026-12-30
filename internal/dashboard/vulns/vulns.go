// Package vulns matches the inventories agents report against the Grype
// vulnerability database, which the dashboard downloads and keeps current.
//
// Host and image packages are matched against their distribution's own
// security data (Ubuntu, Debian, Alpine), so that backported fixes are
// recognised. Software reported through *_VERSION variables is matched by
// CPE against the NVD's data, which is noisier.
package vulns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/stock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	syftPkg "github.com/anchore/syft/syft/pkg"

	"github.com/theo-mazars/best-before/internal/report"
	"github.com/theo-mazars/best-before/internal/version"
)

// TargetHost is the target of findings on the server itself; image findings
// use the image ID.
const TargetHost = "host"

// Kinds of finding.
const (
	KindPackage  = "package"  // from a package manager's records
	KindSoftware = "software" // from a *_VERSION variable
)

// Finding is one vulnerability in one package of one target.
type Finding struct {
	Target         string
	Package        string
	Version        string
	Kind           string
	Vulnerability  string
	Severity       string // critical, high, medium, low, negligible or unknown
	CVSS           float64
	FixVersions    []string
	KnownExploited bool
	URL            string
}

// Fixable reports whether a fixed version exists. Findings without one are
// silent: shown, but never counted in a server's status or alerted on.
func (f Finding) Fixable() bool { return len(f.FixVersions) > 0 }

// ErrNotReady is returned before a database has been downloaded.
var ErrNotReady = errors.New("the vulnerability database is not ready yet")

// Status describes the database in use.
type Status struct {
	Ready bool
	// Built is when Anchore built the database in use.
	Built time.Time
	// LastError is the last failure to update or load, cleared on success.
	LastError string
}

// DB is the vulnerability database. It is safe for concurrent use, and can
// be updated while matching continues on the previous version.
type DB struct {
	dir string
	log *slog.Logger

	// mu guards the database in use: matching holds it, for minutes on a
	// large report, and a reload waits for it.
	mu       sync.RWMutex
	provider vulnerability.Provider
	reader   v6.Reader // to ask which distributions the database covers

	// statusMu guards status alone, so that pages asking for it never wait
	// for matching.
	statusMu sync.Mutex
	status   Status
}

// Open uses the database in dir, if one has been downloaded. It never
// touches the network; call Update for that.
func Open(dir string, log *slog.Logger) *DB {
	db := &DB{dir: dir, log: log}
	if err := db.reload(); err != nil && !errors.Is(err, v6.ErrDBDoesNotExist) {
		db.log.Warn("vulnerability database unusable; it will be downloaded again", "error", err)
	}
	return db
}

func (db *DB) configs() (v6dist.Config, v6inst.Config) {
	id := clio.Identification{Name: "bestbefore", Version: version.Version}
	dist := v6dist.DefaultConfig()
	dist.ID = id
	inst := v6inst.DefaultConfig(id)
	inst.DBRootDir = db.dir
	// Checks are scheduled by the dashboard, not throttled by Grype.
	inst.UpdateCheckMaxFrequency = 0
	return dist, inst
}

// Update downloads a newer database if there is one and switches to it. It
// reports whether the database changed. Matching continues on the previous
// database while the new one downloads.
func (db *DB) Update(ctx context.Context) (bool, error) {
	dist, inst := db.configs()
	client, err := v6dist.NewClient(dist)
	if err != nil {
		return false, db.failed(err)
	}
	cur, err := v6inst.NewCurator(inst, client)
	if err != nil {
		return false, db.failed(err)
	}
	updated, err := cur.Update()
	if err != nil {
		return false, db.failed(fmt.Errorf("updating the vulnerability database: %w", err))
	}
	if !updated && db.Status().Ready {
		db.statusMu.Lock()
		db.status.LastError = ""
		db.statusMu.Unlock()
		return false, nil
	}
	if err := db.reload(); err != nil {
		return false, db.failed(err)
	}
	return true, nil
}

func (db *DB) failed(err error) error {
	db.statusMu.Lock()
	db.status.LastError = err.Error()
	db.statusMu.Unlock()
	return err
}

// reload opens the database on disk and replaces the one in use.
func (db *DB) reload() error {
	dist, inst := db.configs()
	client, err := v6dist.NewClient(dist)
	if err != nil {
		return err
	}
	cur, err := v6inst.NewCurator(inst, client)
	if err != nil {
		return err
	}
	// Status checks the database's age and integrity.
	status := cur.Status()
	if status.Error != nil {
		return status.Error
	}
	reader, err := cur.Reader()
	if err != nil {
		return fmt.Errorf("opening the vulnerability database: %w", err)
	}
	db.mu.Lock()
	old := db.provider
	db.provider = v6.NewVulnerabilityProvider(reader)
	db.reader = reader
	db.mu.Unlock()
	db.statusMu.Lock()
	db.status = Status{Ready: true, Built: status.Built.UTC()}
	db.statusMu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

// covers reports whether the database has security data for a
// distribution, directly or through an alias (e.g. Rocky Linux uses RHEL's).
// Without it, matching finds nothing, which must not pass for "clean".
func (db *DB) covers(d *distro.Distro) (bool, error) {
	oss, err := db.reader.GetOperatingSystems(v6.OSSpecifier{
		Name:             d.Name(),
		MajorVersion:     d.MajorVersion(),
		MinorVersion:     d.MinorVersion(),
		RemainingVersion: d.RemainingVersion(),
		LabelVersion:     d.LabelVersion(),
	})
	if errors.Is(err, v6.ErrMissingOSIdentification) {
		return false, nil
	}
	return len(oss) > 0, err
}

func (db *DB) Status() Status {
	db.statusMu.Lock()
	defer db.statusMu.Unlock()
	return db.status
}

func (db *DB) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.provider == nil {
		return nil
	}
	err := db.provider.Close()
	db.provider = nil
	db.reader = nil
	db.statusMu.Lock()
	db.status.Ready = false
	db.statusMu.Unlock()
	return err
}

// Result is what matching found in a report.
type Result struct {
	Findings []Finding
	// Unchecked says why a target's packages could not be checked, by
	// target. Such a target is never shown as clean.
	Unchecked map[string]string
}

// Limits on matching one report, so that a server cannot use up the
// dashboard's memory or keep the others waiting. A target over them is not
// checked, and says so. Real servers have up to about 55,000 findings, nearly
// all of them in the host's kernel packages, and take 4 minutes.
const (
	maxFindings      = 200_000
	maxImageFindings = 50_000
	maxMatchTime     = 20 * time.Minute
)

var (
	errTooManyFindings = errors.New("too many vulnerabilities")
	errTooLong         = errors.New("checking this server takes too long")
)

// Match returns the vulnerabilities in a report: its host packages and, for
// each image, its packages and known software.
func (db *DB) Match(ctx context.Context, r *report.Report) (*Result, error) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.provider == nil {
		return nil, ErrNotReady
	}
	m := grype.VulnerabilityMatcher{
		VulnerabilityProvider: db.provider,
		Matchers:              matcher.NewDefaultMatchers(matcher.Config{Stock: stock.MatcherConfig{UseCPEs: true}}),
		NormalizeByCVE:        true,
	}
	ts := targets(r)
	for i := range ts {
		t := &ts[i]
		if t.context.Distro != nil && t.hasKind(KindPackage) {
			ok, err := db.covers(t.context.Distro)
			if err != nil {
				return nil, err
			}
			if !ok {
				t.uncheckable("the vulnerability database has no security data for " + t.context.Distro.String())
				t.keepOnly(KindSoftware)
			}
		}
	}
	return matchTargets(ctx, ts, maxMatchTime, func(ctx context.Context, t *target, p pkg.Package) ([]match.Match, error) {
		found, _, err := m.FindMatchesContext(ctx, []pkg.Package{p}, t.context)
		if err != nil {
			return nil, err
		}
		return found.Sorted(), nil
	})
}

// matchTargets matches targets within the limits. Packages are matched one by
// one, as Grype's matches take far more memory than findings: its rules that
// span packages need to know which files each one owns, which agents don't
// report.
func matchTargets(ctx context.Context, ts []target, limit time.Duration, find func(context.Context, *target, pkg.Package) ([]match.Match, error)) (*Result, error) {
	res := &Result{Findings: []Finding{}, Unchecked: map[string]string{}}
	timed, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for i := range ts {
		t := &ts[i]
		room := maxFindings - len(res.Findings)
		if t.id != TargetHost {
			room = min(room, maxImageFindings)
		}
		c := newCollector(t)
		err := func() error {
			for _, p := range t.packages {
				if timed.Err() != nil {
					return errTooLong
				}
				found, err := find(timed, t, p)
				if err != nil {
					if timed.Err() != nil {
						return errTooLong
					}
					return err
				}
				if c.add(found); len(c.byKey) > room {
					return errTooManyFindings
				}
			}
			return nil
		}()
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.Is(err, errTooManyFindings), errors.Is(err, errTooLong):
			t.uncheckable(err.Error())
		case err != nil:
			return nil, fmt.Errorf("matching %s: %w", t.id, err)
		default:
			res.Findings = append(res.Findings, c.findings()...)
		}
		if t.unchecked != "" {
			res.Unchecked[t.id] = t.unchecked
		}
	}
	return res, nil
}

// collector turns a target's matches into findings.
type collector struct {
	t            *target
	byKey        map[string]Finding
	fromPackages map[string]bool
}

func newCollector(t *target) *collector {
	return &collector{t: t, byKey: map[string]Finding{}, fromPackages: map[string]bool{}}
}

func (c *collector) add(matches []match.Match) {
	t := c.t
	for _, m := range matches {
		kind := t.kinds[m.Package.ID]
		f := Finding{
			Target:        t.id,
			Package:       cmp.Or(t.names[m.Package.ID], m.Package.Name),
			Version:       m.Package.Version,
			Kind:          kind,
			Vulnerability: m.Vulnerability.ID,
			Severity:      "unknown",
		}
		if m.Vulnerability.Fix.State == vulnerability.FixStateFixed {
			f.FixVersions = slices.Compact(slices.Sorted(slices.Values(m.Vulnerability.Fix.Versions)))
			if m.Package.Type == syftPkg.GoModulePkg {
				f.FixVersions = withoutPreReleases(f.FixVersions)
			}
		}
		if md := m.Vulnerability.Metadata; md != nil {
			if s := strings.ToLower(md.Severity); s != "" {
				f.Severity = s
			}
			for _, c := range md.Cvss {
				f.CVSS = max(f.CVSS, c.Metrics.BaseScore)
			}
			f.KnownExploited = len(md.KnownExploited) > 0
			f.URL = md.DataSource
		}
		key := f.Package + "\x00" + f.Vulnerability
		if prev, ok := c.byKey[key]; ok {
			f = merge(prev, f)
		}
		c.byKey[key] = f
		if kind == KindPackage {
			c.fromPackages[f.Vulnerability] = true
		}
	}
}

func (c *collector) findings() []Finding {
	out := make([]Finding, 0, len(c.byKey))
	for _, f := range c.byKey {
		// A distribution's data beats a CPE match for the same vulnerability.
		if f.Kind == KindSoftware && c.fromPackages[f.Vulnerability] {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Vulnerability < out[j].Vulnerability
	})
	return out
}

// merge combines two matches of one vulnerability in one package, e.g. by
// two CPEs, or in two versions installed side by side: the lowest version
// is named, the worse assessment wins, and every fix is kept.
func merge(a, b Finding) Finding {
	a.Version = min(a.Version, b.Version)
	a.CVSS = max(a.CVSS, b.CVSS)
	a.KnownExploited = a.KnownExploited || b.KnownExploited
	if severityRank[b.Severity] > severityRank[a.Severity] {
		a.Severity = b.Severity
	}
	a.FixVersions = slices.Compact(slices.Sorted(slices.Values(append(a.FixVersions, b.FixVersions...))))
	if a.URL == "" {
		a.URL = b.URL
	}
	return a
}

var severityRank = map[string]int{"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

var goPreRelease = regexp.MustCompile(`(?i)-?(rc|beta)\.?\d*$`)

// withoutPreReleases drops Go's release candidates and betas from a list of
// fixed versions, unless they are the only fix: nobody should run one in
// production to get a fix.
func withoutPreReleases(versions []string) []string {
	final := slices.DeleteFunc(slices.Clone(versions), goPreRelease.MatchString)
	if len(final) == 0 {
		return versions
	}
	return final
}
