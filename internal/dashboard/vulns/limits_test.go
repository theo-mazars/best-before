package vulns

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
)

func TestMatchLimits(t *testing.T) {
	targetWith := func(id string, packages int) target {
		tg := target{id: id, kinds: map[pkg.ID]string{}}
		for i := range packages {
			p := pkg.Package{ID: pkg.ID(fmt.Sprint(id, i)), Name: fmt.Sprintf("p%d", i), Version: "1"}
			tg.packages = append(tg.packages, p)
			tg.kinds[p.ID] = KindPackage
		}
		return tg
	}
	// Every package has 1,000 vulnerabilities.
	find := func(_ context.Context, _ *target, p pkg.Package) ([]match.Match, error) {
		out := make([]match.Match, 1000)
		for i := range out {
			out[i] = match.Match{Package: p, Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: fmt.Sprintf("CVE-%d", i)}}}
		}
		return out, nil
	}

	ts := []target{targetWith(TargetHost, 120), targetWith("crafted", 5000), targetWith("ok", 40), targetWith("no room", 45), targetWith("small", 1)}
	res, err := matchTargets(context.Background(), ts, time.Minute, find)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, f := range res.Findings {
		found[f.Target]++
	}
	if len(res.Findings) > maxFindings || found[TargetHost] != 120_000 || found["ok"] != 40_000 || found["small"] != 1000 {
		t.Errorf("findings: %v", found)
	}
	if len(res.Unchecked) != 2 || res.Unchecked["crafted"] == "" || res.Unchecked["no room"] == "" {
		t.Errorf("unchecked: %v", res.Unchecked)
	}

	// Out of time: what is left is not checked, and nothing fails.
	slow := func(ctx context.Context, tg *target, p pkg.Package) ([]match.Match, error) {
		if tg.id == "slow" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return find(ctx, tg, p)
	}
	start := time.Now()
	res, err = matchTargets(context.Background(), []target{targetWith(TargetHost, 1), targetWith("slow", 1), targetWith("last", 1)}, 100*time.Millisecond, slow)
	if time.Since(start) > 3*time.Second {
		t.Errorf("stopped after %v", time.Since(start))
	}
	if err != nil || len(res.Findings) != 1000 || res.Unchecked["slow"] == "" || res.Unchecked["last"] == "" {
		t.Errorf("%d findings, unchecked %v, %v", len(res.Findings), res.Unchecked, err)
	}

	// Stopping the dashboard is not a result.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := matchTargets(ctx, ts, time.Minute, find); err != context.Canceled {
		t.Errorf("stopped: %v", err)
	}
}
