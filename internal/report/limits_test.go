package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func pkgs(n int) []InstalledPackage {
	out := make([]InstalledPackage, n)
	for i := range out {
		out[i] = InstalledPackage{Name: fmt.Sprintf("package-%d", i), Version: "1.2.3-4", Architecture: "amd64", Source: "source", SourceVersion: "1.2.3-4"}
	}
	return out
}

func images(n, packages int) []Image {
	out := make([]Image, n)
	for i := range out {
		out[i] = Image{ID: fmt.Sprintf("sha256:%064x", i), RepoTags: []string{}, RepoDigests: []string{},
			System: &ImageSystem{PackageManager: PackageManagerDpkg, Packages: pkgs(packages)}}
	}
	return out
}

func with(change func(*Report)) *Report {
	r := &Report{SchemaVersion: SchemaVersion, AgentVersion: "v0.2.0", Host: Host{Hostname: "web-01"}, Docker: &Docker{Available: true}}
	change(r)
	return r
}

func TestDecodeLimits(t *testing.T) {
	long := strings.Repeat("9", MaxNameLength+1)
	tests := []struct {
		name string
		r    *Report
		want string // "" for accepted
		many bool
	}{
		{"most images", with(func(r *Report) { r.Docker.Images = images(MaxImages, 1) }), "", false},
		{"too many images", with(func(r *Report) { r.Docker.Images = images(MaxImages+1, 1) }), "201 images", true},
		{"most packages", with(func(r *Report) { r.Host.APT.Installed = pkgs(MaxPackages) }), "", false},
		{"too many host packages", with(func(r *Report) { r.Host.APT.Installed = pkgs(MaxPackages + 1) }), "5001 packages", true},
		{"too many image packages", with(func(r *Report) { r.Docker.Images = images(1, MaxPackages+1) }), "5001 packages", true},
		{"too many containers", with(func(r *Report) { r.Docker.Containers = make([]Container, MaxContainers+1) }), "1001 containers", true},
		{"too many updates", with(func(r *Report) { r.Host.APT.Upgradable = make([]UpgradablePackage, MaxPackages+1) }), "5001 updates", true},
		{"too many in total", with(func(r *Report) { r.Docker.Images = images(13, MaxPackages) }), "in total", true},
		{"long version", with(func(r *Report) { r.Host.APT.Installed = []InstalledPackage{{Name: "a", Version: long}} }), "257 characters", false},
		{"long tag", with(func(r *Report) {
			r.Docker.Images = images(1, 1)
			r.Docker.Images[0].RepoTags = []string{strings.Repeat("t", MaxReferenceLength+1)}
		}), "513 characters", false},
		{"bad image ID", with(func(r *Report) { r.Docker.Images = []Image{{ID: "sha256:../x"}} }), "no valid ID", false},
		{"package without a name", with(func(r *Report) { r.Host.APT.Installed = make([]InstalledPackage, 1) }), "no name", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.r)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Decode(data)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error containing %q", err, tt.want)
			}
			if errors.Is(err, ErrTooMany) != tt.many {
				t.Errorf("ErrTooMany: %v", !tt.many)
			}
		})
	}
}

func TestDecodeStrict(t *testing.T) {
	for _, bad := range []string{``, `{`, `{"unknown":1}`, `{} {}`, strings.Repeat("[", 100)} {
		if _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Texts only shown to people are shortened, not a reason to refuse a report.
func TestDecodeShortens(t *testing.T) {
	data, _ := json.Marshal(with(func(r *Report) {
		r.Host.Errors = []string{strings.Repeat("é", MaxTextLength)}
		r.Docker.Images = append(images(1, 1), images(1, 1)...)
	}))
	r, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if e := r.Host.Errors[0]; len(e) > MaxTextLength || !utf8.ValidString(e) || !strings.HasSuffix(e, "…") {
		t.Errorf("error of %d bytes", len(e))
	}
	if len(r.Docker.Images) != 1 {
		t.Errorf("%d images, want the repeated one dropped", len(r.Docker.Images))
	}
}

// Empty images are 3 bytes each in a message, and far more once decoded.
func TestDecodeMemory(t *testing.T) {
	data := []byte(`{"docker":{"images":[` + strings.Repeat(`{},`, 1_200_000) + `{}]}}`)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := Decode(data)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrTooMany) {
		t.Fatalf("got %v", err)
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 32 {
		t.Errorf("refusing it allocated %d MB", used)
	}
}

func TestFit(t *testing.T) {
	r := with(func(r *Report) {
		r.Host.APT.Installed = pkgs(700)
		r.Docker.Images = append(images(12, MaxPackages), Image{ID: "sha256:" + strings.Repeat("f", 64), System: &ImageSystem{Packages: pkgs(10)}})
	})
	if err := r.Fit(3 << 20); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r)
	if len(data) > 3<<20 || r.Entries() > MaxEntries {
		t.Errorf("%d bytes, %d entries", len(data), r.Entries())
	}
	left := 0
	for _, img := range r.Docker.Images {
		if img.System == nil {
			left++
			if !strings.Contains(img.SystemError, "too large") {
				t.Errorf("no reason: %+v", img)
			}
		}
	}
	if left == 0 || left == 13 || r.Docker.Images[12].System == nil || len(r.Host.APT.Installed) != 700 {
		t.Errorf("%d images left out", left)
	}
}
