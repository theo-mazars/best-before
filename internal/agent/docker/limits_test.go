package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/theo-mazars/best-before/internal/report"
)

func imageOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	return exportOf(t, map[string][]byte{"blobs/sha256/l1": tarOf(t, entries...)}, nil, manifest{Layers: []string{"blobs/sha256/l1"}})
}

func TestOversizedImages(t *testing.T) {
	var dpkg, apk strings.Builder
	var statusD []entry
	for i := range report.MaxPackages + 1 {
		dpkg.WriteString(dpkgStanza(fmt.Sprintf("p%d", i), "1"))
		fmt.Fprintf(&apk, "P:p%d\nV:1\n\n", i)
		statusD = append(statusD, entry{name: fmt.Sprintf("var/lib/dpkg/status.d/p%d", i), body: fmt.Sprintf("Package: p%d\nVersion: 1\n", i)})
	}
	var empty []entry
	for i := range maxSystemEntries + 1 {
		empty = append(empty, entry{name: fmt.Sprintf("var/lib/dpkg/status.d/e%d", i)})
	}
	for name, tt := range map[string]struct {
		entries []entry
		want    string
	}{
		"dpkg":         {[]entry{{name: pathDpkgStatus, body: dpkg.String()}}, "more than 5000 packages"},
		"apk":          {[]entry{{name: pathApkInstalled, body: apk.String()}}, "more than 5000 packages"},
		"distroless":   {statusD, "more than the 5000"},
		"long version": {[]entry{{name: pathDpkgStatus, body: dpkgStanza("bash", strings.Repeat("9", 600_000))}}, "600000 characters"},
		"empty files":  {empty, "more than the 20000 files"},
		"os-release":   {[]entry{{name: pathOSRelease, body: strings.Repeat("A=1\n", 100_000)}}, "more than the 65536"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readTestExport(t, imageOf(t, tt.entries...), amd64)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %.200v, want an error containing %q", err, tt.want)
			}
		})
	}
}

// Deletions of files the agent doesn't read are not kept, however many.
func TestWhiteoutsTakeNoMemory(t *testing.T) {
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	for i := range 200_000 {
		tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("usr/share/doc/some-directory/.wh.file-%d", i), Typeflag: tar.TypeReg, Mode: 0o644})
	}
	tw.Close()

	e := &export{}
	l, err := e.readLayer(tar.NewReader(&layer))
	if err != nil {
		t.Fatal(err)
	}
	if e.entries != 0 || len(l.deleted) != 0 {
		t.Errorf("kept %d entries, %d deletions", e.entries, len(l.deleted))
	}

	// Those that matter are, up to a limit.
	layer.Reset()
	tw = tar.NewWriter(&layer)
	for i := range maxSystemEntries + 1 {
		tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("var/lib/dpkg/status.d/.wh.p%d", i), Typeflag: tar.TypeReg, Mode: 0o644})
	}
	tw.Close()
	if _, err := (&export{}).readLayer(tar.NewReader(&layer)); err == nil {
		t.Error("no limit on the deletions kept")
	}
}

// A record with any number of fields must not be kept whole.
func TestManyFieldsTakeNoMemory(t *testing.T) {
	var b strings.Builder
	b.WriteString("Package: bash\nStatus: install ok installed\nVersion: 5\n")
	for i := range 1_000_000 {
		fmt.Fprintf(&b, "X%d: 1\n", i)
	}
	data := imageOf(t, entry{name: pathDpkgStatus, body: b.String()})
	peak := peakHeap(func() {
		if s, err := readTestExport(t, data, amd64); err != nil || len(s.Packages) != 1 {
			t.Errorf("%+v, %v", s, err)
		}
	})
	if peak > 80 {
		t.Errorf("%d MB kept", peak)
	}
}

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
			default:
				runtime.Gosched()
			}
		}
	}()
	f()
	close(stop)
	<-done
	return peak >> 20
}

// engineWith serves n images, each used by one container, with this export.
func engineWith(t *testing.T, n int, export func(i int) []byte) *Client {
	t.Helper()
	mux := http.NewServeMux()
	reply := func(path, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
	}
	reply("/version", `{"Version":"29.7.2"}`)
	var list []string
	for i := range n {
		c, img := fmt.Sprintf("%064x", i), fmt.Sprintf("sha256:%064x", i)
		list = append(list, `{"Id":"`+c+`"}`)
		reply("/containers/"+c+"/json", `{"Id":"`+c+`","Name":"/c","Image":"`+img+`"}`)
		reply("/images/"+img+"/json", `{"Id":"`+img+`","Architecture":"`+strings.Repeat("a", 5000)+`"}`)
		mux.HandleFunc("/images/"+img+"/get", func(w http.ResponseWriter, _ *http.Request) { w.Write(export(i)) })
	}
	reply("/containers/json", "["+strings.Join(list, ",")+"]")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return newTestClient(t, srv)
}

func TestCollectLeavesOutTheExcess(t *testing.T) {
	small := imageOf(t, entry{name: pathDpkgStatus, body: dpkgStanza("bash", "5")})
	d := Collect(context.Background(), engineWith(t, report.MaxImages+1, func(int) []byte { return small }), nil)
	if !d.Available || len(d.Images) != report.MaxImages || !strings.Contains(d.Error, "201 images are in use: only 200") {
		t.Errorf("available %v, %d images, error %q", d.Available, len(d.Images), d.Error)
	}
	if a := d.Images[0].Architecture; len(a) > report.MaxNameLength {
		t.Errorf("architecture of %d bytes", len(a))
	}

	var many strings.Builder
	for i := range report.MaxPackages {
		many.WriteString(dpkgStanza(fmt.Sprintf("p%d", i), "1"))
	}
	large := imageOf(t, entry{name: pathDpkgStatus, body: many.String()})
	d = Collect(context.Background(), engineWith(t, 14, func(i int) []byte {
		if i == 13 {
			return small
		}
		return large
	}), nil)
	if d.Entries() > report.MaxEntries || len(d.Images) != 14 || d.Images[13].System == nil {
		t.Errorf("%d entries, %d images, last %+v", d.Entries(), len(d.Images), d.Images[13])
	}
}

// What an agent without these limits cached is not trusted.
func TestOversizedCacheIsReadAgain(t *testing.T) {
	id := "sha256:" + strings.Repeat("0", 64)
	cache := mapCache{id: {Packages: make([]report.InstalledPackage, report.MaxPackages+1)}}
	small := imageOf(t, entry{name: pathDpkgStatus, body: dpkgStanza("bash", "5")})
	d := Collect(context.Background(), engineWith(t, 1, func(int) []byte { return small }), cache)
	if s := d.Images[0].System; s == nil || len(s.Packages) != 1 {
		t.Errorf("system: %+v, %q", s, d.Images[0].SystemError)
	}
}
