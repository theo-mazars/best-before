package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/theo-mazars/best-before/internal/report"
)

// An image with a huge package list is reported as not checked, and the rest
// of the report is still there, and small enough to send.
func TestOversizedImageDoesNotStopReport(t *testing.T) {
	archive := func(files map[string]string) string {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for name, body := range files {
			tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
			io.WriteString(tw, body)
		}
		tw.Close()
		return b.String()
	}
	export := archive(map[string]string{
		"layer":         archive(map[string]string{"lib/apk/db/installed": strings.Repeat("P:a\n\n", 420_000)}),
		"manifest.json": `[{"Layers":["layer"]}]`,
	})
	container, image := strings.Repeat("c", 64), "sha256:"+strings.Repeat("a", 64)
	replies := map[string]string{
		"/version":                           `{"Version":"29"}`,
		"/containers/json":                   `[{"Id":"` + container + `"}]`,
		"/containers/" + container + "/json": `{"Id":"` + container + `","Name":"/web","Image":"` + image + `"}`,
		"/images/" + image + "/json":         `{"Id":"` + image + `"}`,
		"/images/" + image + "/get":          export,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, replies[r.URL.Path])
	}))
	defer srv.Close()

	var out bytes.Buffer
	if err := Run(context.Background(), Options{DryRun: true, DockerHost: "tcp://" + strings.TrimPrefix(srv.URL, "http://"), Out: &out}); err != nil {
		t.Fatal(err)
	}
	if out.Len() > 1<<20 {
		t.Errorf("report of %d bytes", out.Len())
	}
	r, err := report.Decode(out.Bytes())
	if err != nil {
		t.Fatalf("the dashboard would refuse this report: %v", err)
	}
	if len(r.Docker.Images) != 1 || r.Docker.Images[0].System != nil || !strings.Contains(r.Docker.Images[0].SystemError, "more than 5000 packages") {
		t.Errorf("images: %+v", r.Docker.Images)
	}
	if name, _ := os.Hostname(); r.Host.Hostname != name || len(r.Docker.Containers) != 1 {
		b, _ := json.Marshal(r)
		t.Errorf("the rest is missing: %.500s", b)
	}
}

func TestUnitLimitsMemory(t *testing.T) {
	unit, err := os.ReadFile("../../packaging/systemd/bestbefore-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "\nMemoryMax=512M\n") || memoryTarget >= 512<<20 {
		t.Error("the agent's unit must have MemoryMax=512M, above the agent's own target")
	}
}
