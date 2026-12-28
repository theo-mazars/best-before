package dashboard

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// webui/dist is the built Svelte app (make ui); without it, the fallback page
// is served.
//
//go:embed all:webui
var uiFiles embed.FS

type spa struct {
	files fs.FS
	index []byte
	csp   string
}

var (
	inlineScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	inlineStyle  = regexp.MustCompile(`style="([^"]*)"`)
)

// emptyStyle is the hash of an empty <style> element.
var emptyStyle = cspHash(nil)

func cspHash(b []byte) string {
	h := sha256.Sum256(b)
	return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}

func newSPA() (*spa, error) {
	files, _ := fs.Sub(uiFiles, "webui/dist")
	index, err := fs.ReadFile(files, "index.html")
	if errors.Is(err, fs.ErrNotExist) {
		files, _ = fs.Sub(uiFiles, "webui/fallback")
		index, err = fs.ReadFile(files, "index.html")
	}
	if err != nil {
		return nil, err
	}
	// SvelteKit starts the app with an inline script: allow it by its hash
	// rather than allowing inline scripts.
	scripts := "'self'"
	for _, m := range inlineScript.FindAllSubmatch(index, -1) {
		scripts += " " + cspHash(m[1])
	}
	styles, err := fixedStyles(files)
	if err != nil {
		return nil, err
	}
	// bits-ui's PIN input (the login code) adds an empty <style> element,
	// then fills it through the CSSOM, which the CSP does not restrict:
	// allow that empty element, and nothing else, by its hash.
	csp := "default-src 'none'; script-src " + scripts + "; style-src 'self' " + emptyStyle + styles + "; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	return &spa{files: files, index: index, csp: csp}, nil
}

// fixedStyles allows, by their hashes, the style attributes written in the
// app's markup (such as SvelteKit's screen reader announcer's): Svelte
// creates them from HTML, which the CSP checks. Styles set from script are not
// concerned.
func fixedStyles(files fs.FS) (string, error) {
	seen := map[string]bool{}
	var hashes []string
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".js") {
			return err
		}
		b, err := fs.ReadFile(files, path)
		if err != nil {
			return err
		}
		for _, m := range inlineStyle.FindAllSubmatch(b, -1) {
			if h := cspHash(m[1]); !seen[h] {
				seen[h] = true
				hashes = append(hashes, h)
			}
		}
		return nil
	})
	if err != nil || len(hashes) == 0 {
		return "", err
	}
	slices.Sort(hashes)
	return "; style-src-attr 'unsafe-hashes' " + strings.Join(hashes, " "), nil
}

// ServeHTTP serves the app's files, and its page for any other path so that
// the app's own routes load.
func (s *spa) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if strings.HasPrefix(name, "api/") {
		http.NotFound(rw, r)
		return
	}
	if name != "" && name != "index.html" {
		if f, err := fs.Stat(s.files, name); err == nil && !f.IsDir() {
			if strings.HasPrefix(name, "_app/immutable/") {
				rw.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(rw, r, s.files, name)
			return
		}
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Write(s.index)
}
