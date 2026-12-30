package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"unicode/utf8"
)

// What one report may hold. The dashboard refuses a report over any of these;
// the agent has the same limits built in, and leaves out what is over them.
// A server with 40 images of 450 packages each is at a third of MaxEntries.
const (
	MaxImages     = 200
	MaxContainers = 1000
	MaxPackages   = 5000 // on the host, or in one image
	// MaxEntries counts the items of every list in the report together.
	MaxEntries = 60_000

	MaxNameLength      = 256 // names, versions and the like
	MaxReferenceLength = 512 // image tags and digests
	MaxTextLength      = 2000

	maxErrors = 100
	maxDepth  = 20
)

// ErrTooMany means a report lists more than a report may hold.
var ErrTooMany = errors.New("too many entries")

var imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Decode reads an untrusted report. It counts the report's entries before
// decoding, as an empty one takes 3 bytes here but over 100 in memory, then
// checks every other limit. Texts that are only shown are shortened.
func Decode(data []byte) (*Report, error) {
	if err := countEntries(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the report")
	}
	r.shorten()
	r.dropRepeatedImages()
	return &r, r.check()
}

// countEntries reads the JSON as a stream, keeping nothing, and fails if its
// lists hold too many items, whatever their names.
func countEntries(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var open []json.Delim
	entries := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		d, isDelim := tok.(json.Delim)
		if isDelim && (d == ']' || d == '}') {
			open = open[:len(open)-1]
			continue
		}
		if len(open) > 0 && open[len(open)-1] == '[' {
			if entries++; entries > MaxEntries {
				return fmt.Errorf("%w: more than %d in total", ErrTooMany, MaxEntries)
			}
		}
		if isDelim {
			if open = append(open, d); len(open) > maxDepth {
				return errors.New("nested too deeply")
			}
		}
	}
}

// Entries counts the items of the report's lists, as MaxEntries does.
func (r *Report) Entries() int {
	n := len(r.Host.RebootRequiredPackages) + len(r.Host.Errors) + len(r.Host.APT.Installed) + len(r.Host.APT.Upgradable)
	for _, u := range r.Host.APT.Upgradable {
		n += len(u.Origins)
	}
	if r.Docker != nil {
		n += r.Docker.Entries()
	}
	return n
}

func (d *Docker) Entries() int {
	n := len(d.Containers)
	for i := range d.Images {
		n += d.Images[i].entries()
	}
	return n
}

// DropLargest reports the image with the most packages as not checked. It
// returns false when no image has any left.
func (d *Docker) DropLargest() bool {
	var largest *Image
	for i := range d.Images {
		img := &d.Images[i]
		if img.System != nil && len(img.System.Packages) > 0 &&
			(largest == nil || len(img.System.Packages) > len(largest.System.Packages)) {
			largest = img
		}
	}
	if largest == nil {
		return false
	}
	largest.SystemError = fmt.Sprintf("left out with its %d packages: the report would be too large", len(largest.System.Packages))
	largest.System = nil
	return true
}

// Fit leaves out images, the largest first, until the report is within
// MaxEntries, and within maxBytes once encoded.
func (r *Report) Fit(maxBytes int) error {
	for {
		if r.Entries() <= MaxEntries {
			b, err := json.Marshal(r)
			if err != nil || len(b) <= maxBytes {
				return err
			}
		}
		if r.Docker == nil || !r.Docker.DropLargest() {
			return nil
		}
	}
}

func (img *Image) entries() int {
	n := 1 + len(img.RepoDigests) + len(img.RepoTags) + len(img.Versions)
	if img.System != nil {
		n += len(img.System.Packages)
	}
	return n
}

// CheckPackages fails if there are too many packages, or one is not something
// a package manager could have installed.
func CheckPackages(pkgs []InstalledPackage) error {
	if len(pkgs) > MaxPackages {
		return fmt.Errorf("%w: %d packages, more than the %d allowed", ErrTooMany, len(pkgs), MaxPackages)
	}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Name == "" {
			return errors.New("a package has no name")
		}
		if err := short(MaxNameLength, p.Name, p.Version, p.Architecture, p.Source, p.SourceVersion, p.Module); err != nil {
			return fmt.Errorf("package %.50q: %w", p.Name, err)
		}
	}
	return nil
}

func (r *Report) check() error {
	h := &r.Host
	if err := short(MaxNameLength, r.AgentVersion, h.Hostname, h.Kernel); err != nil {
		return fmt.Errorf("host: %w", err)
	}
	if err := CheckPackages(h.APT.Installed); err != nil {
		return fmt.Errorf("host: %w", err)
	}
	if err := short(MaxNameLength, h.RebootRequiredPackages...); err != nil {
		return fmt.Errorf("host: %w", err)
	}
	if n := len(h.APT.Upgradable); n > MaxPackages {
		return fmt.Errorf("%w: %d updates", ErrTooMany, n)
	}
	for _, u := range h.APT.Upgradable {
		if err := errors.Join(short(MaxNameLength, u.Name, u.Architecture, u.CurrentVersion, u.CandidateVersion),
			short(MaxNameLength, u.Origins...)); err != nil {
			return fmt.Errorf("update %.50q: %w", u.Name, err)
		}
	}

	d := r.Docker
	if d == nil {
		return nil
	}
	if len(d.Images) > MaxImages {
		return fmt.Errorf("%w: %d images, more than the %d allowed", ErrTooMany, len(d.Images), MaxImages)
	}
	if len(d.Containers) > MaxContainers {
		return fmt.Errorf("%w: %d containers, more than the %d allowed", ErrTooMany, len(d.Containers), MaxContainers)
	}
	for _, c := range d.Containers {
		if err := errors.Join(short(MaxNameLength, c.ID, c.ImageID), short(MaxReferenceLength, c.Image)); err != nil {
			return fmt.Errorf("container: %w", err)
		}
	}
	for i := range d.Images {
		img := &d.Images[i]
		if !imageID.MatchString(img.ID) {
			return errors.New("an image has no valid ID")
		}
		err := errors.Join(short(MaxNameLength, img.OS, img.Architecture),
			short(MaxReferenceLength, img.RepoTags...), short(MaxReferenceLength, img.RepoDigests...))
		for _, v := range img.Versions {
			err = errors.Join(err, short(MaxNameLength, v.Name, v.Value))
		}
		if img.System != nil {
			err = errors.Join(err, CheckPackages(img.System.Packages), short(MaxNameLength, img.System.PackageManager))
		}
		if err != nil {
			return fmt.Errorf("image %s: %w", img.ID, err)
		}
	}
	return nil
}

// dropRepeatedImages keeps the first image of each ID: Docker can give two
// containers' images the same one.
func (r *Report) dropRepeatedImages() {
	if r.Docker == nil {
		return
	}
	seen := map[string]bool{}
	r.Docker.Images = slices.DeleteFunc(r.Docker.Images, func(img Image) bool {
		repeated := seen[img.ID]
		seen[img.ID] = true
		return repeated
	})
}

// shorten cuts the texts that are only shown to people: error messages, which
// older agents don't limit, and names that anyone can choose freely.
func (r *Report) shorten() {
	h := &r.Host
	if len(h.Errors) > maxErrors {
		h.Errors = h.Errors[:maxErrors]
	}
	for i := range h.Errors {
		h.Errors[i] = Shorten(h.Errors[i], MaxTextLength)
	}
	h.OS.shorten()
	if d := r.Docker; d != nil {
		d.Error = Shorten(d.Error, MaxTextLength)
		d.EngineVersion = Shorten(d.EngineVersion, MaxNameLength)
		for i := range d.Containers {
			d.Containers[i].Shorten()
		}
		for i := range d.Images {
			d.Images[i].SystemError = Shorten(d.Images[i].SystemError, MaxTextLength)
			if s := d.Images[i].System; s != nil {
				s.OS.shorten()
			}
		}
	}
}

// Shorten cuts the names and labels that whoever starts a container chooses.
func (c *Container) Shorten() {
	c.Name = Shorten(c.Name, MaxNameLength)
	c.ComposeProject = Shorten(c.ComposeProject, MaxNameLength)
	c.ComposeService = Shorten(c.ComposeService, MaxNameLength)
}

func (o *OS) shorten() {
	for _, s := range []*string{&o.ID, &o.Name, &o.VersionID, &o.Codename} {
		*s = Shorten(*s, MaxNameLength)
	}
}

// Shorten cuts s to at most max bytes, ending with "…" if it was longer.
func Shorten(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const more = "…"
	n := max - len(more)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + more
}

func short(max int, values ...string) error {
	for _, v := range values {
		if len(v) > max {
			return fmt.Errorf("a value of %d characters, more than the %d allowed", len(v), max)
		}
	}
	return nil
}
