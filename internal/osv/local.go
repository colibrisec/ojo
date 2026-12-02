package osv

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/version"
)

// DefaultMirror is where OSV publishes a zip of every advisory per ecosystem.
const DefaultMirror = "https://osv-vulnerabilities.storage.googleapis.com"

// LanguageEcosystems are downloaded by default.
var LanguageEcosystems = []string{"npm", "PyPI", "Go", "Maven", "Packagist", "RubyGems", "NuGet", "crates.io", "Pub", "SwiftURL"}

// OSEcosystems are the distributions ojo scans images for; they're large
// (Ubuntu alone is ~900 MB), so they're downloaded only on request.
var OSEcosystems = []string{"Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux"}

// DefaultDBDir is $OJO_DB_DIR, or ojo's cache directory.
func DefaultDBDir() string {
	if d := os.Getenv("OJO_DB_DIR"); d != "" {
		return d
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "ojo", "osv")
}

type dbMeta struct {
	Ecosystems map[string]time.Time `json:"ecosystems"`
}

func readMeta(dir string) dbMeta {
	m := dbMeta{Ecosystems: map[string]time.Time{}}
	data, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err == nil {
		_ = json.Unmarshal(data, &m)
	}
	if m.Ecosystems == nil {
		m.Ecosystems = map[string]time.Time{}
	}
	return m
}

// Status reports when each ecosystem in dir was last downloaded.
func Status(dir string) map[string]time.Time {
	return readMeta(dir).Ecosystems
}

// Update downloads each ecosystem's advisories from mirror (a URL, or a
// directory laid out as <ecosystem>/all.zip) and indexes them into dir.
func Update(ctx context.Context, dir, mirror string, ecosystems []string, progress io.Writer) error {
	if dir == "" {
		return errors.New("no database directory: set --db-dir or OJO_DB_DIR")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if mirror == "" {
		mirror = DefaultMirror
	}
	meta := readMeta(dir)
	for _, eco := range ecosystems {
		fmt.Fprintf(progress, "Downloading %s advisories...\n", eco)
		zipPath, cleanup, err := fetchDump(ctx, mirror, eco, dir)
		if err != nil {
			return fmt.Errorf("%s: %w", eco, err)
		}
		n, err := buildIndex(zipPath, dir, eco)
		cleanup()
		if err != nil {
			return fmt.Errorf("%s: %w", eco, err)
		}
		fmt.Fprintf(progress, "  %d packages indexed\n", n)
		meta.Ecosystems[eco] = time.Now().UTC()
		data, _ := json.MarshalIndent(meta, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "meta.json"), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func fetchDump(ctx context.Context, mirror, eco, dir string) (path string, cleanup func(), err error) {
	u, perr := url.Parse(mirror)
	if perr != nil || u.Scheme == "" || u.Scheme == "file" {
		local := mirror
		if perr == nil && u.Scheme == "file" {
			local = u.Path
		}
		return filepath.Join(local, eco, "all.zip"), func() {}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(mirror, "/")+"/"+url.PathEscape(eco)+"/all.zip", nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("download: unexpected status %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(dir, "download-*.zip")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { os.Remove(f.Name()) }
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("download: %w", err)
	}
	return f.Name(), cleanup, nil
}

// dbKey is the name a package is indexed under, normalized the way the
// ecosystem treats names.
func dbKey(eco, name string) string {
	switch base(eco) {
	case "PyPI":
		return pypiNameRe.ReplaceAllString(strings.ToLower(name), "-")
	case "Packagist", "NuGet":
		return strings.ToLower(name)
	}
	return name
}

var pypiNameRe = regexp.MustCompile(`[-_.]+`)

func base(eco string) string {
	name, _, _ := strings.Cut(eco, ":")
	return name
}

func fileStem(eco string) string { return strings.ReplaceAll(eco, "/", "_") }

// buildIndex writes <eco>.dat, each package's advisories as one JSON array,
// and <eco>.idx, the offset and length of each package's array.
func buildIndex(zipPath, dir, eco string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, err
	}
	defer zr.Close()

	read := func(f *zip.File, v any) error {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		return json.NewDecoder(rc).Decode(v)
	}

	// First pass: which files mention which packages.
	files := map[string][]int{}
	for i, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		var d struct {
			Withdrawn string `json:"withdrawn"`
			Affected  []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			} `json:"affected"`
		}
		if err := read(f, &d); err != nil {
			return 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		if d.Withdrawn != "" {
			continue
		}
		for _, a := range d.Affected {
			if base(a.Package.Ecosystem) != eco || a.Package.Name == "" {
				continue
			}
			k := dbKey(eco, a.Package.Name)
			if l := files[k]; len(l) == 0 || l[len(l)-1] != i {
				files[k] = append(files[k], i)
			}
		}
	}

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	stem := filepath.Join(dir, fileStem(eco))
	datTmp, err := os.CreateTemp(dir, "dat-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(datTmp.Name())
	w := bufio.NewWriterSize(datTmp, 1<<20)
	index := make(map[string][2]int64, len(keys))
	var off int64
	for _, k := range keys {
		var group []vulnDetail
		for _, i := range files[k] {
			var d vulnDetail
			if err := read(zr.File[i], &d); err != nil {
				return 0, err
			}
			group = append(group, slim(d, eco, k))
		}
		data, err := json.Marshal(group)
		if err != nil {
			return 0, err
		}
		if _, err := w.Write(data); err != nil {
			return 0, err
		}
		index[k] = [2]int64{off, int64(len(data))}
		off += int64(len(data))
	}
	if err := w.Flush(); err != nil {
		return 0, err
	}
	if err := datTmp.Close(); err != nil {
		return 0, err
	}

	idxTmp, err := os.CreateTemp(dir, "idx-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(idxTmp.Name())
	if err := gob.NewEncoder(idxTmp).Encode(index); err != nil {
		idxTmp.Close()
		return 0, err
	}
	if err := idxTmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(datTmp.Name(), stem+".dat"); err != nil {
		return 0, err
	}
	if err := os.Rename(idxTmp.Name(), stem+".idx"); err != nil {
		return 0, err
	}
	return len(keys), nil
}

// slim keeps what a finding needs from an advisory, and only the affected
// entries for the package it's filed under.
func slim(d vulnDetail, eco, key string) vulnDetail {
	if d.Summary == "" {
		d.Summary = summary(d)
	}
	d.Details = ""
	if len(d.References) > 1 {
		d.References = d.References[:1]
	}
	var aff []affected
	for _, a := range d.Affected {
		if base(a.Package.Ecosystem) == eco && dbKey(eco, a.Package.Name) == key {
			aff = append(aff, a)
		}
	}
	d.Affected = aff
	return d
}

// DB is a local advisory database written by Update.
type DB struct {
	dir     string
	meta    dbMeta
	mu      sync.Mutex
	indexes map[string]map[string][2]int64
	used    map[string]bool
}

// OpenDB opens the database in dir.
func OpenDB(dir string) (*DB, error) {
	meta := readMeta(dir)
	if len(meta.Ecosystems) == 0 {
		return nil, fmt.Errorf("no vulnerability database in %s: run `ojo db update` first", dir)
	}
	return &DB{dir: dir, meta: meta, indexes: map[string]map[string][2]int64{}, used: map[string]bool{}}, nil
}

// Stale lists the ecosystems a scan used whose data is older than maxAge.
func (db *DB) Stale(maxAge time.Duration) []string {
	db.mu.Lock()
	defer db.mu.Unlock()
	var out []string
	for eco := range db.used {
		if time.Since(db.meta.Ecosystems[eco]) > maxAge {
			out = append(out, eco)
		}
	}
	sort.Strings(out)
	return out
}

func (db *DB) index(eco string) (map[string][2]int64, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if idx, ok := db.indexes[eco]; ok {
		return idx, nil
	}
	if _, ok := db.meta.Ecosystems[eco]; !ok {
		return nil, errMissingEcosystem
	}
	f, err := os.Open(filepath.Join(db.dir, fileStem(eco)+".idx"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var idx map[string][2]int64
	if err := gob.NewDecoder(bufio.NewReader(f)).Decode(&idx); err != nil {
		return nil, fmt.Errorf("reading %s index: %w", eco, err)
	}
	db.indexes[eco] = idx
	db.used[eco] = true
	return idx, nil
}

var errMissingEcosystem = errors.New("not in the local database")

func (db *DB) lookup(eco, key string) ([]vulnDetail, error) {
	idx, err := db.index(eco)
	if err != nil {
		return nil, err
	}
	loc, ok := idx[key]
	if !ok {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(db.dir, fileStem(eco)+".dat"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, loc[1])
	if _, err := f.ReadAt(buf, loc[0]); err != nil {
		return nil, err
	}
	var group []vulnDetail
	if err := json.Unmarshal(buf, &group); err != nil {
		return nil, fmt.Errorf("reading %s advisories for %s: %w", eco, key, err)
	}
	return group, nil
}

// Scan matches pkgs against the local database, as Scan does against OSV.
func (db *DB) Scan(_ context.Context, pkgs []model.Package) ([]model.Finding, error) {
	missing := map[string]bool{}
	var findings []model.Finding
	for _, p := range pkgs {
		var vulns []model.Vulnerability
		var seen []string
		for _, t := range queryTargets(p) {
			eco := base(t.ecosystem)
			key := dbKey(eco, t.name)
			group, err := db.lookup(eco, key)
			if errors.Is(err, errMissingEcosystem) {
				missing[eco] = true
				continue
			}
			if err != nil {
				return nil, err
			}
			for _, d := range group {
				if slices.Contains(seen, d.ID) || !affects(d, t.ecosystem, key, p.Version) {
					continue
				}
				seen = append(seen, d.ID)
				vulns = append(vulns, toVulnerability(d, p))
			}
		}
		if len(vulns) > 0 {
			findings = append(findings, model.Finding{Package: p, Vulns: dedupeVulns(vulns)})
		}
	}
	if len(missing) > 0 {
		ecos := make([]string, 0, len(missing))
		for e := range missing {
			ecos = append(ecos, e)
		}
		sort.Strings(ecos)
		return nil, fmt.Errorf("the local vulnerability database has no %s advisories: run `ojo db update --ecosystems %s`", strings.Join(ecos, ", "), strings.Join(ecos, ","))
	}
	return findings, nil
}

// affects reports whether an advisory covers version ver of the package
// indexed under key in ecosystem eco, following OSV's range semantics.
func affects(d vulnDetail, eco, key, ver string) bool {
	for _, a := range d.Affected {
		if a.Package.Ecosystem != eco || dbKey(eco, a.Package.Name) != key {
			continue
		}
		if slices.Contains(a.Versions, ver) {
			return true
		}
		for _, r := range a.Ranges {
			if (r.Type == "ECOSYSTEM" || r.Type == "SEMVER") && inRange(r.Events, eco, ver) {
				return true
			}
		}
	}
	return false
}

func inRange(events []osvEvent, eco, ver string) bool {
	cmp := func(a, b string) int {
		switch {
		case a == "0" && b == "0":
			return 0
		case a == "0":
			return -1
		case b == "0":
			return 1
		}
		return version.Compare(eco, a, b)
	}
	at := func(e osvEvent) string {
		return e.Introduced + e.Fixed + e.LastAffected + e.Limit
	}
	evs := slices.Clone(events)
	sort.SliceStable(evs, func(i, j int) bool { return cmp(at(evs[i]), at(evs[j])) < 0 })
	in := false
	for _, e := range evs {
		switch {
		case e.Introduced != "":
			if cmp(e.Introduced, ver) <= 0 {
				in = true
			}
		case e.Fixed != "":
			if cmp(e.Fixed, ver) <= 0 {
				in = false
			}
		case e.LastAffected != "":
			if cmp(e.LastAffected, ver) < 0 {
				in = false
			}
		case e.Limit != "" && e.Limit != "*":
			if cmp(e.Limit, ver) <= 0 {
				in = false
			}
		}
	}
	return in
}
