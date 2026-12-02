package osv

import (
	"archive/zip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/colibrisec/ojo/internal/model"
)

func writeDump(t *testing.T, dir, eco string, docs map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, eco), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, eco, "all.zip"))
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range docs {
		w, _ := zw.Create(name + ".json")
		io.WriteString(w, body)
	}
	zw.Close()
	f.Close()
}

var dumps = map[string]map[string]string{
	"npm": {
		"GHSA-a": `{"id":"GHSA-a","aliases":["CVE-2026-1"],"summary":"proto pollution","database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
		"GHSA-b": `{"id":"GHSA-b","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		"MAL-c":  `{"id":"MAL-c","summary":"malicious","affected":[{"package":{"name":"evil","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
	},
	"PyPI": {
		"PYSEC-d": `{"id":"PYSEC-d","details":"bad","affected":[{"package":{"name":"Django_Rest","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"last_affected":"1.5"}]}]}]}`,
	},
}

func buildTestDB(t *testing.T, ecos ...string) string {
	t.Helper()
	mirror := t.TempDir()
	for eco, docs := range dumps {
		writeDump(t, mirror, eco, docs)
	}
	dir := t.TempDir()
	if err := Update(context.Background(), dir, mirror, ecos, io.Discard); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLocalDBScan(t *testing.T) {
	db, err := OpenDB(buildTestDB(t, "npm", "PyPI"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs := []model.Package{
		{Name: "lodash", Version: "4.17.20", Ecosystem: model.EcosystemNpm},
		{Name: "lodash", Version: "4.17.21", Ecosystem: model.EcosystemNpm},
		{Name: "evil", Version: "1.0.0", Ecosystem: model.EcosystemNpm},
		{Name: "django-rest", Version: "1.5", Ecosystem: model.EcosystemPyPI},
		{Name: "django.rest", Version: "1.6", Ecosystem: model.EcosystemPyPI},
	}
	findings, err := db.Scan(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.Vulnerability{}
	for _, f := range findings {
		for _, v := range f.Vulns {
			got[f.Package.Name+"@"+f.Package.Version+" "+v.ID] = v
		}
	}
	for _, want := range []string{"lodash@4.17.20 CVE-2026-1", "evil@1.0.0 MAL-c", "django-rest@1.5 PYSEC-d"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("want 3 findings (fixed, withdrawn and out-of-range ones excluded), got %v", got)
	}
	v := got["lodash@4.17.20 CVE-2026-1"]
	if v.Severity != "HIGH" || v.FixedVersion != "4.17.21" || len(v.Aliases) != 1 || v.Aliases[0] != "GHSA-a" {
		t.Errorf("finding details: %+v", v)
	}
	if s := got["django-rest@1.5 PYSEC-d"].Summary; s != "bad" {
		t.Errorf("summary falls back to details, got %q", s)
	}
}

func TestLocalDBMissingEcosystem(t *testing.T) {
	db, err := OpenDB(buildTestDB(t, "npm"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Scan(context.Background(), []model.Package{{Name: "x", Version: "1", Ecosystem: model.EcosystemPyPI}})
	if err == nil || !strings.Contains(err.Error(), "--ecosystems PyPI") {
		t.Fatalf("want an error telling the user what to download, got %v", err)
	}
	if _, err := OpenDB(t.TempDir()); err == nil {
		t.Error("an empty directory should fail to open")
	}
}

func TestLocalDBStale(t *testing.T) {
	dir := buildTestDB(t, "npm")
	db, _ := OpenDB(dir)
	db.Scan(context.Background(), []model.Package{{Name: "lodash", Version: "1", Ecosystem: model.EcosystemNpm}})
	if s := db.Stale(time.Hour); len(s) != 0 {
		t.Errorf("fresh database reported stale: %v", s)
	}
	db.meta.Ecosystems["npm"] = time.Now().Add(-48 * time.Hour)
	if s := db.Stale(time.Hour); len(s) != 1 || s[0] != "npm" {
		t.Errorf("want npm stale, got %v", s)
	}
}

func TestUpdateFromURLMirror(t *testing.T) {
	mirror := t.TempDir()
	writeDump(t, mirror, "npm", dumps["npm"])
	srv := httptest.NewServer(http.FileServer(http.Dir(mirror)))
	defer srv.Close()
	dir := t.TempDir()
	if err := Update(context.Background(), dir, srv.URL, []string{"npm"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, ok := Status(dir)["npm"]; !ok {
		t.Error("npm not recorded")
	}
	if err := Update(context.Background(), dir, srv.URL, []string{"PyPI"}, io.Discard); err == nil {
		t.Error("want an error for a dump the mirror doesn't have")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "download-") || strings.HasPrefix(e.Name(), "dat-") || strings.HasPrefix(e.Name(), "idx-") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestInRange(t *testing.T) {
	ev := func(kv ...string) []osvEvent {
		var out []osvEvent
		for i := 0; i < len(kv); i += 2 {
			var e osvEvent
			switch kv[i] {
			case "i":
				e.Introduced = kv[i+1]
			case "f":
				e.Fixed = kv[i+1]
			case "l":
				e.LastAffected = kv[i+1]
			case "lim":
				e.Limit = kv[i+1]
			}
			out = append(out, e)
		}
		return out
	}
	cases := []struct {
		events []osvEvent
		ver    string
		want   bool
	}{
		{ev("i", "0", "f", "1.5.0"), "1.4.9", true},
		{ev("i", "0", "f", "1.5.0"), "1.5.0", false},
		{ev("i", "1.0.0", "f", "1.5.0", "i", "2.0.0", "f", "2.5.0"), "1.7.0", false},
		{ev("i", "2.0.0", "f", "2.5.0", "i", "1.0.0", "f", "1.5.0"), "2.1.0", true},
		{ev("i", "1.0.0", "l", "1.2.0"), "1.2.0", true},
		{ev("i", "1.0.0", "l", "1.2.0"), "1.2.1", false},
		{ev("i", "1.0.0", "lim", "1.3.0"), "1.3.0", false},
		{ev("i", "1.0.0"), "0.9.0", false},
		{ev("i", "1.0.0", "lim", "*"), "9.0.0", true},
	}
	for _, c := range cases {
		if got := inRange(c.events, "npm", c.ver); got != c.want {
			t.Errorf("%+v at %s: got %v, want %v", c.events, c.ver, got, c.want)
		}
	}
}
