package osv

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
)

func TestDefaultDBDir(t *testing.T) {
	t.Setenv("OJO_DB_DIR", "/opt/ojo-db")
	if got := DefaultDBDir(); got != "/opt/ojo-db" {
		t.Errorf("got %q", got)
	}
	t.Setenv("OJO_DB_DIR", "")
	t.Setenv("XDG_CACHE_HOME", "/var/cache/me")
	if got := DefaultDBDir(); got != filepath.Join("/var/cache/me", "ojo", "osv") {
		t.Errorf("got %q", got)
	}
}

func TestUpdateErrors(t *testing.T) {
	if err := Update(context.Background(), "", "x", []string{"npm"}, io.Discard); err == nil {
		t.Error("want an error with no directory")
	}
	mirror := t.TempDir()
	if err := Update(context.Background(), t.TempDir(), mirror, []string{"npm"}, io.Discard); err == nil {
		t.Error("want an error when the mirror has no dump")
	}
	writeDump(t, mirror, "PyPI", map[string]string{"BAD": `{"id": `})
	if err := Update(context.Background(), t.TempDir(), "file://"+mirror, []string{"PyPI"}, io.Discard); err == nil || !strings.Contains(err.Error(), "BAD.json") {
		t.Errorf("want an error naming the broken advisory, got %v", err)
	}
}

func TestLocalDBCaseInsensitiveNames(t *testing.T) {
	mirror := t.TempDir()
	writeDump(t, mirror, "Packagist", map[string]string{"GHSA-p": `{"id":"GHSA-p","affected":[{"package":{"name":"symfony/yaml","ecosystem":"Packagist"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.4.54"}]}]}]}`})
	writeDump(t, mirror, "NuGet", map[string]string{"GHSA-n": `{"id":"GHSA-n","affected":[{"package":{"name":"Newtonsoft.Json","ecosystem":"NuGet"},"versions":["12.0.1"],"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]}`})
	dir := t.TempDir()
	if err := Update(context.Background(), dir, mirror, []string{"Packagist", "NuGet"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Scan(context.Background(), []model.Package{
		{Name: "Symfony/Yaml", Version: "4.0.0", Ecosystem: model.EcosystemPackagist},
		{Name: "newtonsoft.json", Version: "12.0.1", Ecosystem: model.EcosystemNuGet},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || findings[0].Vulns[0].FixedVersion != "5.4.54" {
		t.Errorf("got %+v", findings)
	}
}

func TestScanNamesManyFailedAdvisories(t *testing.T) {
	ids := []string{"GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4", "GHSA-5", "GHSA-6", "GHSA-7"}
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/querybatch") {
			writeBatch(w, ids...)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := Scan(context.Background(), pkg)
	if err == nil || !strings.Contains(err.Error(), "couldn't fetch 7 advisories") || !strings.Contains(err.Error(), "and 2 more") {
		t.Fatalf("got %v", err)
	}
}

func TestScanIgnoresExtraBatchResults(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/querybatch") {
			w.Write([]byte(`{"results":[{"vulns":[]},{"vulns":[{"id":"GHSA-x"}]}]}`))
			return
		}
		t.Errorf("no advisory should be fetched, got %s", r.URL.Path)
	})
	if findings, err := Scan(context.Background(), pkg); err != nil || len(findings) != 0 {
		t.Fatalf("got %+v, %v", findings, err)
	}
}

func TestLocalDBMissingFiles(t *testing.T) {
	dir := buildTestDB(t, "npm")
	os.Remove(filepath.Join(dir, "npm.idx"))
	db, _ := OpenDB(dir)
	if _, err := db.Scan(context.Background(), []model.Package{{Name: "lodash", Version: "1", Ecosystem: model.EcosystemNpm}}); err == nil {
		t.Error("want an error when the index is missing")
	}
}
