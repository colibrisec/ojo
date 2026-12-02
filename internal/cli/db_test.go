package cli

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/osv"
)

func osvMirror(t *testing.T) string {
	t.Helper()
	mirror := t.TempDir()
	os.MkdirAll(filepath.Join(mirror, "npm"), 0o755)
	f, _ := os.Create(filepath.Join(mirror, "npm", "all.zip"))
	zw := zip.NewWriter(f)
	w, _ := zw.Create("GHSA-x.json")
	w.Write([]byte(`{"id":"GHSA-x","aliases":["CVE-2026-7"],"database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.0"}]}]}]}`))
	zw.Close()
	f.Close()
	return mirror
}

func runDB(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := dbCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return buf.String(), err
}

func TestOfflineScanUsesLocalDB(t *testing.T) {
	db := t.TempDir()
	if out, err := runDB(t, "update", "--db-dir", db, "--mirror", osvMirror(t), "--ecosystems", "npm"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	out, err := runDB(t, "status", "--db-dir", db)
	if err != nil || !strings.Contains(out, "npm") {
		t.Fatalf("status: %v %s", err, out)
	}

	stubOSVScan(t, nil, errors.New("OSV must not be queried offline"))
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.1.0"}}}`), 0o644)
	out, err = run(t, dir, "--scanners", "vuln", "--offline", "--db-dir", db)
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "CVE-2026-7") {
		t.Fatalf("got %v: %s", err, out)
	}

	os.WriteFile(filepath.Join(dir, ".ojo.yaml"), []byte("offline: true\ndb-dir: "+db+"\n"), 0o644)
	out, err = run(t, dir, "--scanners", "vuln", "--config", filepath.Join(dir, ".ojo.yaml"))
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "CVE-2026-7") {
		t.Fatalf("config offline: got %v: %s", err, out)
	}
}

func TestOfflineScanWithoutDB(t *testing.T) {
	stubOSVScan(t, []model.Finding{}, nil)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}`), 0o644)
	_, err := run(t, dir, "--scanners", "vuln", "--offline", "--db-dir", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "ojo db update") {
		t.Fatalf("want a pointer to `ojo db update`, got %v", err)
	}
}

func TestParseEcosystems(t *testing.T) {
	got, err := parseEcosystems("pypi, os,npm")
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != "PyPI" || got[1] != "Debian" || got[len(got)-1] != "npm" {
		t.Errorf("got %v", got)
	}
	if _, err := parseEcosystems("cobol"); err == nil {
		t.Error("want an error for an unknown ecosystem")
	}
	if got, _ := parseEcosystems(""); len(got) == 0 || got[0] != "npm" {
		t.Errorf("default should be the language ecosystems, got %v", got)
	}
}

func offlineDB(t *testing.T) string {
	t.Helper()
	db := t.TempDir()
	if out, err := runDB(t, "update", "--db-dir", db, "--mirror", osvMirror(t), "--ecosystems", "npm"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return db
}

func ageDB(t *testing.T, db string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(db, "meta.json"), []byte(`{"ecosystems":{"npm":"2020-01-01T00:00:00Z"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDBStatus(t *testing.T) {
	out, err := runDB(t, "status", "--db-dir", t.TempDir())
	if err != nil || !strings.Contains(out, "No database") {
		t.Errorf("empty dir: %v %s", err, out)
	}
	db := offlineDB(t)
	ageDB(t, db)
	out, _ = runDB(t, "status", "--db-dir", db)
	if !strings.Contains(out, "(stale)") {
		t.Errorf("want the old ecosystem marked stale: %s", out)
	}
	t.Setenv("OJO_DB_DIR", db)
	if out, _ := runDB(t, "status"); !strings.Contains(out, db) {
		t.Errorf("want $OJO_DB_DIR used by default: %s", out)
	}
	if _, err := runDB(t, "update", "--ecosystems", "cobol"); err == nil {
		t.Error("want an error for an unknown ecosystem")
	}
}

func TestParseEcosystemGroups(t *testing.T) {
	all, _ := parseEcosystems("all")
	lang, _ := parseEcosystems("language,npm")
	if len(all) != len(osv.LanguageEcosystems)+len(osv.OSEcosystems) || len(lang) != len(osv.LanguageEcosystems) {
		t.Errorf("all=%v language=%v", all, lang)
	}
}

func TestOfflineStaleWarningAndKEV(t *testing.T) {
	db := offlineDB(t)
	ageDB(t, db)
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.1.0"}}}`), 0o644)

	_, err := run(t, dir, "--scanners", "vuln", "--offline", "--db-dir", db, "--kev")
	if err == nil || !strings.Contains(err.Error(), "no cached KEV catalog") {
		t.Fatalf("want the missing KEV cache reported, got %v", err)
	}
	os.MkdirAll(filepath.Join(cache, "ojo"), 0o755)
	os.WriteFile(filepath.Join(cache, "ojo", "kev.json"), []byte(`{"vulnerabilities":[{"cveID":"CVE-2026-7"}]}`), 0o644)
	out, err := run(t, dir, "--scanners", "vuln", "--offline", "--db-dir", db, "--kev")
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "more than a week old") || !strings.Contains(out, "KEV") {
		t.Fatalf("got %v: %s", err, out)
	}
}

func TestImageAndSBOMOffline(t *testing.T) {
	db := offlineDB(t)
	stubOSVScan(t, nil, errors.New("OSV must not be queried offline"))
	stubImageScan(t, []model.Package{
		{Name: "left-pad", Version: "1.1.0", Ecosystem: model.EcosystemNpm, Source: "app/package-lock.json"},
		{Name: "bash", Version: "5.2", Ecosystem: "Amazon Linux:2023", Source: "rpm"},
	}, "amazon 2023", nil)
	out, err := runImage(t, "--offline", "--db-dir", db, "amazonlinux:2023")
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "CVE-2026-7") || !strings.Contains(out, "1 Amazon Linux package(s) weren't checked") || !strings.Contains(out, "local vulnerability database") {
		t.Fatalf("image: %v: %s", err, out)
	}

	bom := writeSBOM(t, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"left-pad","version":"1.1.0","purl":"pkg:npm/left-pad@1.1.0"}]}`)
	cfg := filepath.Join(t.TempDir(), ".ojo.yaml")
	os.WriteFile(cfg, []byte("offline: true\ndb-dir: "+db+"\n"), 0o644)
	out, err = runSBOM(t, "--config", cfg, bom)
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "CVE-2026-7") {
		t.Fatalf("sbom: %v: %s", err, out)
	}
}
