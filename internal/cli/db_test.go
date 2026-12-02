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
