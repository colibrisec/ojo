package image

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/colibrisec/ojo/internal/model"
)

func TestScanFS(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/os-release":                           {Data: []byte("ID=debian\nVERSION_ID=\"12\"\n")},
		"var/lib/dpkg/status":                      {Data: []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n")},
		"usr/lib/node_modules/lodash/package.json": {Data: []byte(`{"name":"lodash","version":"4.17.20"}`)},
		"usr/bin/tool":                             {Data: []byte(strings.Repeat("x", 2048)), Mode: 0o755},
		"srv/app/.env":                             {Data: []byte("API_KEY=abc\n")},
		"srv/app/README":                           {Data: []byte("nothing here")},
		"proc/1/environ":                           {Data: []byte("SECRET=1")},
		"etc/alternatives/thing":                   {Data: []byte("x"), Mode: fs.ModeSymlink},
	}
	var scanned []string
	res, err := ScanFS(fsys, "vm", Options{
		Secrets: func(path string, data []byte) []model.Issue {
			scanned = append(scanned, path)
			return []model.Issue{{RuleID: "r", File: path, Line: 1}, {RuleID: "r", File: path, Line: 1}}
		},
		IsCandidate: func(path string) bool { return strings.HasSuffix(path, ".env") || strings.HasPrefix(path, "proc/") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.OS != "debian 12" {
		t.Errorf("OS = %q", res.OS)
	}
	var names []string
	for _, p := range res.Packages {
		names = append(names, p.Name+"@"+p.Version)
	}
	if got := strings.Join(names, " "); got != "openssl@3.0.11-1~deb12u2 lodash@4.17.20" {
		t.Errorf("packages = %s", got)
	}
	if strings.Join(scanned, " ") != "/srv/app/.env" {
		t.Errorf("secret-scanned %q; want only /srv/app/.env (proc is skipped)", scanned)
	}
	if len(res.Issues) != 1 {
		t.Errorf("issues = %+v, want the duplicate collapsed", res.Issues)
	}
}

func TestScanFSNoOSRelease(t *testing.T) {
	_, err := ScanFS(fstest.MapFS{"var/lib/dpkg/status": {Data: []byte("Package: a\nVersion: 1\n\n")}}, "vm", Options{})
	if err == nil || !strings.Contains(err.Error(), "could not determine OS") {
		t.Errorf("err = %v", err)
	}
}
