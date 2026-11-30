package image

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/colibrisec/ojo/internal/model"
)

func pkgKeys(pkgs []model.Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, string(p.Ecosystem)+" "+p.Name+"@"+p.Version)
	}
	sort.Strings(out)
	return out
}

func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, b := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestLanguagePackagesInImage(t *testing.T) {
	inner := zipBytes(t, map[string][]byte{
		"META-INF/maven/org.yaml/snakeyaml/pom.properties": []byte("groupId=org.yaml\nartifactId=snakeyaml\nversion=1.33\n"),
	})
	fat := zipBytes(t, map[string][]byte{
		"META-INF/maven/com.example/app/pom.properties": []byte("#generated\ngroupId=com.example\nartifactId=app\nversion=2.0.0\n"),
		"BOOT-INF/lib/snakeyaml-1.33.jar":               inner,
	})
	files := map[string]string{
		"etc/os-release": "ID=alpine\nVERSION_ID=3.20.0\n",
		"usr/local/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA":       "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache 2.0\n\nLong description\nName: not-this\n",
		"usr/lib/python3/dist-packages/six-1.16.0.egg-info/PKG-INFO":                      "Metadata-Version: 1.1\nName: six\nVersion: 1.16.0\n",
		"app/src/mypkg.egg-info/PKG-INFO":                                                 "Name: mypkg\nVersion: 0.1\n",
		"usr/local/bundle/specifications/nokogiri-1.15.4-x86_64-linux.gemspec":            "",
		"usr/local/lib/ruby/gems/3.2.0/specifications/default/aws-sdk-core-3.1.0.gemspec": "",
		"app/vendor/composer/installed.json":                                              `{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.8.0","license":["MIT"]}]}`,
		"srv/old/vendor/composer/installed.json":                                          `[{"name":"monolog/monolog","version":"1.25.0"}]`,
		"app/api.deps.json":                                                               `{"libraries":{"Newtonsoft.Json/13.0.1":{"type":"package"},"api/1.0.0":{"type":"project"}}}`,
		"opt/app/app.jar":                                                                 string(fat),
	}
	pkgs, _, err := scanFS(bytes.NewReader(imageTar(t, files)), "test")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Maven com.example:app@2.0.0",
		"Maven org.yaml:snakeyaml@1.33",
		"NuGet Newtonsoft.Json@13.0.1",
		"Packagist guzzlehttp/guzzle@7.8.0",
		"Packagist monolog/monolog@1.25.0",
		"PyPI requests@2.31.0",
		"PyPI six@1.16.0",
		"RubyGems aws-sdk-core@3.1.0",
		"RubyGems nokogiri@1.15.4",
	}
	got := pkgKeys(pkgs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("language packages:\n got %v\nwant %v", got, want)
	}
	for _, p := range pkgs {
		if p.Name == "requests" && p.License != "Apache 2.0" {
			t.Errorf("requests license = %q", p.License)
		}
		if p.Name == "org.yaml:snakeyaml" && p.Source != "opt/app/app.jar!/BOOT-INF/lib/snakeyaml-1.33.jar" {
			t.Errorf("nested JAR source = %q", p.Source)
		}
	}
}

// The test binary is itself a Go program with embedded build info.
func TestGoBinaryPackages(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, elfMagic) {
		t.Skip("test binary isn't ELF on this platform")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: "app/server", Typeflag: tar.TypeReg, Size: int64(len(data)), Mode: 0o755})
	tw.Write(data)
	tw.WriteHeader(&tar.Header{Name: "app/notes.txt", Typeflag: tar.TypeReg, Size: 5, Mode: 0o755})
	tw.Write([]byte("hello"))
	tw.Close()

	pkgs, _, err := scanFS(&buf, "test")
	if err != nil {
		t.Fatal(err)
	}
	// The binary's own build info is the oracle: go test doesn't always
	// record module dependencies in test binaries.
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info in the test binary")
	}
	want := map[string]bool{}
	if v, ok := goToolchainVersion(bi.GoVersion); ok {
		want["stdlib@"+v] = true
	}
	for _, d := range bi.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		if isGoRelease(d.Version) {
			want[d.Path+"@"+trimV(d.Version)] = true
		}
	}
	got := map[string]bool{}
	for _, p := range pkgs {
		if p.Ecosystem != model.EcosystemGo || p.Source != "app/server" {
			t.Errorf("unexpected package %+v", p)
		}
		got[p.Name+"@"+p.Version] = true
	}
	if !want["stdlib@"+strings.TrimPrefix(strings.Fields(bi.GoVersion)[0], "go")] {
		t.Fatalf("test setup: no stdlib version in %q", bi.GoVersion)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing %s", k)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("unexpected %s", k)
		}
	}
}

func TestGoToolchainVersion(t *testing.T) {
	for in, want := range map[string]string{"go1.22.1": "1.22.1", "go1.22.1 X:boringcrypto": "1.22.1", "devel go1.23": "", "": ""} {
		if got, _ := goToolchainVersion(in); got != want {
			t.Errorf("goToolchainVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func layerOf(t *testing.T, files map[string]string) v1.Layer {
	t.Helper()
	data := imageTar(t, files)
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestScanFindsSecretsInLayersAndConfig(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()

	img, err := mutate.AppendLayers(empty.Image,
		layerOf(t, map[string]string{
			"etc/os-release":                      "ID=alpine\nVERSION_ID=3.20.0\n",
			"app/.env":                            "AWS_ACCESS_KEY_ID=AKIAQ7PLMNBVCXZ6TRWE\n",
			"app/node_modules/x/test/fixture.pem": "-----BEGIN RSA PRIVATE KEY-----\n",
			"usr/lib/python3/test/keycert.pem":    "-----BEGIN RSA PRIVATE KEY-----\n",
		}),
		layerOf(t, map[string]string{"app/.wh..env": ""}),
	)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Config.Env = []string{"PATH=/usr/bin", "DB_PASSWORD=s3cr3t-Value", "API_TOKEN_FILE=/run/secrets/t", "EMPTY_SECRET="}
	cfg.History = []v1.History{
		{CreatedBy: "|2 NPM_TOKEN=npm_abc123 VERSION=1 /bin/sh -c npm ci"},
		{CreatedBy: "/bin/sh -c #(nop) CMD [\"node\"]"},
	}
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.TrimPrefix(srv.URL, "http://") + "/test/app:latest"
	parsed, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(parsed, img); err != nil {
		t.Fatal(err)
	}

	scan := func(path string, data []byte) []model.Issue {
		var out []model.Issue
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "AKIA") || strings.Contains(line, "PRIVATE KEY") {
				out = append(out, model.Issue{RuleID: "fake", File: path, Line: i + 1, Message: "found"})
			}
		}
		return out
	}
	res, err := Scan(context.Background(), ref, Options{Secrets: scan, IsCandidate: func(p string) bool {
		return strings.HasSuffix(p, ".env") || strings.HasSuffix(p, ".pem")
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range res.Issues {
		got = append(got, i.RuleID+" "+i.File)
		if i.RuleID == "fake" && !strings.Contains(i.Message, "image layer 1 of 2") {
			t.Errorf("layer secret should name its layer: %q", i.Message)
		}
		if strings.Contains(i.Match, "s3cr3t") || strings.Contains(i.Match, "npm_abc123") {
			t.Errorf("secret value leaked into Match: %q", i.Match)
		}
	}
	sort.Strings(got)
	want := []string{
		"fake /app/.env",
		"image-build-arg-secret <image history>",
		"image-env-secret <image config: ENV>",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("issues:\n got %v\nwant %v", got, want)
	}
}

func TestLanguageReadersSkipMalformed(t *testing.T) {
	badJar := zipBytes(t, map[string][]byte{
		"META-INF/maven/g/a/pom.properties": []byte("groupId=g\nartifactId=a\n"),
		"META-INF/maven/g/b/pom.properties": []byte("groupId=g\nartifactId=b\nversion=${project.version}\n"),
		"META-INF/maven/g/c/pom.properties": []byte("! comment\ngroupId = g\nartifactId = c\nversion = 1.0\n"),
		"lib/not-a-zip.jar":                 []byte("nope"),
	})
	files := map[string]string{
		"etc/os-release": "ID=alpine\nVERSION_ID=3.20.0\n",
		"usr/lib/python3/site-packages/broken-1.0.dist-info/METADATA": "Name: broken\n",
		"usr/lib/python3/site-packages/legacy.egg-info":               "Name: legacy\nVersion: 0.9\nLicense-Expression: MIT\nLicense: ignored\n",
		"usr/lib/python3/site-packages/long-1.0.dist-info/METADATA":   "Name: long\nVersion: 1.0\nLicense: " + strings.Repeat("x", 100) + "\n",
		"specifications/noversion.gemspec":                            "",
		"app/vendor/composer/installed.json":                          "{not json",
		"app/other/vendor/composer/installed.json":                    `{"packages":[{"name":"","version":"1"}]}`,
		"app/bad.deps.json":                                           "{",
		"app/odd.deps.json":                                           `{"libraries":{"NoSlash":{"type":"package"}}}`,
		"opt/broken.jar":                                              "not a zip",
		"opt/ok.jar":                                                  string(badJar),
	}
	pkgs, _, err := scanFS(bytes.NewReader(imageTar(t, files)), "test")
	if err != nil {
		t.Fatal(err)
	}
	got := pkgKeys(pkgs)
	want := []string{"Maven g:c@1.0", "PyPI legacy@0.9", "PyPI long@1.0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, p := range pkgs {
		if p.Name == "legacy" && p.License != "MIT" {
			t.Errorf("License-Expression should win: %q", p.License)
		}
		if p.Name == "long" && p.License != "" {
			t.Errorf("an over-long License field should be dropped: %q", p.License)
		}
	}
}

func TestExecutableThatIsNotGo(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	elf := append(append([]byte{}, elfMagic...), make([]byte, 4096)...)
	for _, f := range []struct {
		name string
		data []byte
	}{{"usr/bin/tool", elf}, {"usr/bin/script", append([]byte("#!/bin/sh\n"), make([]byte, 2048)...)}, {"lib/libx.so.1", elf}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Size: int64(len(f.data)), Mode: 0o755})
		tw.Write(f.data)
	}
	tw.Close()
	pkgs, _, err := scanFS(&buf, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 0 {
		t.Errorf("want nothing from non-Go executables, got %v", pkgKeys(pkgs))
	}
}

func TestSecretHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"|2 NPM_TOKEN=x VERSION=1 /bin/sh -c npm ci": "NPM_TOKEN=x,VERSION=1",
		"|1 FOO /bin/sh -c x":                        "",
		"|x A=1 /bin/sh":                             "",
		"|5 A=1":                                     "",
		"/bin/sh -c echo":                            "",
		"|":                                          "",
	} {
		if got := strings.Join(historyBuildArgs(in), ","); got != want {
			t.Errorf("historyBuildArgs(%q) = %q, want %q", in, got, want)
		}
	}
	for _, kv := range []string{"DB_PASSWORD=", "DB_PASSWORD=$DB_PASSWORD", "PATH=/bin", "NOEQUALS", `API_TOKEN=""`} {
		if got := envSecretIssues(kv, "f", 1); len(got) != 0 {
			t.Errorf("envSecretIssues(%q) = %v, want none", kv, got)
		}
	}
	if got := envSecretIssues(`API_TOKEN="abc"`, "f", 3); len(got) != 1 || got[0].Line != 3 || strings.Contains(got[0].Match, "abc") {
		t.Errorf("envSecretIssues quoted value: %+v", got)
	}
	for name, want := range map[string]bool{
		"etc/ssl/private/ssl-cert-snakeoil.key": false,
		"usr/lib/python3/test/key.pem":          false,
		"app/node_modules/x/key.pem":            false,
		"root/.bash_history":                    true,
		"home/u/.ssh/id_ed25519":                true,
		"app/deploy.sh":                         true,
		"app/main.go":                           false,
	} {
		if got := secretFileWanted(name, func(p string) bool { return strings.HasSuffix(p, ".pem") }); got != want {
			t.Errorf("secretFileWanted(%q) = %v, want %v", name, got, want)
		}
	}
}
