package image

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/colibrisec/ojo/internal/model"
)

// Language packages installed in an image, read from what package managers
// leave on disk: Python dist-info/egg-info metadata, Go build info embedded
// in binaries, Maven pom.properties inside JARs (and JARs nested in them),
// RubyGems specifications, Composer's installed.json and .NET deps.json.
const (
	maxLangMetaSize = 1 << 20
	maxJARSize      = 256 << 20
	maxBinarySize   = 256 << 20
	maxNestedJARs   = 2
)

var (
	pyMetaRe     = regexp.MustCompile(`(^|/)(site|dist)-packages/[^/]+\.(dist-info/METADATA|egg-info/PKG-INFO|egg-info)$`)
	gemspecRe    = regexp.MustCompile(`(^|/)specifications/(default/)?([^/]+)\.gemspec$`)
	composerRe   = regexp.MustCompile(`(^|/)vendor/composer/installed\.json$`)
	depsJSONRe   = regexp.MustCompile(`\.deps\.json$`)
	jarRe        = regexp.MustCompile(`(?i)\.(jar|war|ear)$`)
	elfMagic     = []byte{0x7f, 'E', 'L', 'F'}
	pomPropsName = regexp.MustCompile(`^META-INF/maven/[^/]+/[^/]+/pom\.properties$`)
)

// langPackages reads the language packages one image file declares, or
// returns ok=false if the file isn't one this reader handles.
func langPackages(name string, mode, size int64, r io.Reader) ([]model.Package, bool) {
	switch {
	case pyMetaRe.MatchString(name):
		data, err := io.ReadAll(io.LimitReader(r, maxLangMetaSize))
		if err != nil {
			return nil, true
		}
		if p, ok := pythonPackage(name, data); ok {
			return []model.Package{p}, true
		}
		return nil, true
	case gemspecRe.MatchString(name):
		if p, ok := gemPackage(name); ok {
			return []model.Package{p}, true
		}
		return nil, true
	case composerRe.MatchString(name):
		data, err := io.ReadAll(io.LimitReader(r, 16*maxLangMetaSize))
		if err != nil {
			return nil, true
		}
		return composerInstalled(name, data), true
	case depsJSONRe.MatchString(name):
		data, err := io.ReadAll(io.LimitReader(r, 16*maxLangMetaSize))
		if err != nil {
			return nil, true
		}
		return dotnetDeps(name, data), true
	case jarRe.MatchString(name) && size <= maxJARSize:
		data, err := io.ReadAll(r)
		if err != nil {
			return nil, true
		}
		return jarPackages(name, data, 0), true
	case isBinaryCandidate(name, mode, size):
		head := make([]byte, 4)
		if _, err := io.ReadFull(r, head); err != nil || !bytes.Equal(head, elfMagic) {
			return nil, true
		}
		rest, err := io.ReadAll(r)
		if err != nil {
			return nil, true
		}
		return goBinaryPackages(name, append(head, rest...)), true
	}
	return nil, false
}

// langWanted reports whether langPackages reads anything from a file.
func langWanted(name string, mode, size int64) bool {
	switch {
	case pyMetaRe.MatchString(name), gemspecRe.MatchString(name), composerRe.MatchString(name), depsJSONRe.MatchString(name):
		return true
	case jarRe.MatchString(name):
		return size <= maxJARSize
	}
	return isBinaryCandidate(name, mode, size)
}

func isBinaryCandidate(name string, mode, size int64) bool {
	return mode&0o111 != 0 && size > 1024 && size <= maxBinarySize && !strings.Contains(path.Base(name), ".so")
}

// pythonPackage reads Name/Version/License from core metadata headers.
func pythonPackage(path string, data []byte) (model.Package, bool) {
	var name, version, license, expr string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxLangMetaSize)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break // headers end at the first blank line; the body is the long description
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "name":
			name = v
		case "version":
			version = v
		case "license-expression":
			expr = v
		case "license":
			if len(v) <= 64 && !strings.Contains(v, "\n") {
				license = v
			}
		}
	}
	if expr != "" {
		license = expr
	}
	if name == "" || version == "" {
		return model.Package{}, false
	}
	return model.Package{Name: name, Version: version, Ecosystem: model.EcosystemPyPI, Source: path, License: license}, true
}

// gemPackage parses name-version[-platform].gemspec. The version is the
// first dash-separated part starting with a digit.
func gemPackage(path string) (model.Package, bool) {
	m := gemspecRe.FindStringSubmatch(path)
	parts := strings.Split(m[3], "-")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" && parts[i][0] >= '0' && parts[i][0] <= '9' {
			return model.Package{Name: strings.Join(parts[:i], "-"), Version: parts[i], Ecosystem: model.EcosystemRubyGems, Source: path}, true
		}
	}
	return model.Package{}, false
}

type composerPkg struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	License []string `json:"license"`
}

// composerInstalled reads vendor/composer/installed.json, in both Composer
// 1 (a list) and Composer 2 ({"packages": [...]}) shapes.
func composerInstalled(path string, data []byte) []model.Package {
	var list []composerPkg
	if err := json.Unmarshal(data, &list); err != nil {
		var v2 struct {
			Packages []composerPkg `json:"packages"`
		}
		if json.Unmarshal(data, &v2) != nil {
			return nil
		}
		list = v2.Packages
	}
	var out []model.Package
	for _, p := range list {
		if p.Name == "" || p.Version == "" {
			continue
		}
		out = append(out, model.Package{
			Name: p.Name, Version: trimV(p.Version), Ecosystem: model.EcosystemPackagist, Source: path,
			License: strings.Join(p.License, " OR "),
		})
	}
	return out
}

// dotnetDeps reads NuGet packages from an application's .deps.json.
func dotnetDeps(path string, data []byte) []model.Package {
	var deps struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal(data, &deps) != nil {
		return nil
	}
	var out []model.Package
	for key, lib := range deps.Libraries {
		if lib.Type != "package" {
			continue
		}
		name, version, ok := strings.Cut(key, "/")
		if !ok || name == "" || version == "" {
			continue
		}
		out = append(out, model.Package{Name: name, Version: version, Ecosystem: model.EcosystemNuGet, Source: path})
	}
	return out
}

// jarPackages reads every pom.properties in a JAR, recursing into nested
// JARs (Spring Boot's BOOT-INF/lib, a WAR's WEB-INF/lib).
func jarPackages(path string, data []byte, depth int) []model.Package {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []model.Package
	for _, f := range zr.File {
		switch {
		case pomPropsName.MatchString(f.Name):
			if p, ok := readPomProperties(path, f); ok {
				out = append(out, p)
			}
		case depth < maxNestedJARs && jarRe.MatchString(f.Name) && f.UncompressedSize64 <= maxJARSize:
			rc, err := f.Open()
			if err != nil {
				continue
			}
			inner, err := io.ReadAll(rc)
			rc.Close()
			if err == nil {
				out = append(out, jarPackages(path+"!/"+f.Name, inner, depth+1)...)
			}
		}
	}
	return out
}

func readPomProperties(path string, f *zip.File) (model.Package, bool) {
	rc, err := f.Open()
	if err != nil {
		return model.Package{}, false
	}
	defer rc.Close()
	props := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(rc, maxLangMetaSize))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	g, a, v := props["groupId"], props["artifactId"], props["version"]
	if g == "" || a == "" || v == "" || strings.Contains(v, "${") {
		return model.Package{}, false
	}
	return model.Package{Name: g + ":" + a, Version: v, Ecosystem: model.EcosystemMaven, Source: path}, true
}

// goBinaryPackages reads the module list and Go version a Go binary embeds.
func goBinaryPackages(path string, data []byte) []model.Package {
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	var out []model.Package
	if v, ok := goToolchainVersion(bi.GoVersion); ok {
		out = append(out, model.Package{Name: "stdlib", Version: v, Ecosystem: model.EcosystemGo, Source: path})
	}
	if bi.Main.Path != "" && isGoRelease(bi.Main.Version) {
		out = append(out, model.Package{Name: bi.Main.Path, Version: trimV(bi.Main.Version), Ecosystem: model.EcosystemGo, Source: path})
	}
	for _, d := range bi.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		if d.Path == "" || !isGoRelease(d.Version) {
			continue
		}
		out = append(out, model.Package{Name: d.Path, Version: trimV(d.Version), Ecosystem: model.EcosystemGo, Source: path})
	}
	return out
}

// goToolchainVersion turns "go1.22.1 X:boringcrypto" into "1.22.1".
func goToolchainVersion(s string) (string, bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return "", false
	}
	v, ok := strings.CutPrefix(f[0], "go")
	if !ok || v == "" || v[0] < '0' || v[0] > '9' {
		return "", false
	}
	return v, true
}

func isGoRelease(v string) bool {
	return strings.HasPrefix(v, "v") && v != "(devel)"
}

func trimV(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}
