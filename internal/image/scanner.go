package image

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/v1/cache"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/colibrisec/ojo/internal/model"
)

// Options selects what Scan reads besides packages.
type Options struct {
	Platform string
	// Secrets, when set, checks image files (each layer on its own) and
	// the image config's ENV and build history for secrets.
	Secrets     SecretScanner
	IsCandidate IsSecretCandidate
	// Signatures, when set, verifies the image's cosign signatures and
	// SLSA provenance under this policy.
	Signatures *SignaturePolicy
}

// Result is what Scan found in an image.
type Result struct {
	Packages []model.Package
	OS       string // e.g. "alpine 3.20", or "no OS"
	Issues   []model.Issue
}

// Scan pulls ref and reads its OS and language packages, and with
// opts.Secrets its secrets.
func Scan(ctx context.Context, ref string, opts Options) (Result, error) {
	p, err := pullImage(ctx, ref, opts.Platform)
	if err != nil {
		return Result{}, fmt.Errorf("pulling %s: %w", ref, err)
	}
	img := p.img
	if opts.Secrets != nil {
		// Both passes read every layer; cache them on disk so they're
		// downloaded once.
		dir, err := os.MkdirTemp("", "ojo-layers-*")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(dir)
		img = cache.Image(img, cache.NewFilesystemCache(dir))
	}
	rc := mutate.Extract(img)
	pkgs, osLabel, err := scanFS(rc, ref)
	rc.Close()
	if err != nil {
		return Result{}, err
	}
	res := Result{Packages: pkgs, OS: osLabel}
	if opts.Signatures != nil && len(p.digests) > 0 {
		res.Issues = append(res.Issues, checkSignatures(p.ref, p.digests, p.opts, *opts.Signatures)...)
	}
	if opts.Secrets != nil {
		isCandidate := opts.IsCandidate
		if isCandidate == nil {
			isCandidate = func(string) bool { return false }
		}
		secrets, err := scanSecrets(img, opts.Secrets, isCandidate)
		if err != nil {
			return Result{}, fmt.Errorf("scanning %s for secrets: %w", ref, err)
		}
		res.Issues = append(res.Issues, secrets...)
	}
	return res, nil
}

func scanFS(r io.Reader, ref string) ([]model.Package, string, error) {
	files, err := readImageFS(tar.NewReader(r))
	if err != nil {
		return nil, "", fmt.Errorf("reading image filesystem: %w", err)
	}
	return files.packages(ref)
}

func (files *imageFiles) packages(ref string) ([]model.Package, string, error) {
	info := parseOSRelease(files.osRelease)
	eco := osEcosystem(info)
	if eco == "" {
		if files.apkDB != nil || files.dpkgStatus != nil || files.rpmDB != nil {
			return nil, "", fmt.Errorf("could not determine OS/version for %s (no os-release found); cannot safely scope an OSV query", ref)
		}
		// No os-release and no OS package database: a scratch-style image
		// (e.g. a single static binary). There are no OS packages to scope,
		// and npm packages carry their own ecosystem.
		return dedupePackages(append(files.npm, files.lang...)), "no OS", nil
	}
	osLabel := strings.TrimSpace(info["ID"] + " " + info["VERSION_ID"])

	var pkgs []model.Package
	var err error
	switch {
	case files.apkDB != nil:
		pkgs = parseApk(files.apkDB, eco)
	case files.dpkgStatus != nil:
		pkgs = parseDpkg(files.dpkgStatus, eco, files.dpkgLicenses)
	case files.rpmDB != nil:
		pkgs, err = parseRpm(files.rpmDB, eco)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", ref, err)
		}
	}
	return append(pkgs, dedupePackages(append(files.npm, files.lang...))...), osLabel, nil
}

// dedupePackages keeps the first of each ecosystem/name/version.
func dedupePackages(pkgs []model.Package) []model.Package {
	seen := map[string]bool{}
	var out []model.Package
	for _, p := range pkgs {
		key := string(p.Ecosystem) + "|" + p.Name + "@" + p.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

type imageFiles struct {
	osRelease, apkDB, dpkgStatus, rpmDB []byte
	dpkgLicenses                        map[string]string // binary package name -> license, from its copyright file
	npm, lang                           []model.Package
}

// osPackageSources are the Package.Source values this package gives OS
// packages (as opposed to Node.js ones, whose Source is a path).
var osPackageSources = map[string]bool{"apk": true, "dpkg": true, "rpm": true}

// advisoryEcosystems are the ecosystem prefixes of the image OS packages ojo
// has advisories for: OSV's, plus Amazon Linux through internal/alas.
var advisoryEcosystems = []string{"Alpine:", "Debian:", "Ubuntu:", "Rocky Linux:", "AlmaLinux:", "Red Hat:", "Amazon Linux:"}

// HasAdvisories reports whether OS packages of eco can be checked.
func HasAdvisories(eco model.Ecosystem) bool {
	for _, prefix := range advisoryEcosystems {
		if strings.HasPrefix(string(eco), prefix) {
			return true
		}
	}
	return false
}

// WithoutAdvisories returns the distribution ID of pkgs' OS packages if it
// is one ojo has no advisories for (Fedora, CentOS, Oracle Linux, SUSE,
// Amazon Linux 1, ...), or "" if they can be checked. Such packages can
// still be listed in an SBOM, but a vulnerability scan of them would report
// nothing at all -- which must not be mistaken for a clean result.
func WithoutAdvisories(pkgs []model.Package) string {
	for _, p := range pkgs {
		if !osPackageSources[p.Source] {
			continue
		}
		if !HasAdvisories(p.Ecosystem) {
			return string(p.Ecosystem)
		}
	}
	return ""
}

func readImageFS(tr *tar.Reader) (imageFiles, error) {
	var files imageFiles
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return imageFiles{}, err
		}
		files.add(cleanPath(hdr.Name), hdr.Typeflag == tar.TypeReg, hdr.Mode, hdr.Size, tr)
	}
	return files, nil
}

// wanted reports whether add reads anything from a regular file.
func (files *imageFiles) wanted(name string, mode, size int64) bool {
	switch {
	case osFilePaths[name], rpmDBPaths[name], nodePackageJSONRe.MatchString(name):
		return true
	}
	if _, ok := dpkgCopyrightPackage(name); ok {
		return true
	}
	return langWanted(name, mode, size)
}

var osFilePaths = map[string]bool{
	"etc/os-release": true, "usr/lib/os-release": true,
	"lib/apk/db/installed": true, "var/lib/dpkg/status": true,
}

// add reads the package metadata one image file holds.
func (files *imageFiles) add(name string, regular bool, mode, size int64, r io.Reader) {
	switch name {
	case "etc/os-release", "usr/lib/os-release":
		if b, err := io.ReadAll(r); err == nil && len(b) > 0 {
			files.osRelease = b
		}
		return
	case "lib/apk/db/installed":
		files.apkDB, _ = io.ReadAll(r)
		return
	case "var/lib/dpkg/status":
		files.dpkgStatus, _ = io.ReadAll(r)
		return
	}
	if !regular {
		return
	}
	if rpmDBPaths[name] {
		if b, err := io.ReadAll(io.LimitReader(r, maxRPMDBSize)); err == nil && len(b) > 0 {
			files.rpmDB = b
		}
		return
	}
	if pkg, ok := dpkgCopyrightPackage(name); ok {
		if b, err := io.ReadAll(io.LimitReader(r, maxCopyrightSize)); err == nil {
			if l := dpkgCopyrightLicense(b); l != "" {
				if files.dpkgLicenses == nil {
					files.dpkgLicenses = map[string]string{}
				}
				files.dpkgLicenses[pkg] = l
			}
		}
		return
	}
	if pkgs, ok := langPackages(name, mode, size, r); ok {
		files.lang = append(files.lang, pkgs...)
		return
	}
	if !nodePackageJSONRe.MatchString(name) {
		return
	}
	if b, err := io.ReadAll(io.LimitReader(r, maxPackageJSONSize)); err == nil {
		if pkg, ok := nodePackage(name, b); ok {
			files.npm = append(files.npm, pkg)
		}
	}
}

func cleanPath(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	return strings.TrimPrefix(strings.TrimPrefix(name, "./"), "/")
}
