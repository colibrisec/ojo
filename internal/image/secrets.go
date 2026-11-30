package image

import (
	"archive/tar"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/colibrisec/ojo/internal/misconfig"
	"github.com/colibrisec/ojo/internal/model"
)

// SecretScanner checks one file's content and returns its issues.
type SecretScanner func(path string, data []byte) []model.Issue

// IsSecretCandidate selects which image files a SecretScanner sees.
type IsSecretCandidate func(path string) bool

const maxSecretFileSize = 5 << 20

// secretSkipPrefixes are image directories holding OS and language package
// content. Their test fixtures and sample keys are noise; an application's
// own files live elsewhere.
var secretSkipPrefixes = []string{
	"usr/share/", "usr/lib/", "usr/lib64/", "usr/libexec/", "usr/include/", "usr/src/",
	"usr/local/lib/", "usr/local/share/", "usr/local/include/", "usr/local/go/",
	"lib/", "lib64/", "proc/", "sys/", "dev/",
	"var/lib/dpkg/", "var/lib/apk/", "var/lib/rpm/", "var/cache/",
	"etc/ssl/certs/", "etc/pki/", "etc/ca-certificates/",
}

var secretSkipSegments = []string{
	"/node_modules/", "/site-packages/", "/dist-packages/", "/.cargo/registry/",
	"/go/pkg/mod/", "/.m2/repository/", "/gems/", "/vendor/", "/.git/",
}

// secretExtraNames are files worth checking in an image even though a
// source-tree scan skips them: shell history, SSH keys, cloud credentials.
var secretExtraNames = map[string]bool{
	".bash_history": true, ".zsh_history": true, ".ash_history": true, ".python_history": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"credentials": true, ".pgpass": true, ".my.cnf": true, ".s3cfg": true,
}

func secretPathSkipped(name string) bool {
	if strings.HasSuffix(name, "ssl-cert-snakeoil.key") {
		return true
	}
	for _, p := range secretSkipPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	slashed := "/" + name
	for _, s := range secretSkipSegments {
		if strings.Contains(slashed, s) {
			return true
		}
	}
	return false
}

func secretFileWanted(name string, isCandidate IsSecretCandidate) bool {
	if secretPathSkipped(name) {
		return false
	}
	base := path.Base(name)
	ext := path.Ext(base)
	return isCandidate(name) || secretExtraNames[base] || ext == ".sh" || ext == ".bash"
}

// scanSecrets checks every layer on its own, so a secret one layer adds
// and a later layer deletes is still found, then the image config's ENV
// values and build history.
func scanSecrets(img v1.Image, scan SecretScanner, isCandidate IsSecretCandidate) ([]model.Issue, error) {
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var issues []model.Issue
	add := func(i model.Issue) {
		key := i.RuleID + "|" + i.File + "|" + strconv.Itoa(i.Line) + "|" + i.Match
		if !seen[key] {
			seen[key] = true
			issues = append(issues, i)
		}
	}
	for n, l := range layers {
		rc, err := l.Uncompressed()
		if err != nil {
			return nil, fmt.Errorf("reading layer %d: %w", n+1, err)
		}
		tr := tar.NewReader(rc)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				rc.Close()
				return nil, fmt.Errorf("reading layer %d: %w", n+1, err)
			}
			name := cleanPath(hdr.Name)
			if hdr.Typeflag != tar.TypeReg || hdr.Size > maxSecretFileSize || strings.HasPrefix(path.Base(name), ".wh.") || !secretFileWanted(name, isCandidate) {
				continue
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				continue
			}
			for _, i := range scan("/"+name, data) {
				i.Message += fmt.Sprintf(" (image layer %d of %d)", n+1, len(layers))
				add(i)
			}
		}
		rc.Close()
	}

	cfg, err := img.ConfigFile()
	if err != nil || cfg == nil {
		return issues, nil
	}
	for i, kv := range cfg.Config.Env {
		for _, is := range envSecretIssues(kv, "<image config: ENV>", i+1) {
			add(is)
		}
		for _, is := range scan("<image config: ENV>", []byte(kv)) {
			is.Line = i + 1
			add(is)
		}
	}
	for i, h := range cfg.History {
		for _, kv := range historyBuildArgs(h.CreatedBy) {
			for _, is := range envSecretIssues(kv, "<image history>", i+1) {
				is.RuleID, is.Title = "image-build-arg-secret", "Secret-named build argument recorded in the image history"
				is.Message = strings.Replace(is.Message, "is set in the image config", "was passed with --build-arg and is recorded in the image history", 1)
				add(is)
			}
		}
		for _, is := range scan("<image history>", []byte(h.CreatedBy)) {
			is.Line = i + 1
			add(is)
		}
	}
	return issues, nil
}

// envSecretIssues flags NAME=value where the name looks like a secret and
// the value is set.
func envSecretIssues(kv, file string, line int) []model.Issue {
	name, value, ok := strings.Cut(kv, "=")
	value = strings.Trim(value, `"'`)
	if !ok || value == "" || strings.HasPrefix(value, "$") || !misconfig.SecretVarName(name) {
		return nil
	}
	return []model.Issue{{
		Scanner:  "secret",
		RuleID:   "image-env-secret",
		Title:    "Secret-named environment variable baked into the image",
		Severity: "HIGH",
		File:     file,
		Line:     line,
		Match:    name + "=<redacted>",
		Message:  name + " is set in the image config, so anyone who can pull the image can read it; pass it at runtime or use a build secret",
		CWEs:     []string{"CWE-798"},
	}}
}

// historyBuildArgs returns the KEY=VALUE build arguments a RUN step
// records: "|2 A=1 B=2 /bin/sh -c ...".
func historyBuildArgs(createdBy string) []string {
	if !strings.HasPrefix(createdBy, "|") {
		return nil
	}
	fields := strings.Fields(createdBy[1:])
	if len(fields) == 0 {
		return nil
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n <= 0 || n >= len(fields) {
		return nil
	}
	var out []string
	for _, f := range fields[1 : n+1] {
		if strings.Contains(f, "=") {
			out = append(out, f)
		}
	}
	return out
}
