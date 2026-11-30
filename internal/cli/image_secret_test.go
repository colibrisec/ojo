package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/image"
	"github.com/colibrisec/ojo/internal/model"
)

// captureImageScan stubs the image pull and records the options it got.
func captureImageScan(t *testing.T, pkgs []model.Package) *image.Options {
	t.Helper()
	var got image.Options
	old := imageScan
	imageScan = func(ctx context.Context, ref string, opts image.Options) (image.Result, error) {
		got = opts
		var issues []model.Issue
		if opts.Secrets != nil {
			issues = opts.Secrets("/app/.env", []byte("AWS_ACCESS_KEY_ID=AKIAQ7PLMNBVCXZ6TRWE\n"))
		}
		return image.Result{Packages: pkgs, OS: "alpine 3.20", Issues: issues}, nil
	}
	t.Cleanup(func() { imageScan = old })
	return &got
}

func TestImageCmd_SecretScanner(t *testing.T) {
	opts := captureImageScan(t, nil)
	out, err := runImage(t, "--scanners", "secret", "-f", "json", "alpine:3.20")
	if !errors.Is(err, ErrFindingsFound) {
		t.Fatalf("expected findings, got %v: %s", err, out)
	}
	if opts.Secrets == nil || opts.IsCandidate == nil || !opts.IsCandidate("app/.env") {
		t.Errorf("secret scanning not wired: %+v", opts)
	}
	if !strings.Contains(out, "aws-access-key-id") {
		t.Errorf("expected the AWS key finding in output: %s", out)
	}
}

func TestImageCmd_SecretRulesFile(t *testing.T) {
	captureImageScan(t, nil)
	if _, err := runImage(t, "--scanners", "secret", "--secret-rules-file", filepath.Join(t.TempDir(), "missing.yaml"), "alpine:3.20"); err == nil || !strings.Contains(err.Error(), "loading secret rules") {
		t.Errorf("expected a rules-file error, got %v", err)
	}

	rules := filepath.Join(t.TempDir(), "rules.yaml")
	os.WriteFile(rules, []byte("rules:\n  - id: internal-token\n    description: Internal token\n    regex: \"itok_[a-z0-9]{12}\"\n    severity: HIGH\n"), 0o644)
	opts := captureImageScan(t, nil)
	if out, err := runImage(t, "--scanners", "secret", "--secret-rules-file", rules, "alpine:3.20"); !errors.Is(err, ErrFindingsFound) {
		t.Fatalf("expected findings, got %v: %s", err, out)
	}
	if got := opts.Secrets("/app/conf.yaml", []byte("token: itok_abcdef123456\n")); len(got) != 1 || got[0].RuleID != "internal-token" {
		t.Errorf("custom rule not applied: %+v", got)
	}
}

func TestImageCmd_NoSecretScannerByDefault(t *testing.T) {
	opts := captureImageScan(t, nil)
	if _, err := runImage(t, "alpine:3.20"); err != nil {
		t.Fatal(err)
	}
	if opts.Secrets != nil {
		t.Error("secret scanning should be off unless --scanners secret")
	}
}

// A scratch image with no packages still reports its secrets.
func TestImageCmd_SecretsInImageWithoutPackages(t *testing.T) {
	captureImageScan(t, nil)
	out, err := runImage(t, "--scanners", "secret", "scratch-app:1")
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "aws-access-key-id") {
		t.Errorf("want the secret reported, got %v: %s", err, out)
	}
}
