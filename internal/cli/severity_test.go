package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
)

func TestSeverityFilter(t *testing.T) {
	keep, err := parseSeverities([]string{"high", " Critical ", ""})
	if err != nil {
		t.Fatal(err)
	}
	o := &severityOpts{keep: keep}
	findings := []model.Finding{
		{Package: model.Package{Name: "a"}, Vulns: []model.Vulnerability{{ID: "1", Severity: "HIGH"}, {ID: "2", Severity: "LOW"}}},
		{Package: model.Package{Name: "b"}, Vulns: []model.Vulnerability{{ID: "3", Severity: "MODERATE"}}},
	}
	issues := []model.Issue{{RuleID: "x", Severity: "CRITICAL"}, {RuleID: "y", Severity: "MEDIUM"}, {RuleID: "z"}}
	f, i := o.filter(findings, issues)
	if len(f) != 1 || f[0].Package.Name != "a" || len(f[0].Vulns) != 1 || f[0].Vulns[0].ID != "1" {
		t.Errorf("findings = %+v", f)
	}
	if len(i) != 1 || i[0].RuleID != "x" {
		t.Errorf("issues = %+v", i)
	}
	if len(findings[0].Vulns) != 2 {
		t.Error("filter modified its input")
	}

	keep, _ = parseSeverities([]string{"medium", "unknown"})
	o = &severityOpts{keep: keep}
	f, i = o.filter(findings, issues)
	if len(f) != 1 || f[0].Package.Name != "b" || len(i) != 2 || i[0].RuleID != "y" || i[1].RuleID != "z" {
		t.Errorf("medium,unknown: findings %+v issues %+v", f, i)
	}

	var none *severityOpts
	if f, i := none.filter(findings, issues); len(f) != 2 || len(i) != 3 {
		t.Error("nil filter should keep everything")
	}
	if k, err := parseSeverities(nil); k != nil || err != nil {
		t.Errorf("empty list = %v, %v", k, err)
	}
	if _, err := parseSeverities([]string{"severe"}); err == nil {
		t.Error("expected an error for an unknown severity")
	}
}

func TestFsCmd_Severity(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n") // CRITICAL

	out, err := run(t, dir, "--scanners", "secret", "--severity", "high")
	if err != nil {
		t.Errorf("--severity high with only a CRITICAL finding: expected exit 0, got %v", err)
	}
	if !strings.Contains(out, "No issues found") {
		t.Errorf("expected the CRITICAL finding to be filtered out, got %q", out)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--severity", "CRITICAL"); !errors.Is(err, ErrFindingsFound) {
		t.Errorf("--severity CRITICAL: expected ErrFindingsFound, got %v", err)
	}

	cfg := filepath.Join(t.TempDir(), ".ojo.yaml")
	if err := os.WriteFile(cfg, []byte("severity: [low, medium]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--config", cfg); err != nil {
		t.Errorf("severity in .ojo.yaml: expected exit 0, got %v", err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--config", cfg, "--severity", "critical,high"); !errors.Is(err, ErrFindingsFound) {
		t.Errorf("--severity should override .ojo.yaml, got %v", err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--severity", "bogus"); err == nil || errors.Is(err, ErrFindingsFound) {
		t.Errorf("expected a validation error for --severity bogus, got %v", err)
	}
	if err := os.WriteFile(cfg, []byte("severity: [urgent]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--config", cfg); err == nil || errors.Is(err, ErrFindingsFound) {
		t.Errorf("expected a config validation error, got %v", err)
	}
}
