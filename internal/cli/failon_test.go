package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
)

func TestFailsThreshold(t *testing.T) {
	high := []model.Issue{{Severity: "HIGH"}}
	low := []model.Issue{{Severity: "LOW"}}
	unknown := []model.Finding{{Vulns: []model.Vulnerability{{Severity: ""}}}}
	moderate := []model.Finding{{Vulns: []model.Vulnerability{{Severity: "LOW"}, {Severity: "MODERATE"}}}}
	cases := []struct {
		name     string
		failOn   string
		findings []model.Finding
		issues   []model.Issue
		want     bool
	}{
		{"any fails on anything", "any", nil, low, true},
		{"any passes when clean", "any", nil, nil, false},
		{"none never fails", "none", nil, high, false},
		{"high fails on high", "high", nil, high, true},
		{"high passes on low", "high", nil, low, false},
		{"critical passes on high", "critical", nil, high, false},
		{"medium counts the worst vuln", "medium", moderate, nil, true},
		{"unknown severity only at any", "low", unknown, nil, false},
		{"unknown severity at any", "any", unknown, nil, true},
		{"info fails on low", "info", nil, low, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := failsThreshold(c.failOn, c.findings, c.issues); got != c.want {
				t.Errorf("failsThreshold(%q) = %v, want %v", c.failOn, got, c.want)
			}
		})
	}
}

func TestResolveFailOn(t *testing.T) {
	if v, _ := resolveFailOn("any", false, "High"); v != "high" {
		t.Errorf("config value should apply when the flag isn't set, got %q", v)
	}
	if v, _ := resolveFailOn("critical", true, "high"); v != "critical" {
		t.Errorf("flag should win over config, got %q", v)
	}
	if _, err := resolveFailOn("severe", true, ""); err == nil {
		t.Error("expected an error for an unknown level")
	}
}

func TestFsCmd_FailOn(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n") // CRITICAL

	if _, err := run(t, dir, "--scanners", "secret", "--fail-on", "critical"); !errors.Is(err, ErrFindingsFound) {
		t.Errorf("--fail-on critical with a CRITICAL finding: expected ErrFindingsFound, got %v", err)
	}
	out, err := run(t, dir, "--scanners", "secret", "--fail-on", "none")
	if err != nil {
		t.Errorf("--fail-on none: expected exit 0, got %v", err)
	}
	if out == "" {
		t.Error("--fail-on none should still print the findings")
	}

	cfgDir := t.TempDir()
	cfg := filepath.Join(cfgDir, ".ojo.yaml")
	if err := os.WriteFile(cfg, []byte("fail-on: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--config", cfg); err != nil {
		t.Errorf("fail-on: none in .ojo.yaml: expected exit 0, got %v", err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--config", cfg, "--fail-on", "high"); !errors.Is(err, ErrFindingsFound) {
		t.Errorf("--fail-on should override .ojo.yaml, got %v", err)
	}
	if _, err := run(t, dir, "--scanners", "secret", "--fail-on", "bogus"); err == nil || errors.Is(err, ErrFindingsFound) {
		t.Errorf("expected a validation error for --fail-on bogus, got %v", err)
	}
}
