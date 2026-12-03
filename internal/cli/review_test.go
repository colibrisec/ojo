package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
)

func TestReviewAndGate(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "requirements.txt", "django==3.2.0\n")
	stubOSVScan(t, []model.Finding{{
		Package: model.Package{Name: "django", Version: "3.2.0", Source: filepath.Join(dir, "requirements.txt")},
		Vulns:   []model.Vulnerability{{ID: "CVE-2026-1", Severity: "HIGH"}},
	}}, nil)
	cfg := filepath.Join(dir, ".ojo.yaml")
	reviews := filepath.Join(dir, "reviews.yaml")
	write(t, dir, ".ojo.yaml", "gate:\n  max:\n    high: 0\nreviews: "+reviews+"\n")

	out, err := run(t, dir, "--scanners", "vuln", "--config", cfg, "-f", "json")
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "Quality gate failed") || !strings.Contains(out, `"fingerprint"`) {
		t.Fatalf("want the gate to fail: %v %s", err, out)
	}
	fp := out[strings.Index(out, `"fingerprint": "`)+len(`"fingerprint": "`):]
	fp = fp[:strings.Index(fp, `"`)]

	cmd := reviewCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"set", fp, "--status", "accepted", "--comment", "upgrade scheduled", "--file", reviews, "--reviewer", "ana"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	out, err = run(t, dir, "--scanners", "vuln", "--config", cfg)
	if err != nil || !strings.Contains(out, "Quality gate passed") {
		t.Fatalf("want the reviewed finding suppressed and the gate passing: %v %s", err, out)
	}

	cmd = reviewCmd()
	buf.Reset()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"list", "--file", reviews})
	if err := cmd.Execute(); err != nil || !strings.Contains(buf.String(), "accepted") {
		t.Errorf("list: %v %s", err, buf.String())
	}
	cmd = reviewCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"set", fp, "--status", "safe", "--file", reviews})
	if err := cmd.Execute(); err == nil {
		t.Error("want --comment required")
	}

	os.Remove(reviews)
	write(t, dir, ".ojo.yaml", "gate:\n  baseline: "+filepath.Join(dir, "base.json")+"\n  max:\n    high: 0\nreviews: "+reviews+"\n")
	if out, err := run(t, dir, "--scanners", "vuln", "--config", cfg, "--write-baseline"); err != nil || !strings.Contains(out, "Wrote 1 findings") {
		t.Fatalf("write baseline: %v %s", err, out)
	}
	if out, err := run(t, dir, "--scanners", "vuln", "--config", cfg); err != nil || !strings.Contains(out, "new findings only") {
		t.Fatalf("baseline should cover the existing finding: %v %s", err, out)
	}
	write(t, dir, ".ojo.yaml", "gate:\n  max:\n    severe: 0\n")
	if _, err := run(t, dir, "--scanners", "vuln", "--config", cfg); err == nil || !strings.Contains(err.Error(), "unknown severity") {
		t.Errorf("want a config error, got %v", err)
	}
}

func TestReviewListAndExpiry(t *testing.T) {
	dir := t.TempDir()
	reviews := filepath.Join(dir, "r.yaml")
	runReview := func(args ...string) (string, error) {
		cmd := reviewCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return buf.String(), err
	}
	if _, err := runReview("list", "--file", reviews); err == nil {
		t.Error("listing an explicit missing file is an error")
	}
	if _, err := runReview("set", "abc", "--status", "safe", "--comment", "x", "--expires", "later", "--file", reviews); err == nil {
		t.Error("want an error for a bad --expires")
	}
	if _, err := runReview("set", "abc", "--status", "maybe", "--comment", "x", "--file", reviews); err == nil {
		t.Error("want an error for a bad --status")
	}
	if _, err := runReview("set", "abc", "--status", "accepted", "--comment", "x", "--expires", "2020-01-01", "--file", reviews, "--rule", "r", "--path", "p"); err != nil {
		t.Fatal(err)
	}
	if out, _ := runReview("list", "--file", reviews); !strings.Contains(out, "(expired 2020-01-01)") {
		t.Errorf("want the expired review marked: %s", out)
	}
	write(t, dir, "empty.yaml", "")
	if out, _ := runReview("list", "--file", filepath.Join(dir, "empty.yaml")); !strings.Contains(out, "No reviews") {
		t.Errorf("got %s", out)
	}

	stubOSVScan(t, []model.Finding{{Package: model.Package{Name: "x", Version: "1"}, Vulns: []model.Vulnerability{{ID: "CVE-1", Severity: "LOW"}}}}, nil)
	out, err := run(t, dir, "--scanners", "vuln", "--reviews-file", reviews)
	if !errors.Is(err, ErrFindingsFound) || !strings.Contains(out, "expired on 2020-01-01") {
		t.Errorf("want the expired review warned about: %v %s", err, out)
	}
	if _, err := run(t, dir, "--scanners", "vuln", "--reviews-file", filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("an explicit missing --reviews-file is an error")
	}
}

func TestImageGate(t *testing.T) {
	stubImageScan(t, []model.Package{{Name: "openssl", Version: "1", Ecosystem: "Debian:12", Source: "dpkg"}}, "debian 12", nil)
	stubOSVScan(t, []model.Finding{{Package: model.Package{Name: "openssl", Version: "1", Source: "dpkg"}, Vulns: []model.Vulnerability{{ID: "CVE-2", Severity: "LOW"}}}}, nil)
	cfg := writePolicy(t, "gate:\n  max:\n    high: 0\n")
	out, err := runImage(t, "--config", cfg, "debian:12")
	if err != nil || !strings.Contains(out, "Quality gate passed") {
		t.Errorf("a LOW finding passes a high: 0 gate: %v %s", err, out)
	}
	cfg = writePolicy(t, "gate:\n  max:\n    low: 0\n")
	if _, err := runImage(t, "--config", cfg, "debian:12"); !errors.Is(err, ErrFindingsFound) {
		t.Errorf("want the gate to fail, got %v", err)
	}
}
