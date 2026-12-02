package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/colibrisec/ojo/internal/model"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintStability(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "a.php")
	write(t, f, "<?php\n$a = rand();\n$b = rand();\n")
	before := []model.Issue{{RuleID: "r", File: f, Line: 2}, {RuleID: "r", File: f, Line: 3}}
	Fingerprint(root, nil, before)
	if before[0].Fingerprint == before[1].Fingerprint {
		t.Fatal("different lines must get different fingerprints")
	}

	write(t, f, "<?php\n// added\n\n$a  =  rand();\n$b = rand();\n")
	after := []model.Issue{{RuleID: "r", File: f, Line: 5}, {RuleID: "r", File: f, Line: 4}}
	Fingerprint(root, nil, after)
	if after[1].Fingerprint != before[0].Fingerprint || after[0].Fingerprint != before[1].Fingerprint {
		t.Errorf("fingerprints should survive code moving and whitespace changes: %v %v", before, after)
	}

	write(t, f, "<?php\nrand();\nrand();\n")
	dup := []model.Issue{{RuleID: "r", File: f, Line: 3}, {RuleID: "r", File: f, Line: 2}}
	Fingerprint(root, nil, dup)
	if dup[0].Fingerprint == dup[1].Fingerprint {
		t.Error("identical lines must still get distinct fingerprints")
	}

	v1 := []model.Finding{{Package: model.Package{Name: "lodash", Version: "4.17.1", Source: filepath.Join(root, "package-lock.json")}, Vulns: []model.Vulnerability{{ID: "CVE-1"}}}}
	v2 := []model.Finding{{Package: model.Package{Name: "lodash", Version: "4.17.2", Source: filepath.Join(root, "package-lock.json")}, Vulns: []model.Vulnerability{{ID: "CVE-1"}}}}
	Fingerprint(root, v1, nil)
	Fingerprint(root, v2, nil)
	if v1[0].Vulns[0].Fingerprint != v2[0].Vulns[0].Fingerprint {
		t.Error("a vulnerability's fingerprint should survive a version bump that doesn't fix it")
	}
}

func TestApply(t *testing.T) {
	issues := []model.Issue{{RuleID: "a", Fingerprint: "f1"}, {RuleID: "b", Fingerprint: "f2"}, {RuleID: "c", Fingerprint: "f3"}, {RuleID: "d", Fingerprint: "f4"}}
	findings := []model.Finding{{Package: model.Package{Name: "p"}, Vulns: []model.Vulnerability{{ID: "CVE-1", Fingerprint: "v1"}, {ID: "CVE-2", Fingerprint: "v2"}}}}
	f := File{Reviews: []Entry{
		{Fingerprint: "f1", Status: Safe, Reviewer: "ana", Comment: "fine"},
		{Fingerprint: "f2", Status: Acknowledged, Comment: "known"},
		{Fingerprint: "f3", Status: Accepted, Comment: "later", Expires: "2020-01-01"},
		{Fingerprint: "v1", Status: FalsePositive, Comment: "not reachable"},
	}}
	kf, sf, ki, si, expired := Apply(f, findings, issues, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if len(si) != 1 || si[0].Issue.RuleID != "a" || !strings.Contains(si[0].Reason, "reviewed safe by ana: fine") {
		t.Errorf("suppressed issues: %+v", si)
	}
	if len(ki) != 3 || ki[0].Review == nil || ki[0].Review.Status != Acknowledged || ki[1].Review != nil {
		t.Errorf("kept issues: %+v", ki)
	}
	if len(expired) != 1 || expired[0].Fingerprint != "f3" {
		t.Errorf("expired: %+v", expired)
	}
	if len(sf) != 1 || len(kf) != 1 || len(kf[0].Vulns) != 1 || kf[0].Vulns[0].ID != "CVE-2" {
		t.Errorf("findings: kept %+v suppressed %+v", kf, sf)
	}
}

func TestLoadSaveAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".ojo", "reviews.yaml")
	var f File
	f.Set(Entry{Fingerprint: "x", Status: Safe, Comment: "c"})
	f.Set(Entry{Fingerprint: "x", Status: Acknowledged, Comment: "c2"})
	if err := f.Set(Entry{Fingerprint: "y", Status: "maybe"}); err == nil {
		t.Error("want an error for an unknown status")
	}
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || len(got.Reviews) != 1 || got.Reviews[0].Status != Acknowledged {
		t.Fatalf("got %+v, %v", got, err)
	}
	write(t, path, "reviews:\n  - fingerprint: x\n    status: nope\n    comment: c\n")
	if _, err := Load(path); err == nil {
		t.Error("want an error for an invalid status in the file")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("an explicit missing file is an error")
	}
}

func TestGate(t *testing.T) {
	zero := 0
	g := &Gate{Max: map[string]int{"high": 0, "Medium": 1}, Categories: []string{"vulnerability", "hotspot"}, UnreviewedHotspots: &zero}
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	findings := []model.Finding{{Vulns: []model.Vulnerability{{Severity: "HIGH", Fingerprint: "old"}, {Severity: "MODERATE", Fingerprint: "v"}}}}
	issues := []model.Issue{
		{Severity: "MEDIUM", Category: "vulnerability", Fingerprint: "i1"},
		{Severity: "HIGH", Category: "code-smell", Fingerprint: "i2"},
		{Severity: "LOW", Category: "hotspot", Fingerprint: "h1"},
		{Severity: "LOW", Category: "hotspot", Fingerprint: "h2", Review: &model.Review{Status: Acknowledged}},
	}
	r := g.Evaluate(findings, issues, nil)
	if r.Passed || r.Conditions[0].Actual != 1 || r.Conditions[1].Actual != 2 || r.Conditions[2].Actual != 1 {
		t.Errorf("got %+v", r)
	}
	r = g.Evaluate(findings, issues, map[string]bool{"old": true, "v": true, "h1": true})
	if !r.Passed || !r.NewOnly {
		t.Errorf("with a baseline only new findings count: %+v", r)
	}
	for _, bad := range []*Gate{{Max: map[string]int{"severe": 0}}, {Max: map[string]int{"high": -1}}, {Categories: []string{"style"}}} {
		if bad.Validate() == nil {
			t.Errorf("want a validation error for %+v", bad)
		}
	}
	if (&Gate{Baseline: "x"}).Configured() {
		t.Error("a gate with no limits isn't configured")
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b", "baseline.json")
	n, err := WriteBaseline(path, []model.Finding{{Vulns: []model.Vulnerability{{Fingerprint: "v"}}}}, []model.Issue{{Fingerprint: "i"}}, time.Now())
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	set, err := LoadBaseline(path)
	if err != nil || !set["v"] || !set["i"] {
		t.Fatalf("got %v, %v", set, err)
	}
	if _, err := LoadBaseline(filepath.Join(t.TempDir(), "none.json")); err == nil || !strings.Contains(err.Error(), "--write-baseline") {
		t.Errorf("want a pointer to --write-baseline, got %v", err)
	}
}

func TestSummaryAndLoadErrors(t *testing.T) {
	r := Result{Passed: false, NewOnly: true, Conditions: []Condition{{Name: "high findings", Actual: 2, Max: 0}, {Name: "unreviewed hotspots", Actual: 0, Max: 0, Passed: true}}}
	if s := r.Summary(); s != "Quality gate failed (new findings only): high findings 2/0 FAILED, unreviewed hotspots 0/0 ok" {
		t.Errorf("got %q", s)
	}
	if s := (Result{Passed: true}).Summary(); !strings.HasPrefix(s, "Quality gate passed:") {
		t.Errorf("got %q", s)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"nofp.yaml":    "reviews:\n  - status: safe\n    comment: c\n",
		"expires.yaml": "reviews:\n  - fingerprint: x\n    status: safe\n    comment: c\n    expires: soon\n",
		"bad.yaml":     "reviews: [\n",
		"unknown.yaml": "reviews:\n  - fingerprint: x\n    status: safe\n    color: red\n",
	} {
		p := filepath.Join(dir, name)
		write(t, p, body)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	p := filepath.Join(dir, "empty.yaml")
	write(t, p, "")
	if f, err := Load(p); err != nil || len(f.Reviews) != 0 {
		t.Errorf("an empty file is no reviews: %v %v", f, err)
	}
	wd, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(wd)
	if f, err := Load(""); err != nil || len(f.Reviews) != 0 {
		t.Errorf("a missing default file is no reviews: %v %v", f, err)
	}
	if err := Save("", File{Reviews: []Entry{{Fingerprint: "a", Status: Safe, Comment: "c"}}}); err != nil {
		t.Fatal(err)
	}
	if f, err := Load(""); err != nil || len(f.Reviews) != 1 {
		t.Errorf("default path round trip: %v %v", f, err)
	}
	if !(Entry{Expires: "2020-01-01"}).Expired(time.Now()) || (Entry{}).Expired(time.Now()) {
		t.Error("Expired")
	}
	noFile := []model.Issue{{RuleID: "r", File: "/nonexistent", Line: 3, Message: "m"}}
	Fingerprint("", nil, noFile)
	if noFile[0].Fingerprint == "" {
		t.Error("an issue whose file can't be read still gets a fingerprint, from its message")
	}
}
