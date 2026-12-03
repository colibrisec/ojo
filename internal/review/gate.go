package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/colibrisec/ojo/internal/model"
)

// Gate is the gate: section of .ojo.yaml.
type Gate struct {
	// Baseline, when set, makes the limits apply only to findings that
	// aren't in it (new code); write it with --write-baseline.
	Baseline string `yaml:"baseline"`
	// Max is the most findings allowed per severity; a severity left out
	// is unlimited.
	Max map[string]int `yaml:"max"`
	// Categories limits which findings count: vulnerability, bug, hotspot,
	// code-smell. Empty means all.
	Categories []string `yaml:"categories"`
	// UnreviewedHotspots is the most hotspots allowed without a review.
	UnreviewedHotspots *int `yaml:"unreviewed-hotspots"`
}

// Configured reports whether g sets any condition.
func (g *Gate) Configured() bool {
	return g != nil && (len(g.Max) > 0 || g.UnreviewedHotspots != nil)
}

// Validate checks the gate's values.
func (g *Gate) Validate() error {
	if g == nil {
		return nil
	}
	for sev, n := range g.Max {
		switch strings.ToLower(sev) {
		case "critical", "high", "medium", "low", "info", "unknown":
		default:
			return fmt.Errorf("gate.max: unknown severity %q (critical, high, medium, low, info, unknown)", sev)
		}
		if n < 0 {
			return fmt.Errorf("gate.max.%s must be 0 or more", sev)
		}
	}
	for _, c := range g.Categories {
		switch c {
		case model.CategoryVulnerability, model.CategoryBug, model.CategoryHotspot, model.CategoryCodeSmell:
		default:
			return fmt.Errorf("gate.categories: unknown category %q (vulnerability, bug, hotspot, code-smell)", c)
		}
	}
	if g.UnreviewedHotspots != nil && *g.UnreviewedHotspots < 0 {
		return errors.New("gate.unreviewed-hotspots must be 0 or more")
	}
	return nil
}

// Condition is one gate check.
type Condition struct {
	Name   string `json:"name"`
	Actual int    `json:"actual"`
	Max    int    `json:"max"`
	Passed bool   `json:"passed"`
}

// Result is the gate's outcome.
type Result struct {
	Passed     bool        `json:"passed"`
	NewOnly    bool        `json:"newOnly"`
	Conditions []Condition `json:"conditions"`
}

// Baseline is a set of finding fingerprints.
type Baseline struct {
	Created      string   `json:"created"`
	Fingerprints []string `json:"fingerprints"`
}

// LoadBaseline reads a baseline written by WriteBaseline.
func LoadBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading baseline: %w (create it with --write-baseline)", err)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parsing baseline %s: %w", path, err)
	}
	set := make(map[string]bool, len(b.Fingerprints))
	for _, fp := range b.Fingerprints {
		set[fp] = true
	}
	return set, nil
}

// WriteBaseline records every finding's fingerprint in path.
func WriteBaseline(path string, findings []model.Finding, issues []model.Issue, now time.Time) (int, error) {
	var fps []string
	for _, f := range findings {
		for _, v := range f.Vulns {
			fps = append(fps, v.Fingerprint)
		}
	}
	for _, i := range issues {
		fps = append(fps, i.Fingerprint)
	}
	sort.Strings(fps)
	data, err := json.MarshalIndent(Baseline{Created: now.UTC().Format(time.RFC3339), Fingerprints: fps}, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	return len(fps), os.WriteFile(path, append(data, '\n'), 0o644)
}

// Evaluate checks findings against the gate. Vulnerabilities count as
// category vulnerability; an issue with no category does too.
func (g *Gate) Evaluate(findings []model.Finding, issues []model.Issue, baseline map[string]bool) Result {
	counted := func(category, fp string) bool {
		if baseline != nil && baseline[fp] {
			return false
		}
		if category == "" {
			category = model.CategoryVulnerability
		}
		if len(g.Categories) == 0 {
			return true
		}
		for _, c := range g.Categories {
			if c == category {
				return true
			}
		}
		return false
	}
	bySev := map[string]int{}
	unreviewed := 0
	for _, f := range findings {
		for _, v := range f.Vulns {
			if counted("", v.Fingerprint) {
				bySev[normSev(v.Severity)]++
			}
		}
	}
	for _, i := range issues {
		if !counted(i.Category, i.Fingerprint) {
			continue
		}
		bySev[normSev(i.Severity)]++
		if i.Category == model.CategoryHotspot && i.Review == nil {
			unreviewed++
		}
	}
	r := Result{Passed: true, NewOnly: baseline != nil}
	add := func(name string, actual, max int) {
		c := Condition{Name: name, Actual: actual, Max: max, Passed: actual <= max}
		r.Conditions = append(r.Conditions, c)
		if !c.Passed {
			r.Passed = false
		}
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		for k, max := range g.Max {
			if strings.ToLower(k) == sev {
				add(sev+" findings", bySev[sev], max)
			}
		}
	}
	if g.UnreviewedHotspots != nil {
		add("unreviewed hotspots", unreviewed, *g.UnreviewedHotspots)
	}
	return r
}

func normSev(s string) string {
	s = strings.ToLower(s)
	switch s {
	case "moderate":
		return "medium"
	case "critical", "high", "medium", "low", "info":
		return s
	}
	return "unknown"
}

// Summary is a one-line description of the result.
func (r Result) Summary() string {
	var parts []string
	for _, c := range r.Conditions {
		mark := "ok"
		if !c.Passed {
			mark = "FAILED"
		}
		parts = append(parts, fmt.Sprintf("%s %d/%d %s", c.Name, c.Actual, c.Max, mark))
	}
	state := "passed"
	if !r.Passed {
		state = "failed"
	}
	scope := ""
	if r.NewOnly {
		scope = " (new findings only)"
	}
	return fmt.Sprintf("Quality gate %s%s: %s", state, scope, strings.Join(parts, ", "))
}
