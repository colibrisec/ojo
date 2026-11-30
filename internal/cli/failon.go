package cli

import (
	"fmt"
	"strings"

	"github.com/colibrisec/ojo/internal/model"
)

const failOnUsage = "exit 1 only if a finding is at or above this severity: any (default), info, low, medium, high, critical, or none to always exit 0; findings with no severity count only at any"

var failOnRanks = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// resolveFailOn picks the --fail-on flag over the config value.
func resolveFailOn(flag string, flagSet bool, cfg string) (string, error) {
	v := cfg
	if flagSet || v == "" {
		v = flag
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		v = "any"
	}
	if _, ok := failOnRanks[v]; !ok && v != "any" && v != "none" {
		return "", fmt.Errorf("--fail-on must be any, info, low, medium, high, critical or none, got %q", v)
	}
	return v, nil
}

func severityRankOf(sev string) (int, bool) {
	switch strings.ToUpper(sev) {
	case "MODERATE":
		sev = "MEDIUM"
	case "NOTE":
		sev = "INFO"
	}
	r, ok := failOnRanks[strings.ToLower(sev)]
	return r, ok
}

// failsThreshold reports whether any finding or issue meets failOn.
func failsThreshold(failOn string, findings []model.Finding, issues []model.Issue) bool {
	switch failOn {
	case "none":
		return false
	case "any", "":
		return len(findings) > 0 || len(issues) > 0
	}
	limit := failOnRanks[failOn]
	meets := func(sev string) bool {
		r, ok := severityRankOf(sev)
		return ok && r <= limit
	}
	for _, f := range findings {
		for _, v := range f.Vulns {
			if meets(v.Severity) {
				return true
			}
		}
	}
	for _, i := range issues {
		if meets(i.Severity) {
			return true
		}
	}
	return false
}
