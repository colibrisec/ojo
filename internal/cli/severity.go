package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/model"
)

const severityUsage = "only report findings with these severities, comma-separated: critical, high, medium, low, info, unknown (default: all); also severity: in .ojo.yaml"

var severityNames = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}

type severityOpts struct {
	flag string
	keep map[string]bool
}

func (o *severityOpts) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.flag, "severity", "", severityUsage)
}

// resolve picks the --severity flag over the config value.
func (o *severityOpts) resolve(cmd *cobra.Command, cfg []string) error {
	list := cfg
	if cmd.Flags().Changed("severity") {
		list = strings.Split(o.flag, ",")
	}
	keep, err := parseSeverities(list)
	if err != nil {
		return err
	}
	o.keep = keep
	return nil
}

func parseSeverities(list []string) (map[string]bool, error) {
	keep := map[string]bool{}
	for _, s := range list {
		s = normalizeSeverity(s)
		if s == "" {
			continue
		}
		if !knownSeverity(s) {
			return nil, fmt.Errorf("--severity accepts critical, high, medium, low, info or unknown, got %q", strings.ToLower(s))
		}
		keep[s] = true
	}
	if len(keep) == 0 {
		return nil, nil
	}
	return keep, nil
}

func normalizeSeverity(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	switch s {
	case "MODERATE":
		return "MEDIUM"
	case "NOTE":
		return "INFO"
	}
	return s
}

func (o *severityOpts) matches(sev string) bool {
	s := normalizeSeverity(sev)
	if !knownSeverity(s) {
		s = "UNKNOWN"
	}
	return o.keep[s]
}

func knownSeverity(s string) bool {
	for _, n := range severityNames {
		if s == n {
			return true
		}
	}
	return false
}

// filter drops vulnerabilities and issues whose severity isn't selected.
func (o *severityOpts) filter(findings []model.Finding, issues []model.Issue) ([]model.Finding, []model.Issue) {
	if o == nil || o.keep == nil {
		return findings, issues
	}
	var keptFindings []model.Finding
	for _, f := range findings {
		var vulns []model.Vulnerability
		for _, v := range f.Vulns {
			if o.matches(v.Severity) {
				vulns = append(vulns, v)
			}
		}
		if len(vulns) > 0 {
			f.Vulns = vulns
			keptFindings = append(keptFindings, f)
		}
	}
	var keptIssues []model.Issue
	for _, i := range issues {
		if o.matches(i.Severity) {
			keptIssues = append(keptIssues, i)
		}
	}
	return keptFindings, keptIssues
}
