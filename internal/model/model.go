// Package model holds the core types shared across scan engines and reporters.
package model

import "strings"

// Ecosystem identifies a package ecosystem in OSV.dev terms.
type Ecosystem string

const (
	EcosystemGo        Ecosystem = "Go"
	EcosystemNpm       Ecosystem = "npm"
	EcosystemPyPI      Ecosystem = "PyPI"
	EcosystemMaven     Ecosystem = "Maven"
	EcosystemPackagist Ecosystem = "Packagist"
	EcosystemNuGet     Ecosystem = "NuGet"
	EcosystemPub       Ecosystem = "Pub"
	EcosystemCratesIO  Ecosystem = "crates.io"
	EcosystemRubyGems  Ecosystem = "RubyGems"
	EcosystemSwiftURL  Ecosystem = "SwiftURL"

	// EcosystemCocoaPods is not an OSV ecosystem -- OSV has no CocoaPods
	// advisories of its own. internal/osv queries a pod under SwiftURL
	// using the git repository internal/cocoapods resolved into Origin, and
	// skips a pod that has none.
	EcosystemCocoaPods Ecosystem = "CocoaPods"
)

type Package struct {
	Name      string
	Version   string
	Ecosystem Ecosystem
	Source    string // manifest file it was found in
	Origin    string

	// License is the declared license, as an SPDX ID/expression where the
	// source provides one and a free-form name otherwise. Only populated
	// for SBOM output (see internal/license); "" means unknown.
	License string `json:",omitempty"`
}

func (p Package) QueryName() string {
	if p.Origin != "" {
		return p.Origin
	}
	return p.Name
}

type Vulnerability struct {
	ID           string
	Summary      string
	Severity     string
	CVSSVector   string
	FixedVersion string
	Aliases      []string
	URL          string

	// KEV/KEVDateAdded are set by internal/kev when --kev is passed: KEV
	// means this CVE is in CISA's Known Exploited Vulnerabilities catalog
	// (confirmed real-world exploitation, not just a CVSS estimate).
	// Annotation only -- doesn't affect the scan's exit code.
	KEV          bool   `json:"kev,omitempty"`
	KEVDateAdded string `json:"kevDateAdded,omitempty"`

	// Fingerprint identifies this vulnerability in this package across
	// scans, for reviews and baselines; Review is set when it was reviewed
	// and stays reported (status acknowledged).
	Fingerprint string  `json:"fingerprint,omitempty"`
	Review      *Review `json:"review,omitempty"`
}

// Review is a person's decision about a finding, from .ojo/reviews.yaml.
type Review struct {
	Status   string `json:"status" yaml:"status"`
	Reviewer string `json:"reviewer,omitempty" yaml:"reviewer,omitempty"`
	Date     string `json:"date,omitempty" yaml:"date,omitempty"`
	Comment  string `json:"comment,omitempty" yaml:"comment,omitempty"`
}

type Finding struct {
	Package Package
	Vulns   []Vulnerability
}

type Issue struct {
	Scanner  string
	RuleID   string
	Title    string
	Severity string
	File     string
	Line     int
	Match    string
	Message  string

	// CWEs are the applicable CWE IDs (e.g. "CWE-89"), most relevant first.
	// A rule can legitimately map to more than one -- e.g. a hardcoded
	// private key is both CWE-798 (hardcoded credential) and CWE-321
	// (hardcoded crypto key) -- so this is a slice rather than one field.
	CWEs []string `json:"cwes,omitempty"`

	// Category is SonarQube's classification: "vulnerability", "bug",
	// "hotspot" (security-sensitive code a person should review) or
	// "code-smell". Empty means vulnerability for security scanners.
	Category string `json:"category,omitempty"`

	// Fingerprint identifies the finding across scans even as code moves;
	// Review is set when it was reviewed and stays reported.
	Fingerprint string  `json:"fingerprint,omitempty"`
	Review      *Review `json:"review,omitempty"`
}

// Issue categories.
const (
	CategoryVulnerability = "vulnerability"
	CategoryBug           = "bug"
	CategoryHotspot       = "hotspot"
	CategoryCodeSmell     = "code-smell"
)

// CWEURL returns the canonical MITRE reference page for a "CWE-123" style ID.
func CWEURL(cwe string) string {
	return "https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(cwe, "CWE-") + ".html"
}
