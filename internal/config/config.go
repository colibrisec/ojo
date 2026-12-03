// Package config loads optional .ojo.yaml defaults for CLI flags.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/colibrisec/ojo/internal/review"
)

// Config mirrors a subset of ojo's CLI flags for use as per-repo defaults.
type Config struct {
	Scanners string       `yaml:"scanners"`
	Format   string       `yaml:"format"`
	FailOn   string       `yaml:"fail-on"`
	Severity []string     `yaml:"severity"`
	Quality  Quality      `yaml:"quality"`
	License  License      `yaml:"license"`
	Offline  bool         `yaml:"offline"`
	Hotspots bool         `yaml:"hotspots"`
	Reviews  string       `yaml:"reviews"`
	Gate     *review.Gate `yaml:"gate"`
	DBDir    string       `yaml:"db-dir"`
}

// License is the policy the license scanner checks packages against.
type License struct {
	Allow      []string `yaml:"allow"`
	Deny       []string `yaml:"deny"`
	Exceptions []string `yaml:"exceptions"`
	Unknown    string   `yaml:"unknown"` // warn (default), fail, or ignore
}

// Quality overrides quality thresholds; zero keeps the default.
type Quality struct {
	MaxFunctionLines  int `yaml:"max-function-lines"`
	MaxParameters     int `yaml:"max-parameters"`
	MaxNestingDepth   int `yaml:"max-nesting-depth"`
	MaxComplexity     int `yaml:"max-complexity"`
	MinDuplicateLines int `yaml:"min-duplicate-lines"`
}

// Load reads explicitPath, or ".ojo.yaml" in the current directory if
// explicitPath is empty. A missing default file is not an error (no
// overrides); a missing explicit path is, since that's almost certainly a
// typo. Unrecognized keys are also an error, for the same reason.
func Load(explicitPath string) (*Config, error) {
	path := explicitPath
	if path == "" {
		path = ".ojo.yaml"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && explicitPath == "" {
			return &Config{}, nil
		}
		return nil, err
	}

	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	for _, f := range []struct {
		name  string
		value int
	}{
		{"max-function-lines", c.Quality.MaxFunctionLines},
		{"max-parameters", c.Quality.MaxParameters},
		{"max-nesting-depth", c.Quality.MaxNestingDepth},
		{"max-complexity", c.Quality.MaxComplexity},
		{"min-duplicate-lines", c.Quality.MinDuplicateLines},
	} {
		if f.value < 0 {
			return nil, fmt.Errorf("parsing %s: quality.%s must be positive, got %d", path, f.name, f.value)
		}
	}
	if err := c.Gate.Validate(); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if len(c.License.Allow) > 0 && len(c.License.Deny) > 0 {
		return nil, fmt.Errorf("parsing %s: license.allow and license.deny can't both be set", path)
	}
	switch strings.ToLower(c.FailOn) {
	case "", "any", "none", "info", "low", "medium", "high", "critical":
	default:
		return nil, fmt.Errorf("parsing %s: fail-on must be any, info, low, medium, high, critical or none, got %q", path, c.FailOn)
	}
	for _, sev := range c.Severity {
		switch strings.ToLower(strings.TrimSpace(sev)) {
		case "critical", "high", "medium", "moderate", "low", "info", "unknown":
		default:
			return nil, fmt.Errorf("parsing %s: severity entries must be critical, high, medium, low, info or unknown, got %q", path, sev)
		}
	}
	switch c.License.Unknown {
	case "", "warn", "fail", "ignore":
	default:
		return nil, fmt.Errorf("parsing %s: license.unknown must be warn, fail, or ignore, got %q", path, c.License.Unknown)
	}
	return &c, nil
}
