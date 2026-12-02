package secret

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/walk"
)

const maxFileSize = 5 << 20

// configExts are file extensions commonly used for configuration, where
// hardcoded secrets are the expected failure mode. Scanning is limited to
// these (plus configNames below) instead of every source file, to keep
// noise/runtime down on large repos.
// ponytail: extension allowlist, add entries if a common config format is missing rather than reworking the approach.
var configExts = map[string]bool{
	".env": true, ".yaml": true, ".yml": true, ".json": true, ".toml": true,
	".ini": true, ".cfg": true, ".conf": true, ".properties": true, ".xml": true,
	".pem": true, ".key": true, ".md": true,
}

var configNames = map[string]bool{
	"dockerfile": true, ".npmrc": true, ".pypirc": true, ".netrc": true,
	".htpasswd": true, ".git-credentials": true, ".dockercfg": true,
}

// sourceExts are source files the rules with scope "all" also check.
var sourceExts = map[string]bool{
	".php": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".jsx": true, ".tsx": true,
	".go": true, ".java": true, ".kt": true, ".kts": true, ".scala": true, ".rb": true, ".cs": true, ".swift": true,
	".rs": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".sql": true, ".sh": true, ".bash": true,
	".zsh": true, ".ps1": true, ".tf": true, ".tfvars": true, ".hcl": true, ".gradle": true, ".vue": true,
	".html": true, ".twig": true, ".erb": true, ".ipynb": true, ".txt": true, ".sample": true, ".dist": true,
}

func isSourceFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(base, ".min.js") {
		return false
	}
	return sourceExts[filepath.Ext(base)]
}

func isConfigFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if configNames[base] || strings.HasPrefix(base, ".env") {
		return true
	}
	return configExts[filepath.Ext(base)]
}

// Scan runs the built-in secret rules, plus extraRules (from
// --secret-rules-file, if any), against every config-shaped file under
// root.
func Scan(root string, extraRules []Rule) ([]model.Issue, error) {
	rules, err := Rules(extraRules)
	if err != nil {
		return nil, err
	}
	var issues []model.Issue
	err = walk.Walk(root, func(path string, d fs.DirEntry) error {
		if !isConfigFile(path) && !isSourceFile(path) {
			return nil
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() > maxFileSize {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		issues = append(issues, ScanContent(path, data, rules)...)
		return nil
	})
	return issues, err
}

// Rules returns the built-in rules merged with extra.
func Rules(extra []Rule) ([]Rule, error) {
	rules, err := DefaultRules()
	if err != nil {
		return nil, err
	}
	return mergeRules(rules, extra)
}

// IsConfigFile reports whether path is a file kind Scan checks.
func IsConfigFile(path string) bool { return isConfigFile(path) }

// ScanContent checks one file's content against rules. path is reported as
// the issue location and decides the test-file placeholder allowance; a
// path that isn't a configuration file gets only the rules scoped to all
// files. Binary content is skipped.
func ScanContent(path string, data []byte, rules []Rule) []model.Issue {
	if !isConfigFile(path) {
		if isLikelyTestFile(path) {
			return nil // test code is full of fixture credentials
		}
		var all []Rule
		for _, r := range rules {
			if r.Scope == "all" {
				all = append(all, r)
			}
		}
		rules = all
		if len(rules) == 0 {
			return nil
		}
	}
	head := data
	if len(head) > 512 {
		head = head[:512]
	}
	if bytes.IndexByte(head, 0) != -1 {
		return nil
	}
	var issues []model.Issue
	lineNum := 0
	isTestFile := isLikelyTestFile(path)
	isTemplate := isTemplateFile(path)
	isSource := !isConfigFile(path)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		lower := strings.ToLower(line)
		for _, r := range rules {
			ok, m := ruleApplies(r, line, lower, r.ID == "generic-secret-assignment")
			if !ok {
				continue
			}
			if isTestFile && looksLikePlaceholder(m) {
				continue
			}
			// Documentation examples, not credentials: DSNs and generic
			// assignments in source comments, generic placeholders anywhere.
			if (r.ID == "db-connection-string" || r.ID == "generic-secret-assignment") && isSource && isCommentLine(line) {
				continue
			}
			if r.ID == "generic-secret-assignment" && isTemplate {
				continue
			}
			if r.ID == "db-connection-string" && isDevDSN(line, path) {
				continue
			}
			issues = append(issues, model.Issue{
				Scanner:  "secret",
				RuleID:   r.ID,
				Title:    r.Description,
				Severity: r.Severity,
				File:     path,
				Line:     lineNum,
				Match:    redact(line),
				Message:  fmt.Sprintf("%s detected", r.Description),
				CWEs:     ruleCWEs[r.ID],
			})
		}
	}
	return issues
}

func ruleApplies(r Rule, line, lowerLine string, skipPlaceholders bool) (bool, string) {
	if len(r.Keywords) > 0 && !hasKeyword(r.Keywords, lowerLine) {
		return false, ""
	}
	// A line can hold more than one candidate match -- e.g. a JSON
	// "KEY_NAME": "value" pair, where the quoted key itself matches the
	// generic pattern before the real secret does. Check every match, not
	// just the first, so an early low-entropy match (a label) can't shadow
	// a real one later on the same line.
	for _, loc := range r.compiled.FindAllStringSubmatchIndex(line, -1) {
		start, end := loc[0], loc[1]
		if g := r.compiled.SubexpIndex("secret"); g > 0 && loc[2*g] >= 0 {
			start, end = loc[2*g], loc[2*g+1]
		}
		m := line[start:end]
		if awsDocumentationCredentials[m] {
			continue
		}
		if r.MinEntropy != 0 && shannonEntropy(m) < r.MinEntropy {
			continue
		}
		if skipPlaceholders && looksLikeGenericPlaceholder(m) {
			continue
		}
		// The keyword has to name the value, not occur inside it: a
		// lowercased base64 hash contains "aws" now and then.
		if len(r.Keywords) > 0 && !hasKeyword(r.Keywords, lowerLine[:start]+" "+lowerLine[end:]) {
			continue
		}
		return true, m
	}
	return false, ""
}

func hasKeyword(keywords []string, lower string) bool {
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func redact(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > 80 {
		line = line[:80] + "..."
	}
	return line
}
