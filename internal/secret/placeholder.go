package secret

import (
	"path/filepath"
	"strings"
)

var testPathSegments = map[string]bool{
	"test":      true,
	"tests":     true,
	"testdata":  true,
	"fixtures":  true,
	"__tests__": true,
	"mocks":     true,
}

func isLikelyTestFile(path string) bool {
	slash := filepath.ToSlash(path)
	base := strings.ToLower(filepath.Base(slash))
	if strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") {
		return true
	}
	for _, seg := range strings.Split(slash, "/") {
		if testPathSegments[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

var awsDocumentationCredentials = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE":                     true,
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": true,
}

var placeholderMarkers = []string{
	"example", "placeholder", "changeme", "dummy", "fake", "sample",
	"foobar", "hunter2", "yourkey", "testtest", "notreal", "redacted",
}

func looksLikePlaceholder(secret string) bool {
	lower := strings.ToLower(secret)
	for _, m := range placeholderMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return hasSequentialOrRepeatedRun(secret, 8)
}

func hasSequentialOrRepeatedRun(s string, minRun int) bool {
	if len(s) < minRun {
		return false
	}
	repeatRun, seqRun := 1, 1
	for i := 1; i < len(s); i++ {
		prev, cur := s[i-1], s[i]
		if cur == prev {
			repeatRun++
		} else {
			repeatRun = 1
		}
		if cur == prev+1 {
			seqRun++
		} else {
			seqRun = 1
		}
		if repeatRun >= minRun || seqRun >= minRun {
			return true
		}
	}
	return false
}

// genericPlaceholderMarkers mark a value the generic rule shouldn't report
// in any file: documentation and config templates are full of them.
var genericPlaceholderMarkers = []string{
	"your", "here", "replace", "xxx", "todo", "fixme", "insert", "enter",
	"password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
	"${", "{{", "%env(", "%(", "<", "env(", "getenv", "process.env", "*****", "...",
}

// looksLikeGenericPlaceholder reports whether a generic-rule match is a
// placeholder, a template reference, or a plain word rather than a secret.
func looksLikeGenericPlaceholder(secret string) bool {
	if looksLikePlaceholder(secret) {
		return true
	}
	lower := strings.ToLower(strings.Trim(secret, `"'`))
	for _, m := range genericPlaceholderMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	// A lowercase identifier with no digits (completion_tokens, my-app-key)
	// is a name, not generated key material.
	for _, r := range lower {
		if (r < 'a' || r > 'z') && r != '_' && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

// isTemplateFile reports whether path is an example or template that ships
// placeholder values (.env.example, config.yml.dist, settings.sample.json).
func isTemplateFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	for _, m := range []string{".example", ".dist", ".sample", ".template", ".tmpl"} {
		if strings.HasSuffix(base, m) || strings.Contains(base, m+".") {
			return true
		}
	}
	return strings.HasPrefix(base, "example.") || strings.HasPrefix(base, "sample.")
}

// isCommentLine reports whether a source line is a comment or docblock line.
func isCommentLine(line string) bool {
	t := strings.TrimSpace(line)
	for _, p := range []string{"*", "/*", "//", "#", "--", "<!--", "{{--"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}
