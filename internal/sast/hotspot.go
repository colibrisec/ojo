package sast

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/colibrisec/ojo/internal/model"
)

// Hotspots turns on the security hotspot rules: code that isn't a
// vulnerability on its own but that a person should review, as in
// SonarQube's hotspot model.
var Hotspots bool

type hotspotRule struct {
	kind     string // rule ID suffix; the ID is <lang>-hotspot-<kind>
	sonar    string // SonarQube's hotspot category
	severity string
	title    string
	message  string
	patterns map[string]*regexp.Regexp // by language prefix
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var hotspotRules = []hotspotRule{
	{
		kind: "weak-random", sonar: "weak-cryptography", severity: "LOW",
		title:   "Non-cryptographic random number generator",
		message: "%s isn't cryptographically secure; if the value is a token, key, password or ID an attacker shouldn't guess, use a CSPRNG (crypto.getRandomValues, random_bytes/random_int, secrets, SecureRandom, crypto/rand)",
		patterns: map[string]*regexp.Regexp{
			"js":   re(`\bMath\.random\s*\(`),
			"php":  re(`(?:^|[^\w>:$])(rand|mt_rand|lcg_value|array_rand|str_shuffle|shuffle|uniqid)\s*\(`),
			"py":   re(`\brandom\.(random|randint|randrange|choice|choices|shuffle|sample|uniform|getrandbits)\s*\(`),
			"ruby": re(`(?:^|[^\w.:])(rand|srand)\b\s*(?:\(|\d)|\bRandom\.(new|rand)\b`),
			"java": re(`new\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(`),
			"go":   re(`"math/rand(?:/v2)?"`),
		},
	},
	{
		kind: "cleartext-url", sonar: "encrypt-data", severity: "LOW",
		title:   "Clear-text protocol",
		message: "%s sends data unencrypted; use https://, sftp:// or wss:// unless this host is only ever reached on a trusted network",
		patterns: map[string]*regexp.Regexp{
			"*": re(`["'` + "`" + `]((?:http|ftp|telnet|ws)://[^\s"'` + "`" + `/?#]+)`),
		},
	},
	{
		kind: "debug-mode", sonar: "insecure-conf", severity: "LOW",
		title:   "Debug features enabled",
		message: "%s turns on debug output that exposes stack traces, settings or internals to users; keep it off in production",
		patterns: map[string]*regexp.Regexp{
			"py":   re(`^\s*DEBUG\s*=\s*True\b|\.run\([^)]*\bdebug\s*=\s*True`),
			"php":  re(`ini_set\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|on|true)\b|\bDebug::enable\(`),
			"js":   re(`\bapp\.use\(\s*errorhandler\(`),
			"java": re(`@EnableWebSecurity\(\s*debug\s*=\s*true`),
			"ruby": re(`consider_all_requests_local\s*=\s*true`),
		},
	},
	{
		kind: "file-permissions", sonar: "permission", severity: "LOW",
		title:   "Permissive file permissions",
		message: "%s gives every user on the system write access; grant only the owner and group what they need",
		patterns: map[string]*regexp.Regexp{
			"php":  re(`\b(?:chmod|mkdir)\s*\([^)]*,\s*0?777\b|\bumask\(\s*0+\s*\)`),
			"py":   re(`\bos\.(?:chmod|mkdir|makedirs)\([^)]*0o?777\b|\bos\.umask\(\s*0\s*\)`),
			"js":   re(`\b(?:chmod|chmodSync|mkdir|mkdirSync)\([^)]*(?:0o777|['"]777['"]|\b511\b)|\bprocess\.umask\(\s*0\s*\)`),
			"java": re(`PosixFilePermissions\.fromString\(\s*"rwxrwxrwx"|\.set(?:Writable|Readable|Executable)\(\s*true\s*,\s*false\s*\)`),
			"go":   re(`\bos\.(?:Chmod|Mkdir|MkdirAll|WriteFile|OpenFile)\([^)]*\b0o?777\b`),
			"ruby": re(`\b(?:File|FileUtils)\.(?:chmod|mkdir_p|mkdir)\([^)]*0o?777\b`),
		},
	},
	{
		kind: "csrf-disabled", sonar: "csrf", severity: "LOW",
		title:   "CSRF protection disabled",
		message: "%s turns off CSRF protection, so another site can make a logged-in user's browser submit requests; keep it on for anything using cookie sessions",
		patterns: map[string]*regexp.Regexp{
			"py":   re(`@csrf_exempt\b|\bWTF_CSRF_ENABLED\s*=\s*False`),
			"java": re(`\.csrf\(\)\s*\.\s*disable\(\)|\.csrf\(\s*(?:\w+\s*->\s*\w+\.disable\(\)|AbstractHttpConfigurer::disable)\s*\)`),
			"ruby": re(`skip_(?:before_)?action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session`),
			"php":  re(`protected\s+\$except\s*=\s*\[\s*['"]`),
		},
	},
}

var cleartextAllowedHost = re(`^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[\w.-]*\.(?:local|localhost|test|example|invalid|internal)|(?:[\w-]+\.)*example\.(?:com|org|net)|(?:www\.)?w3\.org|(?:[\w-]+\.)*xmlsoap\.org|(?:[\w-]+\.)*openxmlformats\.org|schemas\.[\w.-]+|purl\.org|ns\.adobe\.com|java\.sun\.com|xmlns\.[\w.-]+)(?::\d+)?$`)

// hotspotLang maps a source file to its rule ID prefix.
func hotspotLang(path string) string {
	switch filepath.Ext(path) {
	case ".go":
		return "go"
	case ".py":
		return "py"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".java":
		return "java"
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx":
		return "js"
	}
	return ""
}

// scanHotspots runs the hotspot rules over a file's code lines, skipping
// comments.
func scanHotspots(path string, src []byte) []model.Issue {
	lang := hotspotLang(path)
	if lang == "" {
		return nil
	}
	var issues []model.Issue
	inBlock := false
	for i, line := range strings.Split(string(src), "\n") {
		t := strings.TrimSpace(line)
		if inBlock {
			if strings.Contains(t, "*/") {
				inBlock = false
			}
			continue
		}
		if strings.HasPrefix(t, "/*") {
			inBlock = !strings.Contains(t, "*/")
			continue
		}
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") && lang != "php" || strings.HasPrefix(t, "*") {
			continue
		}
		for _, r := range hotspotRules {
			p := r.patterns[lang]
			if p == nil {
				p = r.patterns["*"]
			}
			if p == nil {
				continue
			}
			m := p.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			what := strings.TrimSpace(m[0])
			if r.kind == "cleartext-url" {
				host := m[1][strings.Index(m[1], "://")+3:]
				if cleartextAllowedHost.MatchString(strings.ToLower(host)) {
					continue
				}
				what = m[1]
			}
			id := lang + "-hotspot-" + r.kind
			issues = append(issues, model.Issue{
				Scanner: "sast", RuleID: id, Title: r.title, Severity: r.severity,
				File: path, Line: i + 1, Message: fmt.Sprintf(r.message, what) + " (SonarQube category: " + r.sonar + ")",
				CWEs: cweFor(id), Category: model.CategoryHotspot,
			})
		}
	}
	return issues
}

// bugKinds are the reliability rules; everything else in sast is a
// vulnerability unless it's a hotspot.
var bugKinds = map[string]bool{"empty-exception-handler": true, "empty-block": true, "unreachable-code": true}

func categorize(issues []model.Issue) []model.Issue {
	for i := range issues {
		if issues[i].Category != "" {
			continue
		}
		issues[i].Category = model.CategoryVulnerability
		if bugKinds[ruleKind(issues[i].RuleID)] {
			issues[i].Category = model.CategoryBug
		}
	}
	return issues
}
