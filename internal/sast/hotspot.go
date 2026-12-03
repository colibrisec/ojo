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
			"php":  re(`(?:^|[^\w>:$])(rand|mt_rand|lcg_value|str_shuffle)\s*\(`),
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
			"*": re(`(\b(?:href|src|action|content|xmlns(?::\w+)?)\s*=\s*)?["'` + "`" + `]((?:http|ftp|telnet|ws)://[^\s"'` + "`" + `/?#]*)(["'` + "`" + `]?)`),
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
		message: "%s gives users other than the owner and group access; grant only what they need",
		patterns: map[string]*regexp.Regexp{
			"php":  re(`\bchmod\s*\([^,()]+,\s*0[0-7]?[0-7]{2}[1-7]\b|\bmkdir\s*\([^)]*,\s*0?777\b|\bumask\(\s*0+\s*\)`),
			"py":   re(`\bos\.chmod\([^)]*,\s*0o[0-7]?[0-7]{2}[1-7]\b|\bos\.(?:mkdir|makedirs)\([^)]*0o?777\b|\bos\.umask\(\s*0\s*\)`),
			"js":   re(`\b(?:chmod|chmodSync)\([^)]*,\s*(?:0o[0-7]?[0-7]{2}[1-7]\b|['"][0-7]?[0-7]{2}[1-7]['"])|\b(?:mkdir|mkdirSync)\([^)]*(?:0o777|['"]777['"]|\b511\b)|\bprocess\.umask\(\s*0\s*\)`),
			"java": re(`PosixFilePermissions\.fromString\(\s*"rwxrwxrwx"|\.set(?:Writable|Readable|Executable)\(\s*true\s*,\s*false\s*\)`),
			"go":   re(`\bos\.Chmod\([^)]*,\s*0o?[0-7]?[0-7]{2}[1-7]\b|\bos\.(?:Mkdir|MkdirAll|WriteFile|OpenFile)\([^)]*\b0o?777\b`),
			"ruby": re(`\b(?:File|FileUtils)\.chmod\(\s*0o?[0-7]?[0-7]{2}[1-7]\b|\b(?:File|FileUtils)\.(?:mkdir_p|mkdir)\([^)]*0o?777\b`),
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

// phpUniqidSecretRe matches uniqid() building a value that must be
// unguessable; elsewhere it's a unique ID, which it's good at.
var phpUniqidSecretRe = re(`(?i)(token|secret|nonce|session|passw|csrf|salt)[^=]*=.*\buniqid\s*\(`)

var cleartextAllowedHost = re(`^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[\w.-]*\.(?:local|localhost|test|example|invalid|internal)|(?:[\w-]+\.)*example\.(?:com|org|net)|(?:www\.)?w3\.org|(?:[\w-]+\.)*xmlsoap\.org|(?:[\w-]+\.)*openxmlformats\.org|schemas\.[\w.-]+|purl\.org|ns\.adobe\.com|java\.sun\.com|xmlns\.[\w.-]+)(?::\d+)?$`)

// callOutsideString returns the first match that isn't inside a quoted
// string, such as SQL's ORDER BY rand().
func callOutsideString(line string, locs [][]int) string {
	for _, loc := range locs {
		var quote byte
		for i := 0; i < loc[0]; i++ {
			switch c := line[i]; {
			case c == '\\' && quote != 0:
				i++
			case quote == 0 && (c == '\'' || c == '"' || c == '`'):
				quote = c
			case c == quote:
				quote = 0
			}
		}
		if quote == 0 {
			return strings.TrimSpace(line[loc[0]:loc[1]])
		}
	}
	return ""
}

// cleartextURL returns the first match that is a URL literal: not a link
// inside markup (href="http://..."), not one with an interpolated host, and
// a bare scheme ('http://') only when it's joined to a host.
func cleartextURL(line string, ms [][]int) string {
	group := func(m []int, g int) string {
		if m[2*g] < 0 {
			return ""
		}
		return line[m[2*g]:m[2*g+1]]
	}
	for _, m := range ms {
		url := group(m, 2)
		host := url[strings.Index(url, "://")+3:]
		rest := strings.TrimSpace(line[m[1]:])
		switch {
		case group(m, 1) != "", strings.ContainsAny(host, "${"):
		case host == "" && (group(m, 3) == "" || !strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, "+")):
		case host != "" && cleartextAllowedHost.MatchString(strings.ToLower(host)):
		default:
			return url
		}
	}
	return ""
}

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
			if m == nil && r.kind == "weak-random" && lang == "php" {
				m = phpUniqidSecretRe.FindStringSubmatch(line)
				if m != nil {
					m = []string{"uniqid("}
				}
			}
			if m == nil {
				continue
			}
			what := strings.TrimSpace(m[0])
			if r.kind == "weak-random" && what != "uniqid(" {
				if what = callOutsideString(line, p.FindAllStringIndex(line, -1)); what == "" {
					continue
				}
			}
			if r.kind == "cleartext-url" {
				if what = cleartextURL(line, p.FindAllStringSubmatchIndex(line, -1)); what == "" {
					continue
				}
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
