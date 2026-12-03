package sast

import (
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
)

func TestHotspots(t *testing.T) {
	files := map[string]string{
		"a.php":       "<?php\n// $t = rand();\n$t = mt_rand(1, 9);\n$id = random_int(1, 9);\n$api = \"http://api.partner.com/v1\";\n$l = \"http://localhost:8080\";\n$ns = \"http://www.w3.org/2000/svg\";\nini_set('display_errors', '1');\nchmod($p, 0777);\nclass V { protected $except = ['hook/*']; }\n",
		"b.js":        "const n = Math.random();\nfetch(\"http://example.com/x\");\n/* Math.random() */\nfs.mkdirSync(d, { mode: 0o777 });\n",
		"settings.py": "DEBUG = True\nimport random\nc = random.randint(0, 9)\n",
		"S.java":      "class S { void c(HttpSecurity h) { h.csrf().disable(); Random r = new Random(); } }\n",
		"c.rb":        "class C\n  skip_before_action :verify_authenticity_token\nend\n",
		"m.go":        "package m\nimport \"math/rand\"\nfunc f() { os.Chmod(\"x\", 0777) }\n",
	}
	Hotspots = true
	defer func() { Hotspots = false }()
	got := scanFindings(t, files, "")
	hotspotsEqual(t, onlyHotspots(got), []string{
		"S.java:1 java-hotspot-csrf-disabled LOW",
		"S.java:1 java-hotspot-weak-random LOW",
		"a.php:10 php-hotspot-csrf-disabled LOW",
		"a.php:3 php-hotspot-weak-random LOW",
		"a.php:5 php-hotspot-cleartext-url LOW",
		"a.php:8 php-hotspot-debug-mode LOW",
		"a.php:9 php-hotspot-file-permissions LOW",
		"b.js:1 js-hotspot-weak-random LOW",
		"b.js:4 js-hotspot-file-permissions LOW",
		"c.rb:2 ruby-hotspot-csrf-disabled LOW",
		"m.go:2 go-hotspot-weak-random LOW",
		"m.go:3 go-hotspot-file-permissions LOW",
		"settings.py:1 py-hotspot-debug-mode LOW",
		"settings.py:3 py-hotspot-weak-random LOW",
	})

	Hotspots = false
	if got := onlyHotspots(scanFindings(t, files, "")); len(got) != 0 {
		t.Errorf("hotspots are off by default, got %v", got)
	}
}

func TestCategories(t *testing.T) {
	issues := categorize([]model.Issue{{RuleID: "js-sql-injection"}, {RuleID: "py-empty-exception-handler"}, {RuleID: "go-hotspot-weak-random", Category: model.CategoryHotspot}})
	if issues[0].Category != "vulnerability" || issues[1].Category != "bug" || issues[2].Category != "hotspot" {
		t.Errorf("got %+v", issues)
	}
}

func onlyHotspots(all []string) []string {
	var out []string
	for _, s := range all {
		if strings.Contains(s, "-hotspot-") {
			out = append(out, s)
		}
	}
	return out
}

func hotspotsEqual(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestHotspotsSonarAlignment(t *testing.T) {
	files := map[string]string{
		"u.php": "<?php\n" +
			"shuffle($a); $k = array_rand($a); $id = uniqid();\n" + // 2: not flagged
			"$_SESSION['csrf_token'] = md5(uniqid());\n" + // 3: a secret
			"$sql = 'ORDER BY rand()';\n" + // 4: SQL text, not a call
			"$url = 'http://' . $host;\n" + // 5
			"echo '<a href=\"http://docs.partner.com\">docs</a>';\n" + // 6: a link in markup
			"$u = \"http://{$host}/x\";\n" + // 7: interpolated host
			"chmod($f, 0644);\n" + // 8: others can read
			"chmod($f, 0750);\n" + // 9: owner and group only
			"$p = \"https://ok.partner.com\"; $q = 'http://legacy.partner.com';\n" + // 10
			"if (stripos($u, 'http://') === 0) { $u = str_replace('http://', '', $u); }\n", // 11: comparing, not sending
		"cmd/LoadTest.php":    "<?php\n$n = rand(1, 9);\n",
		"cmd/RealTest.php":    "<?php\nclass RealTest extends TestCase { function t() { $n = rand(1, 9); } }\n",
		"tests/OtherTest.php": "<?php\n$n = rand(1, 9);\n",
		"p.py":                "import os\nos.chmod(p, 0o755)\nos.chmod(p, 0o700)\n",
	}
	Hotspots = true
	defer func() { Hotspots = false }()
	hotspotsEqual(t, onlyHotspots(scanFindings(t, files, "")), []string{
		"LoadTest.php:2 php-hotspot-weak-random LOW",
		"p.py:2 py-hotspot-file-permissions LOW",
		"u.php:10 php-hotspot-cleartext-url LOW",
		"u.php:3 php-hotspot-weak-random LOW",
		"u.php:5 php-hotspot-cleartext-url LOW",
		"u.php:8 php-hotspot-file-permissions LOW",
	})
}
