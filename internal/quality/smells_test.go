package quality

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func smellFindings(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	issues, err := scanSmells(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range issues {
		rel, _ := filepath.Rel(dir, i.File)
		out = append(out, filepath.ToSlash(rel)+":"+strconv.Itoa(i.Line)+" "+strings.TrimPrefix(i.RuleID, "quality-"))
		if i.Category != "code-smell" {
			t.Errorf("%s: category %q", i.RuleID, i.Category)
		}
	}
	sort.Strings(out)
	return out
}

func TestSmells(t *testing.T) {
	got := smellFindings(t, map[string]string{
		"Svc.java":    "class Svc {\n  void run() throws Exception {\n    int unused = 5;\n    int used = 2;\n    System.out.println(used);\n    try { go(); } catch (Exception e) { log(\"failed to run\"); }\n    log(\"failed to run\"); log(\"failed to run\");\n    throw new RuntimeException(\"x\");\n  }\n}\n",
		"a.py":        "def f(x):\n    tmp = x * 2\n    total = 0\n    total = total + x\n    try:\n        pass\n    except Exception:\n        raise Exception(\"bad\")\n    return \"status-ok\", \"status-ok\", \"status-ok\"\ndef g():\n    v = 1\n    return locals()\n",
		"a.php":       "<?php\nfunction h($a) {\n    $x = 1;\n    $y = $a;\n    echo \"$y\";\n    try { q(); } catch (\\Exception $e) { throw new \\Exception('nope'); }\n    return compact('x');\n}\nfunction k() { $z = 2; $_ignored = 3; return 1; }\n",
		"a.js":        "function f(a) { const b = a + 1; const {d, ...rest} = a; return rest; }\nconst s = ['short', 'short', 'short'];\nconst l = ['a longer value', 'a longer value', 'a longer value'];\nconst j = <div className=\"p-4 text-gray-600\" /> ;\n",
		"m.go":        "package m\nimport \"strings\"\ntype T struct { A string `json:\"aaaaa\"` }\nvar a, b, c = \"repeated\", \"repeated\", \"repeated\"\n",
		"a_test.go":   "package m\nvar a, b, c = \"repeated\", \"repeated\", \"repeated\"\n",
		"dist/app.js": "function f() { const unused = 1; }\n",
		"r.rb":        "def run\n  begin\n    go\n  rescue Exception => e\n    raise Exception, 'no'\n  end\nend\n",
	})
	want := []string{
		"Svc.java:2 generic-exception", "Svc.java:3 unused-variable", "Svc.java:6 duplicated-literal",
		"Svc.java:6 generic-exception", "Svc.java:8 generic-exception",
		"a.js:1 unused-variable", "a.js:3 duplicated-literal",
		"a.php:6 generic-exception", "a.php:6 generic-exception", "a.php:9 unused-variable",
		"a.py:2 unused-variable", "a.py:7 generic-exception", "a.py:8 generic-exception", "a.py:9 duplicated-literal",
		"m.go:4 duplicated-literal",
		"r.rb:4 generic-exception", "r.rb:5 generic-exception",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSmellsPHPBindings(t *testing.T) {
	got := smellFindings(t, map[string]string{
		"loops.php": `<?php
function f($rows, $pairs) {
    foreach ($rows as $key => $row) {
        echo $row;
    }
    foreach ($rows as $unusedRow) {
        echo 1;
    }
    foreach ($rows as $i => &$ref) {
        $ref['seen'] = $i;
    }
    list($id, $name) = $pairs;
    [$a, $b] = $pairs;
    echo $id . $a;
    $table = 'people';
    $filter = 'x';
    $cb = function ($v) use ($table, $filter) { return $v . $table; };
    $kept = 1;
    $dropped = 2;
    return compact('kept', 'cb');
}
function g($name) {
    $x = 1;
    return compact($name);
}
`,
		"cmd/LoadTest.php":    "<?php\nfunction run() { $unused = 1; }\n",
		"cmd/RealTest.php":    "<?php\nclass RealTest extends TestCase { function t() { $unused = 1; } }\n",
		"tests/OtherTest.php": "<?php\nfunction run() { $unused = 1; }\n",
	})
	want := []string{
		"cmd/LoadTest.php:2 unused-variable",
		"loops.php:12 unused-variable", // $name
		"loops.php:13 unused-variable", // $b
		"loops.php:17 unused-variable", // $filter, unused in the closure
		"loops.php:19 unused-variable", // $dropped
		"loops.php:3 unused-variable",  // $key
		"loops.php:6 unused-variable",  // $unusedRow
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
