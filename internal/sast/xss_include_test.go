package sast

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func scanFindings(t *testing.T, files map[string]string, prefix string) []string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	issues, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range issues {
		if strings.HasPrefix(i.RuleID, prefix) {
			out = append(out, filepath.Base(i.File)+":"+strconv.Itoa(i.Line)+" "+i.RuleID+" "+i.Severity)
		}
	}
	sort.Strings(out)
	return out
}

func TestJSDOMXSSTaint(t *testing.T) {
	got := scanFindings(t, map[string]string{"app.js": `const q = new URLSearchParams(location.search).get('q');
document.getElementById('o').innerHTML = q;
function render(name) { el.innerHTML = '<b>' + name + '</b>'; }
render(location.hash.slice(1));
$('#x').html(window.location.hash);
document.write(document.referrer);
el.insertAdjacentHTML('beforeend', ` + "`<p>${document.cookie}</p>`" + `);
el.innerHTML = '<b>' + count + '</b>';
el.innerHTML = escapeHtml(location.hash);
el.innerHTML = template;
el.append(location.hash);
$('#y').append(DOMPurify.sanitize(location.hash));
el.outerHTML = parseInt(location.hash.slice(1));
`}, "js-dom-xss")
	want := []string{
		"app.js:2 js-dom-xss-innerhtml HIGH",
		"app.js:3 js-dom-xss-innerhtml HIGH",
		"app.js:5 js-dom-xss HIGH",
		"app.js:6 js-dom-xss HIGH",
		"app.js:7 js-dom-xss HIGH",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPHPIncludeTaint(t *testing.T) {
	got := scanFindings(t, map[string]string{"index.php": `<?php
require_once __DIR__ . '/vendor/autoload.php';
require_once dirname(__FILE__) . '/lib/x.php';
require APP_ROOT . '/config.php';
include 'inc/header.php';
include self::TEMPLATES . "/page.php";
require_once $baseDir . '/lib/y.php';
include $_GET['page'];
function show($page) { include "pages/" . $page . ".php"; }
show($_REQUEST['p']);
`}, "php-lfi-include")
	// Constant paths are silent; a plain variable is LOW; request input is
	// HIGH, including through a call into another function.
	want := []string{
		"index.php:7 php-lfi-include LOW",
		"index.php:8 php-lfi-include HIGH",
		"index.php:9 php-lfi-include HIGH",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %v, want %v", got, want)
	}
}
