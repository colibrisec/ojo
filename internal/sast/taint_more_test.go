package sast

import (
	"strings"
	"testing"
)

func expect(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestReturnTaintAcrossFiles(t *testing.T) {
	got := scanFindings(t, map[string]string{
		"util.js": "function getParam(n) { return new URLSearchParams(location.search).get(n); }\n" +
			"const hashValue = () => location.hash.slice(1);\n" +
			"function title() { return getParam('t'); }\n",
		"page.js": "function show() {\n  el.innerHTML = getParam('q');\n  const h = hashValue();\n  el.innerHTML = h;\n  render(title());\n  el.innerHTML = escapeHtml(getParam('q'));\n}\n" +
			"function render(t) { other.innerHTML = '<h1>' + t + '</h1>'; }\n",
		"app.php": "<?php\nfunction who() { return $_GET['who']; }\necho who();\n",
	}, "")
	expect(t, filterRules(got, "xss"), []string{
		"app.php:3 php-xss HIGH",
		"page.js:2 js-dom-xss-innerhtml HIGH",
		"page.js:4 js-dom-xss-innerhtml HIGH",
		"page.js:8 js-dom-xss-innerhtml HIGH",
	})
}

func filterRules(all []string, sub string) []string {
	var out []string
	for _, s := range all {
		if strings.Contains(s, sub) {
			out = append(out, s)
		}
	}
	return out
}

func TestDestructuringAndCompoundAssignment(t *testing.T) {
	got := scanFindings(t, map[string]string{
		"srv.js": "const cp = require('child_process');\napp.get('/a', (req, res) => {\n  const { dir, mode: m = 'x' } = req.query;\n  cp.exec(m);\n  const [first] = req.body.items;\n  cp.exec(first);\n});\n" +
			"function f() { let out = '<ul>'; out += '<li>' + location.hash; list.innerHTML = out; }\n",
		"view.php": "<?php\n$html = '';\n$html .= '<pre>' . $_GET['name'] . '</pre>';\necho \"<div>{$html}</div>\";\n",
	}, "")
	expect(t, filterRules(got, "-"), []string{
		"srv.js:4 js-command-injection HIGH",
		"srv.js:6 js-command-injection HIGH",
		"srv.js:8 js-dom-xss-innerhtml HIGH",
		"view.php:4 php-xss HIGH",
	})
}

func TestJSXSSSourcesAndSinks(t *testing.T) {
	got := scanFindings(t, map[string]string{"dom.js": `window.addEventListener('message', function (e) {
  document.getElementById('o').innerHTML = e.data;
});
const next = new URLSearchParams(location.search).get('next');
location.href = next;
link.href = '/search?q=' + location.hash;
link.setAttribute('href', next);
link.setAttribute('title', next);
$(location.hash);
window.open(document.referrer);
app.get('/hi', (req, res) => { res.send('<h1>' + req.query.name + '</h1>'); res.json(req.query); });
class C { ngOnInit() { const q = this.route.snapshot.queryParams.q.trim(); this.v = this.sanitizer.bypassSecurityTrustHtml(q); this.w = this.sanitizer.bypassSecurityTrustHtml(this.item.description); } }
`}, "js-")
	expect(t, got, []string{
		"dom.js:10 js-dom-xss HIGH",
		"dom.js:11 js-reflected-xss HIGH",
		"dom.js:12 js-angular-bypass-sanitizer MEDIUM",
		"dom.js:12 js-dom-xss HIGH",
		"dom.js:2 js-dom-xss-innerhtml HIGH",
		"dom.js:5 js-dom-xss HIGH",
		"dom.js:7 js-dom-xss HIGH",
		"dom.js:9 js-dom-xss HIGH",
	})
}

func TestServerSideXSS(t *testing.T) {
	got := scanFindings(t, map[string]string{
		"view.php":       "<?php\necho 'Hi ' . $_GET['n'];\necho htmlspecialchars($_GET['n']);\nprint $_POST['m'];\n$q = $_GET['q'];\n?>\n<p><?= $q ?></p>\n<p><?= e($q) ?></p>\n",
		"show.blade.php": "<h1>{{ request('t') }}</h1>\n<div>{!! request('body') !!}</div>\n<div>{!! $post->html !!}</div>\n",
		"web.py":         "from flask import request, make_response\n@app.route('/hi')\ndef hi():\n    name = request.args.get('name').strip()\n    return f'<h1>{name}</h1>'\n@app.route('/ok')\ndef ok():\n    return render_template('x.html', n=request.args['n'])\ndef r():\n    return make_response(request.form['x'])\n",
		"S.java":         "class S { void doGet(HttpServletRequest request, HttpServletResponse response) {\n  String n = request.getParameter(\"n\").trim();\n  response.getWriter().println(\"<p>\" + n);\n  response.getWriter().println(Encode.forHtml(n));\n} }\n",
		"c.rb":           "class C\n  def show\n    name = params[:name].strip\n    @x = raw(name)\n    @y = name.html_safe\n    render plain: name\n  end\nend\n",
	}, "")
	expect(t, filterRules(got, "xss"), []string{
		"S.java:3 java-xss HIGH",
		"c.rb:4 ruby-xss HIGH",
		"c.rb:5 ruby-xss HIGH",
		"show.blade.php:2 php-xss HIGH",
		"view.php:2 php-xss HIGH",
		"view.php:4 php-xss HIGH",
		"view.php:7 php-xss HIGH",
		"web.py:10 py-xss HIGH",
		"web.py:5 py-xss HIGH",
	})
}

func TestTaintPropagationEdges(t *testing.T) {
	got := scanFindings(t, map[string]string{
		"v.php":       "<?php\n$d = $_GET;\necho 'a', $d['x'];\necho $o->name ?? 'x';\necho isset($_GET['y']) ? $_GET['y'] : '';\necho intval($_GET['n']), 'safe';\n$m = $req->obj->prop;\n",
		"s.blade.php": "<p>{!! e(request('a')) !!}</p>\n<p>{!! request('b') !!}</p>\n",
		"c.rb":        "class C\n  def a\n    x = params[:q]\n    @a = raw(x.to_i)\n    @b = raw(params[:items][0])\n    @c = raw(x.present? ? 'y' : x)\n    render inline: params[:t]\n  end\nend\n",
		"w.py":        "from flask import request, make_response\ndef a():\n    d = request.args\n    make_response(d['x'])\n    make_response(int(request.args['n']))\n    make_response(render(name=request.args['n']))\n    make_response(request.args['a'] if True else 'b')\n",
		"S.java":      "class S { void g(HttpServletRequest request, HttpServletResponse response) {\n  response.getWriter().print(request.getParameter(\"n\").length());\n  response.getWriter().print(request.getParameter(\"n\").toUpperCase());\n} }\n",
		"d.js":        "const q = location.hash;\nother.replace(q);\ndoc.location.replace(q);\nwin.open(q);\nwindow.open(`/fixed?${q}`);\nlink.setAttribute('onclick', q);\nlink.setAttribute('data-x', q);\n",
	}, "")
	want := []string{
		"S.java:3 java-xss HIGH",
		"c.rb:5 ruby-xss HIGH",
		"c.rb:6 ruby-xss HIGH",
		"c.rb:7 ruby-xss HIGH",
		"d.js:3 js-dom-xss HIGH",
		"d.js:6 js-dom-xss HIGH",
		"s.blade.php:2 php-xss HIGH",
		"v.php:3 php-xss HIGH",
		"v.php:5 php-xss HIGH",
		"w.py:4 py-xss HIGH",
		"w.py:6 py-xss HIGH",
		"w.py:7 py-xss HIGH",
	}
	expect(t, filterRules(got, "xss"), want)
}
