package sast

import (
	"regexp"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/colibrisec/ojo/internal/model"
)

var (
	jsLang  = grammars.JavascriptLanguage()
	tsLang  = grammars.TypescriptLanguage()
	tsxLang = grammars.TsxLanguage()
)

type triQuery struct {
	js, ts, tsx *gts.Query
}

func (q triQuery) forLang(lang *gts.Language) *gts.Query {
	switch lang {
	case jsLang:
		return q.js
	case tsLang:
		return q.ts
	case tsxLang:
		return q.tsx
	default:
		return nil
	}
}

func mustQueryFor(lang *gts.Language, src string) *gts.Query {
	q, err := gts.NewQuery(src, lang)
	if err != nil {
		panic("sast: invalid js/ts query: " + err.Error())
	}
	return q
}

func mustTriQuery(src string) triQuery {
	return triQuery{js: mustQueryFor(jsLang, src), ts: mustQueryFor(tsLang, src), tsx: mustQueryFor(tsxLang, src)}
}

func mustJSXQuery(src string) triQuery {
	return triQuery{js: mustQueryFor(jsLang, src), tsx: mustQueryFor(tsxLang, src)}
}

type jsRule struct {
	id       string
	severity string
	check    func(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue
}

var jsRules = []jsRule{
	{"js-hardcoded-secret", "MEDIUM", checkJSHardcodedSecret},
	{"js-eval-detected", "HIGH", checkJSEvalDetected},
	{"js-command-injection", "HIGH", checkJSCommandInjection},
	{"js-sql-injection", "HIGH", checkJSSQLInjection},
	{"js-weak-hash", "LOW", checkJSWeakHash},
	{"js-weak-cipher", "MEDIUM", checkJSWeakCipher},
	{"js-insecure-random-for-secrets", "INFO", checkJSInsecureRandom},
	{"js-tls-verify-disabled", "HIGH", checkJSTLSVerifyDisabled},
	{"js-dom-xss-innerhtml", "HIGH", checkJSDOMXSSInnerHTML},
	{"js-dom-xss", "HIGH", checkJSDOMXSS},
	{"js-reflected-xss", "HIGH", checkJSReflectedXSS},
	{"js-angular-bypass-sanitizer", "MEDIUM", checkJSAngularBypass},
	{"js-react-dangerously-set-innerhtml", "MEDIUM", checkJSReactDangerouslySetInnerHTML},
	{"js-open-redirect", "MEDIUM", checkJSOpenRedirect},
	{"js-jwt-none-algorithm", "HIGH", checkJSJWTNoneAlgorithm},
	{"js-yaml-unsafe-load", "MEDIUM", checkJSYAMLUnsafeLoad},
	{"js-cors-wildcard", "MEDIUM", checkJSCORSWildcard},
	{"js-insecure-cookie", "MEDIUM", checkJSInsecureCookie},
	{"js-path-traversal", "HIGH", checkJSPathTraversal},
	{"js-cookie-missing-flags", "LOW", checkJSCookieMissingFlags},
	{"js-ssrf", "HIGH", checkJSSSRF},
	{"js-ssti", "HIGH", checkJSSSTI},
	{"js-nosqli", "HIGH", checkJSNoSQLi},
	{"js-unsafe-reflection", "HIGH", checkJSUnsafeReflection},
	{"js-empty-exception-handler", "MEDIUM", checkJSEmptyExceptionHandler},
	{"js-empty-block", "LOW", checkJSEmptyBlock},
	{"js-unreachable-code", "LOW", checkJSUnreachableCode},
}

func jsIssueAt(id, severity, path, title, message string, n *gts.Node) model.Issue {
	return model.Issue{
		Scanner:  "sast",
		RuleID:   id,
		Title:    title,
		Severity: severity,
		File:     path,
		Line:     int(n.StartPoint().Row) + 1,
		Message:  message,
		CWEs:     cweFor(id),
	}
}

func jsIsDynamicString(n *gts.Node, lang *gts.Language, src []byte) bool {
	switch n.Type(lang) {
	case "template_string":
		for _, c := range n.Children() {
			if c.Type(lang) == "template_substitution" {
				return true
			}
		}
		return false
	case "binary_expression":
		op := n.ChildByFieldName("operator", lang)
		return op != nil && string(op.Text(src)) == "+"
	default:
		return false
	}
}

var secretDeclQuery = mustTriQuery(`(variable_declarator name: (identifier) @name value: (string) @val) @decl`)

func checkJSHardcodedSecret(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range secretDeclQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		name := string(caps["name"].Text(src))
		val := caps["val"]
		if !nameLooksSecret(name) || len(trimQuotes(string(val.Text(src)))) <= 4 {
			continue
		}
		issues = append(issues, jsIssueAt("js-hardcoded-secret", "MEDIUM", path,
			"Hardcoded secret-looking value", "variable "+name+" is assigned a literal string",
			caps["decl"]))
	}
	return issues
}

func trimQuotes(s string) string {
	if len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

var evalDetectedQuery = mustTriQuery(`[
	(call_expression function: (identifier) @fname (#eq? @fname "eval"))
	(new_expression constructor: (identifier) @fname (#eq? @fname "Function"))
] @call`)

// vmRunQuery matches node:vm's runInNewContext/runInThisContext/runInContext.
// Node's own docs are explicit that the vm module is "not a security
// mechanism" and code run through it can escape the sandbox — same
// "executes arbitrary code" tradeoff as eval()/new Function(), just via a
// different API.
var vmRunQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @meth) (#eq? @obj "vm") (#any-of? @meth "runInNewContext" "runInThisContext" "runInContext")) @call`)

func checkJSEvalDetected(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range evalDetectedQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		fname := string(caps["fname"].Text(src))
		issues = append(issues, jsIssueAt("js-eval-detected", "HIGH", path,
			fname+"() used", fname+"() executes arbitrary code; avoid it on any input that isn't fully trusted",
			caps["call"]))
	}
	for _, m := range vmRunQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		issues = append(issues, jsIssueAt("js-eval-detected", "HIGH", path,
			"vm."+string(caps["meth"].Text(src))+"() used", "vm."+string(caps["meth"].Text(src))+"() executes arbitrary code; Node's docs explicitly state the vm module is not a security sandbox — avoid it on any input that isn't fully trusted",
			caps["call"]))
	}
	return issues
}

var (
	childProcessExecQuery       = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @obj "child_process" "cp") (#any-of? @meth "exec" "execSync")) @call`)
	childProcessSpawnShellQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @meth) arguments: (arguments (object (pair key: (property_identifier) @key value: (true)))) (#any-of? @obj "child_process" "cp") (#any-of? @meth "spawn" "execFile") (#eq? @key "shell")) @call`)
)

func checkJSCommandInjection(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range childProcessExecQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if !jsIsDynamicString(caps["arg"], lang, src) && !jsTaintedArg(caps["arg"], lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-command-injection", "HIGH", path,
			"Command built from a non-literal argument",
			string(caps["obj"].Text(src))+"."+string(caps["meth"].Text(src))+" argument is built via template-literal interpolation or concatenation instead of a literal, or is a local variable derived from request/env input; prefer execFile/spawn with an argument array",
			caps["call"]))
	}
	for _, m := range childProcessSpawnShellQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		issues = append(issues, jsIssueAt("js-command-injection", "HIGH", path,
			"spawn/execFile called with shell: true",
			string(caps["obj"].Text(src))+"."+string(caps["meth"].Text(src))+"(..., { shell: true }) invokes a shell, reintroducing the same injection risk execFile/spawn's argument-array form exists to avoid",
			caps["call"]))
	}
	return issues
}

var sqlQueryCallQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @meth "query" "execute")) @call`)

func checkJSSQLInjection(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range sqlQueryCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if !jsIsDynamicString(caps["arg"], lang, src) && !jsTaintedArg(caps["arg"], lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-sql-injection", "HIGH", path,
			"SQL query built from a non-literal string",
			string(caps["meth"].Text(src))+" query argument is built via template-literal interpolation or concatenation instead of parameterized placeholders, or is a local variable derived from request/env input",
			caps["call"]))
	}
	return issues
}

var createHashQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @fn) arguments: (arguments (string) @alg) (#eq? @obj "crypto") (#eq? @fn "createHash")) @call`)

func checkJSWeakHash(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range createHashQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		alg := trimQuotes(string(caps["alg"].Text(src)))
		if alg != "md5" && alg != "sha1" {
			continue
		}
		issues = append(issues, jsIssueAt("js-weak-hash", "LOW", path,
			"Weak hash algorithm", "crypto.createHash('"+alg+"') is cryptographically broken; use 'sha256' or stronger",
			caps["call"]))
	}
	return issues
}

var createCipherQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @fn) arguments: (arguments . (string) @alg) (#eq? @obj "crypto") (#any-of? @fn "createCipheriv" "createCipher" "createDecipheriv" "createDecipher")) @call`)

// checkJSWeakCipher flags crypto.createCipher(iv)/createDecipher(iv) called
// with a broken cipher (DES/RC4) or an insecure mode (ECB) — same
// name-in-algorithm-string signal as java-weak-cipher, just against Node's
// OpenSSL-style algorithm identifiers ("des-ede3-cbc", "rc4", "aes-128-ecb")
// instead of Java's.
func checkJSWeakCipher(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range createCipherQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		alg := trimQuotes(string(caps["alg"].Text(src)))
		upper := strings.ToUpper(alg)
		if !strings.Contains(upper, "DES") && !strings.Contains(upper, "RC4") && !strings.Contains(upper, "ECB") {
			continue
		}
		issues = append(issues, jsIssueAt("js-weak-cipher", "MEDIUM", path,
			"Weak cipher or insecure mode", "crypto."+string(caps["fn"].Text(src))+"('"+alg+"', ...) uses a broken cipher or an insecure mode (ECB); use AES-GCM instead",
			caps["call"]))
	}
	return issues
}

var (
	mathRandomQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @fn) (#eq? @obj "Math") (#eq? @fn "random")) @call`)
	jsFuncDeclQuery = mustTriQuery(`(function_declaration name: (identifier) @fname body: (statement_block) @body) @def`)
	jsFreeCallQuery = mustTriQuery(`(call_expression function: (identifier) @fn arguments: (arguments) @args) @call`)
)

func checkJSInsecureRandom(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jsFuncDeclQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		fname := string(caps["fname"].Text(src))
		if !nameLooksSecret(fname) && !strings.Contains(strings.ToLower(fname), "session") {
			continue
		}
		for _, rm := range mathRandomQuery.forLang(lang).ExecuteNode(caps["body"], lang, src) {
			issues = append(issues, jsIssueAt("js-insecure-random-for-secrets", "INFO", path,
				"Math.random used in a security-sounding function",
				"function "+fname+" uses Math.random, which is not cryptographically secure; consider the crypto module's randomBytes/randomUUID",
				jsCapMap(rm)["call"]))
		}
	}
	return issues
}

var rejectUnauthorizedQuery = mustTriQuery(`(pair key: (property_identifier) @key value: (false) (#eq? @key "rejectUnauthorized")) @pair`)

func checkJSTLSVerifyDisabled(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range rejectUnauthorizedQuery.forLang(lang).ExecuteNode(root, lang, src) {
		issues = append(issues, jsIssueAt("js-tls-verify-disabled", "HIGH", path,
			"TLS certificate verification disabled", "rejectUnauthorized: false disables certificate validation",
			jsCapMap(m)["pair"]))
	}
	return issues
}

var innerHTMLAssignQuery = mustTriQuery(`(assignment_expression left: (member_expression property: (property_identifier) @prop) right: (_) @val (#any-of? @prop "innerHTML" "outerHTML")) @assign`)

func checkJSDOMXSSInnerHTML(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	jsRemoteOn = true
	defer func() { jsRemoteOn = false }()
	var issues []model.Issue
	for _, m := range innerHTMLAssignQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if !jsTaintedArg(caps["val"], lang, src) {
			continue
		}
		prop := string(caps["prop"].Text(src))
		issues = append(issues, jsIssueAt("js-dom-xss-innerhtml", "HIGH", path,
			prop+" assigned user input", "."+prop+" is assigned a value from the URL, the referrer, a cookie or a request, which allows DOM-based XSS; use .textContent or sanitize it",
			caps["assign"]))
	}
	return issues
}

var (
	documentWriteQuery  = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#eq? @obj "document") (#any-of? @meth "write" "writeln")) @call`)
	insertHTMLQuery     = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments (_) . (_) @arg) (#eq? @meth "insertAdjacentHTML")) @call`)
	jqueryHTMLQuery     = mustTriQuery(`(call_expression function: (member_expression object: (_) @jq property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @meth "html" "append" "prepend" "after" "before" "replaceWith" "wrap")) @call`)
	jquerySelectorQuery = mustTriQuery(`(call_expression function: (identifier) @meth arguments: (arguments . (_) @arg) (#any-of? @meth "$" "jQuery")) @call`)

	// Sinks that load a URL: a javascript: URL runs script.
	urlPropAssignQuery  = mustTriQuery(`(assignment_expression left: (member_expression property: (property_identifier) @meth) right: (_) @arg (#any-of? @meth "href" "src" "action" "formAction" "location")) @call`)
	locationAssignQuery = mustTriQuery(`(assignment_expression left: (identifier) @meth right: (_) @arg (#eq? @meth "location")) @call`)
	locationCallQuery   = mustTriQuery(`(call_expression function: (member_expression object: (_) @obj property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @meth "assign" "replace")) @call`)
	windowOpenQuery     = mustTriQuery(`(call_expression function: [(identifier) @meth (member_expression object: (identifier) @obj property: (property_identifier) @meth)] arguments: (arguments . (_) @arg) (#eq? @meth "open")) @call`)
	setAttrQuery        = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (string) @attr . (_) @arg) (#any-of? @meth "setAttribute" "attr")) @call`)
)

// jsIsJQuery reports whether n is a jQuery object: $(...) or jQuery(...),
// a $-prefixed variable, or a method chain on either.
func jsIsJQuery(n *gts.Node, lang *gts.Language, src []byte) bool {
	for n != nil {
		switch n.Type(lang) {
		case "identifier":
			return strings.HasPrefix(string(n.Text(src)), "$")
		case "member_expression":
			n = n.ChildByFieldName("object", lang)
		case "call_expression":
			fn := n.ChildByFieldName("function", lang)
			if fn != nil && fn.Type(lang) == "identifier" {
				name := string(fn.Text(src))
				return name == "$" || name == "jQuery"
			}
			n = fn
		case "parenthesized_expression":
			n = n.NamedChild(0)
		default:
			return false
		}
	}
	return false
}

// jsURLAttrs are attributes whose value is loaded or run as a URL or script.
func jsURLAttr(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "href", "src", "action", "formaction", "srcdoc", "data", "xlink:href":
		return true
	}
	return strings.HasPrefix(name, "on")
}

// jsFixedURLPrefix reports whether a URL expression starts with a literal
// (a path, or a scheme other than javascript:), so it can't become a
// javascript: URL.
func jsFixedURLPrefix(n *gts.Node, lang *gts.Language, src []byte) bool {
	for n != nil {
		switch n.Type(lang) {
		case "binary_expression":
			n = n.ChildByFieldName("left", lang)
			continue
		case "parenthesized_expression":
			n = n.NamedChild(0)
			continue
		case "string", "template_string":
			text := strings.Trim(string(n.Text(src)), "'\"`")
			if i := strings.Index(text, "${"); i >= 0 {
				text = text[:i]
			}
			text = strings.ToLower(strings.TrimSpace(text))
			return text != "" && !strings.HasPrefix(text, "javascript")
		}
		return false
	}
	return false
}

// checkJSDOMXSS flags user input reaching the other HTML-writing sinks:
// document.write, insertAdjacentHTML and jQuery's HTML methods.
func checkJSDOMXSS(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	jsRemoteOn = true
	for _, q := range []triQuery{documentWriteQuery, insertHTMLQuery, jqueryHTMLQuery, jquerySelectorQuery} {
		for _, m := range q.forLang(lang).ExecuteNode(root, lang, src) {
			caps := jsCapMap(m)
			if q == jqueryHTMLQuery && !jsIsJQuery(caps["jq"], lang, src) {
				continue
			}
			if !jsTaintedArg(caps["arg"], lang, src) {
				continue
			}
			sink := string(caps["meth"].Text(src))
			msg := sink + "() writes HTML from the URL, the referrer, a cookie, a message or a request, which allows DOM-based XSS; escape or sanitize it first"
			if q == jquerySelectorQuery {
				msg = sink + "() is given user input, which jQuery parses as HTML when it looks like markup; select with a fixed selector and filter instead"
			}
			issues = append(issues, jsIssueAt("js-dom-xss", "HIGH", path, sink+"() given user input", msg, caps["call"]))
		}
	}
	jsRemoteOn = false
	for _, q := range []triQuery{urlPropAssignQuery, locationAssignQuery, locationCallQuery, windowOpenQuery, setAttrQuery} {
		for _, m := range q.forLang(lang).ExecuteNode(root, lang, src) {
			caps := jsCapMap(m)
			sink := string(caps["meth"].Text(src))
			if obj := caps["obj"]; q == locationCallQuery && (obj == nil || !strings.HasSuffix(string(obj.Text(src)), "location")) {
				continue
			}
			if obj := caps["obj"]; q == windowOpenQuery && obj != nil && string(obj.Text(src)) != "window" {
				continue
			}
			if attr := caps["attr"]; attr != nil {
				name := strings.Trim(string(attr.Text(src)), "'\"`")
				if !jsURLAttr(name) {
					continue
				}
				sink += "(" + name + ")"
			}
			if jsFixedURLPrefix(caps["arg"], lang, src) || !jsTaintedArg(caps["arg"], lang, src) {
				continue
			}
			issues = append(issues, jsIssueAt("js-dom-xss", "HIGH", path, sink+" set from user input",
				sink+" is set from the URL, the referrer, a cookie, a message or a request; a javascript: URL runs script (and any URL redirects the user). Allow only http(s) URLs, or prefix a fixed path",
				caps["call"]))
		}
	}
	return issues
}

var (
	resSendQuery = mustTriQuery(`(call_expression function: (member_expression object: (_) @obj property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @meth "send" "write" "end")) @call`)
	resRootRe    = regexp.MustCompile(`^(res|response|reply|ctx)\b`)
)

// checkJSReflectedXSS flags request data written back in a Node HTTP
// response body (Express res.send/write/end), where the browser renders it.
func checkJSReflectedXSS(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range resSendQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if !resRootRe.MatchString(string(caps["obj"].Text(src))) || !jsTaintedArg(caps["arg"], lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-reflected-xss", "HIGH", path, "Request data written into the response",
			string(caps["obj"].Text(src))+"."+string(caps["meth"].Text(src))+"() sends request data back as the response body, which the browser renders as HTML; escape it, or send JSON with res.json()",
			caps["call"]))
	}
	return issues
}

var dangerouslySetInnerHTMLQuery = mustJSXQuery(`(jsx_attribute (property_identifier) @attr (#eq? @attr "dangerouslySetInnerHTML")) @jsxattr`)

var (
	jsHTMLValueRe   = regexp.MustCompile(`__html\s*:\s*([^}]+?)\s*,?\s*}`)
	jsSanitizerCall = `(?:\w+\.)?sanitize(?:Html)?\(`
	jsSanitizedRe   = regexp.MustCompile(`^` + jsSanitizerCall)
	jsIdentRe       = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
)

// jsHTMLSanitized reports whether the __html value is a sanitizer call
// (DOMPurify.sanitize, sanitizeHtml, ...) or a local variable assigned
// from one in the same function.
func jsHTMLSanitized(attr *gts.Node, lang *gts.Language, src []byte) bool {
	m := jsHTMLValueRe.FindStringSubmatch(attr.Text(src))
	if m == nil {
		return false
	}
	value := m[1]
	if jsSanitizedRe.MatchString(value) {
		return true
	}
	if !jsIdentRe.MatchString(value) {
		return false
	}
	body := tsEnclosingBody(attr, lang, jsFuncBoundary)
	if body == nil {
		return false
	}
	assign := regexp.MustCompile(`\b` + regexp.QuoteMeta(value) + `\s*=\s*` + jsSanitizerCall)
	return assign.MatchString(body.Text(src))
}

func checkJSReactDangerouslySetInnerHTML(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	q := dangerouslySetInnerHTMLQuery.forLang(lang)
	if q == nil {
		return nil
	}
	var issues []model.Issue
	for _, m := range q.ExecuteNode(root, lang, src) {
		if jsHTMLSanitized(jsCapMap(m)["jsxattr"], lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-react-dangerously-set-innerhtml", "MEDIUM", path,
			"dangerouslySetInnerHTML used", "dangerouslySetInnerHTML bypasses React's escaping; ensure the __html value is sanitized",
			jsCapMap(m)["jsxattr"]))
	}
	return issues
}

var redirectCallQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#eq? @meth "redirect")) @call`)

func checkJSOpenRedirect(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range redirectCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		if !redirectOpen(jsURLSplitter(lang).pieces(arg, src, 0)) {
			continue
		}
		issues = append(issues, jsIssueAt("js-open-redirect", "MEDIUM", path,
			"Redirect target built from request data", "redirect(...)"+redirectOpenMessage,
			caps["call"]))
	}
	return issues
}

var jsFuncBoundary = map[string]bool{
	"function_declaration": true, "function_expression": true, "arrow_function": true,
	"method_definition": true, "generator_function_declaration": true, "generator_function": true,
}

func jsAssignInfo(n *gts.Node, lang *gts.Language, src []byte) (string, *gts.Node, bool) {
	switch n.Type(lang) {
	case "variable_declarator":
		name := n.ChildByFieldName("name", lang)
		val := n.ChildByFieldName("value", lang)
		if name == nil || val == nil || name.Type(lang) != "identifier" {
			return "", nil, false
		}
		return string(name.Text(src)), val, true
	case "assignment_expression":
		left := n.ChildByFieldName("left", lang)
		right := n.ChildByFieldName("right", lang)
		if left == nil || right == nil || left.Type(lang) != "identifier" {
			return "", nil, false
		}
		return string(left.Text(src)), right, true
	default:
		return "", nil, false
	}
}

// jsIsEnvSource matches process.env.X/process.env['X'] by raw text rather
// than decomposing the member/subscript-expression shape.
func jsIsEnvSource(n *gts.Node, _ *gts.Language, src []byte) bool {
	if !envTaintSources {
		return false
	}
	text := string(n.Text(src))
	return strings.HasPrefix(text, "process.env.") || strings.HasPrefix(text, "process.env[")
}

// jsExprTainted reports whether n evaluates from tainted input: rooted at
// req/request (rootedAtRequest), an env-var read, a browser source the
// page's URL or referrer controls (jsIsDOMSource), a variable already
// known-tainted in env, or built from any of those via `+` concatenation,
// template-literal interpolation, a property or method of a tainted value,
// or a call's arguments (unless the call is a sanitizer).
func jsExprTainted(n *gts.Node, lang *gts.Language, src []byte, env map[string]bool) bool {
	if n == nil {
		return false
	}
	if rootedAtRequest(n, lang, src) || jsIsEnvSource(n, lang, src) || jsIsDOMSource(n, lang, src) || tsCallReturnsTaint(n, lang) {
		return true
	}
	switch n.Type(lang) {
	case "identifier":
		return env[string(n.Text(src))]
	case "member_expression", "subscript_expression":
		return jsExprTainted(n.ChildByFieldName("object", lang), lang, src, env)
	case "ternary_expression":
		return jsExprTainted(n.ChildByFieldName("consequence", lang), lang, src, env) || jsExprTainted(n.ChildByFieldName("alternative", lang), lang, src, env)
	case "await_expression":
		return n.NamedChildCount() > 0 && jsExprTainted(n.NamedChild(0), lang, src, env)
	case "new_expression":
		args := n.ChildByFieldName("arguments", lang)
		if args == nil {
			return false
		}
		for _, a := range args.Children() {
			if jsExprTainted(a, lang, src, env) {
				return true
			}
		}
		return false
	case "binary_expression":
		op := n.ChildByFieldName("operator", lang)
		if op == nil || string(op.Text(src)) != "+" {
			return false
		}
		return jsExprTainted(n.ChildByFieldName("left", lang), lang, src, env) || jsExprTainted(n.ChildByFieldName("right", lang), lang, src, env)
	case "template_string":
		for _, c := range n.Children() {
			if c.Type(lang) != "template_substitution" || c.NamedChildCount() == 0 {
				continue
			}
			if jsExprTainted(c.NamedChild(0), lang, src, env) {
				return true
			}
		}
		return false
	case "call_expression":
		fn := n.ChildByFieldName("function", lang)
		if fn != nil && jsSanitizerFuncs[jsCalleeName(fn, src)] {
			return false
		}
		// A method called on tainted input returns it in some form:
		// location.hash.slice(1), params.get("q").
		if fn != nil && fn.Type(lang) == "member_expression" && jsExprTainted(fn.ChildByFieldName("object", lang), lang, src, env) {
			return true
		}
		args := n.ChildByFieldName("arguments", lang)
		if args == nil {
			return false
		}
		for _, a := range args.Children() {
			if jsExprTainted(a, lang, src, env) {
				return true
			}
		}
		return false
	case "parenthesized_expression":
		if n.NamedChildCount() > 0 {
			return jsExprTainted(n.NamedChild(0), lang, src, env)
		}
		return false
	default:
		return false
	}
}

// jsSanitizerFuncs return a value that's safe whatever their input: type
// conversions, HTML escapers and URL encoders.
var jsSanitizerFuncs = map[string]bool{
	"parseInt": true, "parseFloat": true, "Number": true, "Boolean": true,
	"encodeURIComponent": true, "encodeURI": true,
	"sanitize": true, "escape": true, "escapeHtml": true, "escapeHTML": true, "encode": true, "encodeHTML": true,
}

func jsCalleeName(fn *gts.Node, src []byte) string {
	name := string(fn.Text(src))
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// jsRouteSources are Angular's views of the current URL.
var jsRouteSources = []string{
	".snapshot.queryParams", ".snapshot.params", ".snapshot.fragment", ".snapshot.queryParamMap", ".snapshot.paramMap",
	".snapshot.url",
}

// jsDOMSources are browser values an attacker controls through a link or
// a page they host.
var jsDOMSources = []string{
	"location", "document.location", "document.URL", "document.documentURI", "document.baseURI",
	"document.referrer", "document.cookie", "window.name",
}

// jsIsMessageData matches e.data, where e is the parameter of a "message"
// event listener: anything that can open or frame the page can post it.
func jsIsMessageData(n *gts.Node, lang *gts.Language, src []byte) bool {
	if n.Type(lang) != "member_expression" {
		return false
	}
	prop := n.ChildByFieldName("property", lang)
	obj := n.ChildByFieldName("object", lang)
	if prop == nil || obj == nil || obj.Type(lang) != "identifier" || string(prop.Text(src)) != "data" {
		return false
	}
	fn, parent := tsEnclosingFunc(n, lang, jsFuncBoundary)
	if fn == nil || parent == nil {
		return false
	}
	param := fn.ChildByFieldName("parameter", lang)
	if params := fn.ChildByFieldName("parameters", lang); param == nil && params != nil && params.NamedChildCount() > 0 {
		param = params.NamedChild(0)
	}
	if param == nil || string(param.Text(src)) != string(obj.Text(src)) {
		return false
	}
	text := strings.Join(strings.Fields(string(parent.Text(src))), "")
	return strings.Contains(text, "addEventListener('message'") || strings.Contains(text, `addEventListener("message"`) ||
		strings.Contains(text, ".onmessage=") || strings.HasPrefix(text, "onmessage=")
}

// jsResponseProps are the XMLHttpRequest fields holding a server's reply.
var jsResponseProps = map[string]bool{"responseText": true, "responseJSON": true, "responseXML": true}

// jsRemoteCallRe matches a request whose reply arrives in a callback.
var jsRemoteCallRe = regexp.MustCompile(`(?:^|[^\w.])(?:fetch|axios(?:\.\w+)?|(?:\$|jQuery)\.(?:ajax|get|post|getJSON|load))\s*\(`)

var (
	jsRemoteSrc   []byte
	jsRemoteInSrc bool
	// jsRemoteOn counts server replies as tainted. It's set for the
	// HTML-writing DOM XSS sinks and for the cross-function summaries
	// only: redirecting to a URL the app's own server returned, or a Node
	// server using an API's reply, is how those flows normally work.
	jsRemoteOn bool
)

// jsIsRemoteResponse matches data a server sent back: an XHR response field,
// or the first parameter of a callback that receives a reply (a jQuery ajax
// success/done callback, or then() on fetch, axios or jQuery ajax). A
// compromised or attacker-influenced server can put markup in it.
func jsIsRemoteResponse(n *gts.Node, lang *gts.Language, src []byte) bool {
	switch n.Type(lang) {
	case "member_expression":
		prop := n.ChildByFieldName("property", lang)
		return prop != nil && jsResponseProps[string(prop.Text(src))]
	case "identifier":
	default:
		return false
	}
	if !jsRemoteOn {
		return false
	}
	if len(src) == 0 {
		return false
	}
	if len(jsRemoteSrc) != len(src) || &jsRemoteSrc[0] != &src[0] {
		jsRemoteSrc, jsRemoteInSrc = src, jsRemoteCallRe.Match(src)
	}
	if !jsRemoteInSrc {
		return false
	}
	name := string(n.Text(src))
	path := tsAncestors(n)
	for i := len(path) - 1; i > 0; i-- {
		fn := path[i]
		if !jsFuncBoundary[fn.Type(lang)] {
			continue
		}
		pos := jsParamIndex(fn, lang, src, name)
		if pos < 0 {
			continue
		}
		return pos == 0 && jsIsReplyCallback(path[:i], lang, src)
	}
	return false
}

// jsParamIndex returns the position of name among fn's parameters, or -1.
func jsParamIndex(fn *gts.Node, lang *gts.Language, src []byte, name string) int {
	if p := fn.ChildByFieldName("parameter", lang); p != nil {
		if string(p.Text(src)) == name {
			return 0
		}
		return -1
	}
	params := fn.ChildByFieldName("parameters", lang)
	if params == nil {
		return -1
	}
	for i := 0; i < params.NamedChildCount(); i++ {
		if identifierParamName(params.NamedChild(i), lang, src) == name {
			return i
		}
	}
	return -1
}

// jsIsReplyCallback reports whether the function below outer (its
// ancestors, outermost first) is handed a server's reply.
func jsIsReplyCallback(outer []*gts.Node, lang *gts.Language, src []byte) bool {
	i := len(outer) - 1
	for i >= 0 && outer[i].Type(lang) == "parenthesized_expression" {
		i--
	}
	if i < 0 {
		return false
	}
	switch outer[i].Type(lang) {
	case "pair":
		key := outer[i].ChildByFieldName("key", lang)
		if key == nil || (string(key.Text(src)) != "success" && string(key.Text(src)) != "done") {
			return false
		}
		// { success: fn } passed to $.ajax(...)
		if i >= 3 && outer[i-1].Type(lang) == "object" && outer[i-2].Type(lang) == "arguments" && outer[i-3].Type(lang) == "call_expression" {
			fn := outer[i-3].ChildByFieldName("function", lang)
			return fn != nil && jsRemoteCallRe.MatchString(string(fn.Text(src))+"(")
		}
	case "arguments":
		if i < 1 || outer[i-1].Type(lang) != "call_expression" {
			return false
		}
		fn := outer[i-1].ChildByFieldName("function", lang)
		if fn == nil {
			return false
		}
		if jsRemoteCallRe.MatchString(string(fn.Text(src)) + "(") {
			return true // $.get(url, function(data) {...})
		}
		if fn.Type(lang) != "member_expression" {
			return false
		}
		switch string(fn.ChildByFieldName("property", lang).Text(src)) {
		case "then", "done", "success":
			return jsRemoteCallRe.MatchString(string(fn.ChildByFieldName("object", lang).Text(src)))
		}
	}
	return false
}

func jsIsDOMSource(n *gts.Node, lang *gts.Language, src []byte) bool {
	if jsIsMessageData(n, lang, src) || jsIsRemoteResponse(n, lang, src) {
		return true
	}
	switch n.Type(lang) {
	case "identifier", "member_expression":
	default:
		return false
	}
	text := strings.TrimPrefix(strings.Join(strings.Fields(string(n.Text(src))), ""), "window.")
	for _, s := range jsRouteSources {
		if strings.Contains(text, s) {
			return true
		}
	}
	for _, s := range jsDOMSources {
		if text == s || strings.HasPrefix(text, s+".") {
			return true
		}
	}
	return false
}

// jsTaintedArg reports whether arg evaluates from tainted input, tracking
// through local variable assignments within its enclosing function/arrow/
// method (intraprocedural taint tracking — see taint_ts.go).
func jsTaintedArg(arg *gts.Node, lang *gts.Language, src []byte) bool {
	body := tsEnclosingBody(arg, lang, jsFuncBoundary)
	env := tsTaintEnv(body, lang, src, jsFuncBoundary, jsAssignInfo, jsExprTainted)
	return jsExprTainted(arg, lang, src, env)
}

func rootedAtRequest(n *gts.Node, lang *gts.Language, src []byte) bool {
	for n.Type(lang) == "member_expression" {
		obj := n.ChildByFieldName("object", lang)
		if obj == nil {
			return false
		}
		n = obj
	}
	if n.Type(lang) != "identifier" {
		return false
	}
	name := string(n.Text(src))
	return name == "req" || name == "request"
}

var jwtAlgorithmNoneQuery = mustTriQuery(`(pair key: (property_identifier) @key value: (string) @val (#eq? @key "algorithm")) @pair`)

func checkJSJWTNoneAlgorithm(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jwtAlgorithmNoneQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if trimQuotes(string(caps["val"].Text(src))) != "none" {
			continue
		}
		issues = append(issues, jsIssueAt("js-jwt-none-algorithm", "HIGH", path,
			"JWT algorithm set to 'none'", "algorithm: 'none' accepts unsigned tokens, allowing signature bypass",
			caps["pair"]))
	}
	return issues
}

var jsYamlLoadQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @fn) arguments: (arguments . (_) @arg) @args (#any-of? @obj "yaml" "YAML") (#eq? @fn "load")) @call`)

// checkJSYAMLUnsafeLoad flags js-yaml's load() with no options argument (or
// one with no "schema" key) — versions before js-yaml v4 default to a schema
// that can construct arbitrary JS types from untrusted YAML. An explicit
// `schema:` option is treated as a deliberate choice (hardened or not) and
// skipped, same false-positive-avoidance tradeoff as java-yaml-unsafe-load's
// zero-constructor-arg check.
func checkJSYAMLUnsafeLoad(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jsYamlLoadQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if jsArgsHaveSchemaOption(caps["args"], lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-yaml-unsafe-load", "MEDIUM", path,
			"yaml.load without an explicit schema", string(caps["obj"].Text(src))+".load(...) without a restrictive `schema` option can construct arbitrary types from untrusted YAML on js-yaml versions before v4",
			caps["call"]))
	}
	return issues
}

// jsArgsHaveSchemaOption reports whether an arguments node's second argument
// is an object literal containing a "schema" key.
func jsArgsHaveSchemaOption(args *gts.Node, lang *gts.Language, src []byte) bool {
	if args == nil || args.NamedChildCount() < 2 {
		return false
	}
	opts := args.NamedChild(1)
	if opts.Type(lang) != "object" {
		return false
	}
	for _, c := range opts.Children() {
		if c.Type(lang) != "pair" {
			continue
		}
		key := c.ChildByFieldName("key", lang)
		if key != nil && string(key.Text(src)) == "schema" {
			return true
		}
	}
	return false
}

var corsHeaderCallQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (string) @key . (string) @val) (#any-of? @meth "setHeader" "header")) @call`)

func checkJSCORSWildcard(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range corsHeaderCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		key := trimQuotes(string(caps["key"].Text(src)))
		val := trimQuotes(string(caps["val"].Text(src)))
		if !strings.EqualFold(key, "Access-Control-Allow-Origin") || val != "*" {
			continue
		}
		issues = append(issues, jsIssueAt("js-cors-wildcard", "MEDIUM", path,
			"CORS allow-origin set to wildcard", `setHeader("Access-Control-Allow-Origin", "*") allows any origin to make credentialed cross-origin requests`,
			caps["call"]))
	}
	return issues
}

var (
	cookieFlagFalseQuery = mustTriQuery(`(pair key: (property_identifier) @key value: (false)) @pair`)
	sameSiteValueQuery   = mustTriQuery(`(pair key: (property_identifier) @key value: (string) @val (#eq? @key "sameSite")) @pair`)
)

func checkJSInsecureCookie(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range cookieFlagFalseQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		key := string(caps["key"].Text(src))
		if key != "httpOnly" && key != "secure" {
			continue
		}
		issues = append(issues, jsIssueAt("js-insecure-cookie", "MEDIUM", path,
			"Cookie flag explicitly disabled", key+": false in a cookie options object weakens cookie protection",
			caps["pair"]))
	}
	for _, m := range sameSiteValueQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		val := strings.Trim(strings.ToLower(string(caps["val"].Text(src))), `'"`)
		if val != "none" {
			continue
		}
		obj := caps["pair"].Parent()
		if obj == nil || jsObjectHasSecureTrue(obj, lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-insecure-cookie", "MEDIUM", path,
			"SameSite=None cookie without Secure",
			"sameSite: 'none' is set without secure: true in the same options object — SameSite=None requires Secure or modern browsers reject the cookie outright, and without Secure the cookie is also sent over plain HTTP",
			caps["pair"]))
	}
	return issues
}

// jsObjectHasSecureTrue reports whether obj (an object-literal node) has a
// sibling `secure: true` pair.
func jsObjectHasSecureTrue(obj *gts.Node, lang *gts.Language, src []byte) bool {
	for _, c := range obj.Children() {
		if c.Type(lang) != "pair" {
			continue
		}
		key := c.ChildByFieldName("key", lang)
		val := c.ChildByFieldName("value", lang)
		if key == nil || val == nil {
			continue
		}
		if string(key.Text(src)) == "secure" && val.Type(lang) == "true" {
			return true
		}
	}
	return false
}

var fsReadCallQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @meth "readFile" "readFileSync" "createReadStream")) @call`)

func checkJSPathTraversal(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range fsReadCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		if !jsIsDynamicString(arg, lang, src) && !jsTaintedArg(arg, lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-path-traversal", "HIGH", path,
			"File path built from request data", "fs read call path is derived from request input (directly, or through a local variable) or built via template-literal interpolation/concatenation rather than a validated literal; sanitize/allowlist before use",
			caps["call"]))
	}
	return issues
}

var (
	fetchCallQuery = mustTriQuery(`(call_expression function: (identifier) @fname arguments: (arguments . (_) @arg) (#eq? @fname "fetch")) @call`)
	axiosCallQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#eq? @obj "axios") (#any-of? @meth "get" "post" "put" "delete")) @call`)
)

func checkJSSSRF(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range fetchCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		level := jsURLSplitter(lang).classify(arg, src)
		if level == ssrfNone {
			continue
		}
		severity, title, message := ssrfText(level, "fetch(...)")
		issues = append(issues, jsIssueAt("js-ssrf", severity, path, title, message, caps["call"]))
	}
	for _, m := range axiosCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		level := jsURLSplitter(lang).classify(arg, src)
		if level == ssrfNone {
			continue
		}
		severity, title, message := ssrfText(level, "axios."+string(caps["meth"].Text(src))+"(...)")
		issues = append(issues, jsIssueAt("js-ssrf", severity, path, title, message, caps["call"]))
	}
	return issues
}

var ejsCallQuery = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @obj property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#eq? @obj "ejs") (#any-of? @meth "render" "compile")) @call`)

func checkJSSSTI(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range ejsCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		if !jsIsDynamicString(arg, lang, src) && !jsTaintedArg(arg, lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-ssti", "HIGH", path,
			"Template source built from request data",
			"ejs."+string(caps["meth"].Text(src))+"(...) argument is derived from request/env input (directly, or through a local variable) or built via template-literal interpolation/concatenation — the template source itself is attacker-controlled, which is server-side template injection, not just a data-substitution issue",
			caps["call"]))
	}
	return issues
}

var jsMongoQueryCallQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#any-of? @meth "find" "findOne" "findOneAndUpdate" "findOneAndDelete" "updateOne" "updateMany" "deleteOne" "deleteMany")) @call`)

// checkJSNoSQLi flags a Mongoose/MongoDB query/update/delete call whose
// filter argument is entirely request/env-derived (`Model.find(req.body)`),
// not a literal filter with individually-typed fields — a different shape
// from SQL injection (no string concatenation to point at; the whole
// filter object being attacker-controlled is what lets operators like
// $ne/$gt through).
func checkJSNoSQLi(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jsMongoQueryCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		if !jsTaintedArg(arg, lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-nosqli", "HIGH", path,
			"MongoDB query filter built entirely from request data",
			string(caps["meth"].Text(src))+"(...) filter argument is derived from request/env input rather than a literal filter with individually-typed fields — passing the whole request payload as a MongoDB filter lets an attacker inject query operators (e.g. $ne, $gt) to bypass intended matching",
			caps["call"]))
	}
	return issues
}

var requireCallQuery = mustTriQuery(`(call_expression function: (identifier) @fname arguments: (arguments . (_) @arg) (#eq? @fname "require")) @call`)

// checkJSUnsafeReflection flags require(...) when the module-specifier
// argument is itself tainted (request/env-derived, directly or through a
// local variable) — not gated on jsIsDynamicString: `require('./plugins/' +
// name)`-shaped dynamic-but-not-attacker-controlled requires are a common,
// legitimate plugin-loading idiom in Node, so only the taint check is used
// (same reasoning as the other *-unsafe-reflection rules).
func checkJSUnsafeReflection(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range requireCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		if !jsTaintedArg(arg, lang, src) {
			continue
		}
		issues = append(issues, jsIssueAt("js-unsafe-reflection", "HIGH", path,
			"Module loaded by an attacker-controlled name",
			"require(...) argument is derived from request/env input (directly, or through a local variable) — this loads/executes whatever module path an attacker supplies",
			caps["call"]))
	}
	return issues
}

var jsCookieCallQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments) @args (#eq? @meth "cookie")) @call`)

func checkJSCookieMissingFlags(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jsCookieCallQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		args := caps["args"]
		if args.NamedChildCount() < 3 {
			issues = append(issues, jsIssueAt("js-cookie-missing-flags", "LOW", path,
				"Cookie set without httpOnly/secure options", "cookie(...) called without an options object; httpOnly and secure both default to false, weakening cookie protection",
				caps["call"]))
			continue
		}
		opts := args.NamedChild(2)
		if opts.Type(lang) != "object" {
			continue // not a literal — can't introspect a variable/spread without data flow
		}
		has := map[string]bool{}
		for _, c := range opts.Children() {
			if c.Type(lang) != "pair" {
				continue
			}
			key := c.ChildByFieldName("key", lang)
			if key != nil {
				has[string(key.Text(src))] = true
			}
		}
		for _, flag := range []string{"httpOnly", "secure"} {
			if has[flag] {
				continue
			}
			issues = append(issues, jsIssueAt("js-cookie-missing-flags", "LOW", path,
				flag+" not set on cookie options", "cookie(...) options object doesn't set "+flag+"; it defaults to false, weakening cookie protection unless set elsewhere",
				opts))
		}
	}
	return issues
}

// checkJSEmptyExceptionHandler flags an empty catch block, which silently
// swallows whatever it caught — SonarQube's S2486/S1166, ESLint's own
// core no-empty rule (catch clause) covers the identical shape.
var jsCatchQuery = mustTriQuery(`(catch_clause body: (statement_block) @body) @catch`)

func checkJSEmptyExceptionHandler(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jsCatchQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		if caps["body"].NamedChildCount() > 0 {
			continue
		}
		issues = append(issues, jsIssueAt("js-empty-exception-handler", "MEDIUM", path,
			"Empty catch block", "catch (...) { } silently swallows the exception, hiding real failures; at minimum log it",
			caps["catch"]))
	}
	return issues
}

// checkJSEmptyBlock flags an if/else/while/for body with no statements at
// all (SonarQube's S108) — almost always dead code, or (in the if-branch
// case) a silently-swallowed condition.
var (
	jsIfBodyQuery   = mustTriQuery(`(if_statement consequence: (statement_block) @body) @stmt`)
	jsElseBodyQuery = mustTriQuery(`(else_clause (statement_block) @body) @stmt`)
	jsWhileQuery    = mustTriQuery(`(while_statement body: (statement_block) @body) @stmt`)
	jsForBodyQuery  = mustTriQuery(`(for_statement body: (statement_block) @body) @stmt`)
)

func checkJSEmptyBlock(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for shape, q := range map[string]triQuery{
		"if": jsIfBodyQuery, "else": jsElseBodyQuery, "while": jsWhileQuery, "for": jsForBodyQuery,
	} {
		for _, m := range q.forLang(lang).ExecuteNode(root, lang, src) {
			caps := jsCapMap(m)
			if caps["body"].NamedChildCount() > 0 {
				continue
			}
			issues = append(issues, jsIssueAt("js-empty-block", "LOW", path,
				"Empty "+shape+" block", shape+" body has no statements — likely dead code, or (if this is an error check) a silently-swallowed condition",
				caps["stmt"]))
		}
	}
	return issues
}

// checkJSUnreachableCode flags a statement immediately following a
// return/throw/break/continue in the same block — SonarQube's S1763.
var jsUnreachableQuery = mustTriQuery(`(statement_block [(return_statement) (throw_statement) (break_statement) (continue_statement)] @term . (_) @after)`)

func checkJSUnreachableCode(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range jsUnreachableQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		after := tsSkipComments(caps["after"], lang)
		if after == nil {
			continue
		}
		issues = append(issues, jsIssueAt("js-unreachable-code", "LOW", path,
			"Unreachable code", "this statement can never execute; it follows a "+string(caps["term"].Text(src))+" in the same block",
			after))
	}
	return issues
}

func jsCapMap(m gts.QueryMatch) map[string]*gts.Node {
	out := make(map[string]*gts.Node, len(m.Captures))
	for _, c := range m.Captures {
		out[c.Name] = c.Node
	}
	return out
}

var angularBypassQuery = mustTriQuery(`(call_expression function: (member_expression property: (property_identifier) @meth) arguments: (arguments . (_) @arg) (#match? @meth "^bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)$")) @call`)

// checkJSAngularBypass flags Angular's sanitizer bypasses on a value that
// isn't a literal: HIGH when it comes from the URL or a request, MEDIUM
// otherwise (stored data rendered as trusted HTML is stored XSS).
func checkJSAngularBypass(root *gts.Node, lang *gts.Language, src []byte, path string) []model.Issue {
	var issues []model.Issue
	for _, m := range angularBypassQuery.forLang(lang).ExecuteNode(root, lang, src) {
		caps := jsCapMap(m)
		arg := caps["arg"]
		if arg.Type(lang) == "string" || (arg.Type(lang) == "template_string" && !strings.Contains(string(arg.Text(src)), "${")) {
			continue
		}
		meth := string(caps["meth"].Text(src))
		if jsTaintedArg(arg, lang, src) {
			issues = append(issues, jsIssueAt("js-dom-xss", "HIGH", path, meth+"() given user input",
				meth+"() marks a value from the URL or a request as trusted, so Angular renders it without sanitizing, which allows XSS; let Angular sanitize it instead",
				caps["call"]))
			continue
		}
		issues = append(issues, jsIssueAt("js-angular-bypass-sanitizer", "MEDIUM", path, meth+"() on a dynamic value",
			meth+"() turns off Angular's sanitizing for a value that isn't a literal; if any part of it is user-supplied (including data from the server), this is XSS",
			caps["call"]))
	}
	return issues
}
