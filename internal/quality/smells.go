package quality

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/colibrisec/ojo/internal/model"
)

// Rule-level code smells, as SonarQube reports them: generic exceptions
// (S112, S2221), duplicated string literals (S1192) and unused local
// variables (S1481). Test files are skipped.

const (
	dupLiteralMin   = 3 // occurrences
	dupLiteralChars = 5 // characters inside the quotes
)

var smellTestFileRe = regexp.MustCompile(`(?i)(^|/)(tests?|testdata|fixtures|__tests__|spec|__mocks__)/|(_test\.go|_test\.py|^test_.*\.py|\.(test|spec)\.[jt]sx?|_spec\.rb|_test\.rb|Tests?\.java|IT\.java|Test\.php)$`)

var (
	smellTestDirRe  = regexp.MustCompile(`(?i)(^|/)(tests?|testdata|fixtures|__tests__|spec|__mocks__)/`)
	phpTestMarkerRe = regexp.MustCompile(`\bTestCase\b|\bPHPUnit\b|\\test\\Unit\b|\bextends\s+Unit\b`)
)

// phpNamedLikeTest reports a PHP file named *Test.php, outside a test
// directory, that isn't a test: console commands are often named FooTest.
func phpNamedLikeTest(rel, path string) bool {
	if !strings.HasSuffix(rel, ".php") || smellTestDirRe.MatchString(rel) {
		return false
	}
	src, err := os.ReadFile(path)
	return err == nil && !phpTestMarkerRe.Match(src)
}

type smellLang struct {
	minChars  int // shortest literal worth reporting; SonarQube uses 10 for JS
	lang      *gts.Language
	spec      tsLangSpec
	prefix    string
	strings   map[string]bool // string literal node types
	ident     map[string]bool // node types whose text names a variable
	assign    func(n *gts.Node, lang *gts.Language, src []byte) (*gts.Node, bool)
	bindings  func(n *gts.Node, lang *gts.Language, src []byte) []*gts.Node      // other variables n declares
	nameReads func(n *gts.Node, lang *gts.Language, src []byte) ([]string, bool) // variables read by name; false if dynamic
	generic   func(n *gts.Node, lang *gts.Language, src []byte) string
	dynamicRe *regexp.Regexp // a body matching this reads variables by name
}

var genericExceptionRe = regexp.MustCompile(`^\\?(Exception|Throwable|RuntimeException|Error|BaseException)$`)

func childText(n *gts.Node, lang *gts.Language, field string, src []byte) string {
	if c := n.ChildByFieldName(field, lang); c != nil {
		return strings.TrimSpace(string(c.Text(src)))
	}
	return ""
}

func smellLangFor(path string) *smellLang {
	switch {
	case strings.HasSuffix(path, ".py"):
		return &smellPy
	case strings.HasSuffix(path, ".php"):
		return &smellPHP
	case strings.HasSuffix(path, ".rb"):
		return &smellRuby
	case strings.HasSuffix(path, ".java"):
		return &smellJava
	}
	if l := jsLangForPath(path); l != nil {
		s := smellJS
		s.lang = l
		return &s
	}
	return nil
}

var (
	smellJS = smellLang{
		spec: jsSpec, prefix: "js", minChars: 10,
		strings: map[string]bool{"string": true},
		ident:   map[string]bool{"identifier": true, "shorthand_property_identifier": true},
		assign: func(n *gts.Node, lang *gts.Language, _ []byte) (*gts.Node, bool) {
			if n.Type(lang) == "variable_declarator" {
				name := n.ChildByFieldName("name", lang)
				return name, name != nil && name.Type(lang) == "identifier"
			}
			return nil, false
		},
		dynamicRe: regexp.MustCompile(`\beval\(`),
	}
	smellPy = smellLang{
		lang: pyLang, spec: pySpec, prefix: "py",
		strings: map[string]bool{"string": true},
		ident:   map[string]bool{"identifier": true},
		assign: func(n *gts.Node, lang *gts.Language, _ []byte) (*gts.Node, bool) {
			if n.Type(lang) == "assignment" {
				left := n.ChildByFieldName("left", lang)
				return left, left != nil && left.Type(lang) == "identifier"
			}
			return nil, false
		},
		generic: func(n *gts.Node, lang *gts.Language, src []byte) string {
			switch n.Type(lang) {
			case "except_clause":
				if n.NamedChildCount() == 0 || n.NamedChild(0).Type(lang) == "block" {
					return "bare except: catches every exception, including KeyboardInterrupt and SystemExit"
				}
				t := strings.TrimSpace(strings.SplitN(string(n.NamedChild(0).Text(src)), " as ", 2)[0])
				if genericExceptionRe.MatchString(t) {
					return "except " + t + " catches every exception"
				}
			case "raise_statement":
				if n.NamedChildCount() > 0 {
					t := string(n.NamedChild(0).Text(src))
					if name, _, _ := strings.Cut(t, "("); genericExceptionRe.MatchString(name) {
						return "raise " + name + " raises a generic exception"
					}
				}
			}
			return ""
		},
		dynamicRe: regexp.MustCompile(`\b(locals|vars|eval|exec)\(|\b(global|nonlocal)\s`),
	}
	smellPHP = smellLang{
		lang: phpLang, spec: phpSpec, prefix: "php",
		strings: map[string]bool{"string": true, "encapsed_string": true},
		ident:   map[string]bool{"variable_name": true},
		assign: func(n *gts.Node, lang *gts.Language, src []byte) (*gts.Node, bool) {
			if n.Type(lang) == "assignment_expression" {
				left := n.ChildByFieldName("left", lang)
				return left, left != nil && left.Type(lang) == "variable_name" && string(left.Text(src)) != "$this"
			}
			return nil, false
		},
		generic: func(n *gts.Node, lang *gts.Language, src []byte) string {
			switch n.Type(lang) {
			case "catch_clause":
				for _, t := range strings.Split(childText(n, lang, "type", src), "|") {
					if t = strings.TrimSpace(t); genericExceptionRe.MatchString(t) {
						return "catch (" + t + ") catches every exception"
					}
				}
			case "object_creation_expression":
				if p := n.Parent(); p != nil && p.Type(lang) == "throw_expression" && n.NamedChildCount() > 0 {
					if t := string(n.NamedChild(0).Text(src)); genericExceptionRe.MatchString(t) {
						return "throw new " + t + " raises a generic exception"
					}
				}
			}
			return ""
		},
		bindings:  phpBindings,
		nameReads: phpCompactReads,
		dynamicRe: regexp.MustCompile(`\b(extract|get_defined_vars|eval)\s*\(|\$\$|\$\{`),
	}
	smellRuby = smellLang{
		lang: rubyLang, spec: rubySpec, prefix: "ruby",
		strings: map[string]bool{"string": true},
		ident:   map[string]bool{"identifier": true},
		assign: func(n *gts.Node, lang *gts.Language, _ []byte) (*gts.Node, bool) {
			if n.Type(lang) == "assignment" {
				left := n.ChildByFieldName("left", lang)
				return left, left != nil && left.Type(lang) == "identifier"
			}
			return nil, false
		},
		generic: func(n *gts.Node, lang *gts.Language, src []byte) string {
			switch n.Type(lang) {
			case "rescue":
				if t := childText(n, lang, "exceptions", src); t == "Exception" {
					return "rescue Exception catches every exception, including signals and exit"
				}
			case "call":
				if childText(n, lang, "method", src) == "raise" && strings.HasPrefix(childText(n, lang, "arguments", src), "Exception") {
					return "raise Exception raises a generic exception"
				}
			}
			return ""
		},
		dynamicRe: regexp.MustCompile(`\b(binding|eval|local_variable_get)\b`),
	}
	smellJava = smellLang{
		lang: javaLang, spec: javaSpec, prefix: "java",
		strings: map[string]bool{"string_literal": true},
		ident:   map[string]bool{"identifier": true},
		assign: func(n *gts.Node, lang *gts.Language, _ []byte) (*gts.Node, bool) {
			if n.Type(lang) == "variable_declarator" {
				if p := n.Parent(); p != nil && p.Type(lang) == "local_variable_declaration" {
					name := n.ChildByFieldName("name", lang)
					return name, name != nil
				}
			}
			return nil, false
		},
		generic: func(n *gts.Node, lang *gts.Language, src []byte) string {
			switch n.Type(lang) {
			case "catch_formal_parameter":
				for i := 0; i < n.NamedChildCount(); i++ {
					if c := n.NamedChild(i); c.Type(lang) == "catch_type" {
						for _, t := range strings.Split(string(c.Text(src)), "|") {
							if t = strings.TrimSpace(t); genericExceptionRe.MatchString(t) {
								return "catch (" + t + ") catches every exception"
							}
						}
					}
				}
			case "throw_statement":
				if n.NamedChildCount() > 0 && n.NamedChild(0).Type(lang) == "object_creation_expression" {
					if t := childText(n.NamedChild(0), lang, "type", src); genericExceptionRe.MatchString(t) {
						return "throw new " + t + " raises a generic exception"
					}
				}
			case "throws":
				for i := 0; i < n.NamedChildCount(); i++ {
					if t := string(n.NamedChild(i).Text(src)); genericExceptionRe.MatchString(t) {
						return "throws " + t + " declares a generic exception"
					}
				}
			}
			return ""
		},
	}
)

// phpBindings returns the variables a foreach or list() assigns.
func phpBindings(n *gts.Node, lang *gts.Language, src []byte) []*gts.Node {
	var out []*gts.Node
	var add func(c *gts.Node)
	add = func(c *gts.Node) {
		switch c.Type(lang) {
		case "variable_name":
			if string(c.Text(src)) != "$this" {
				out = append(out, c)
			}
		case "pair", "list_literal":
			for _, cc := range c.Children() {
				add(cc)
			}
		}
	}
	switch n.Type(lang) {
	case "foreach_statement":
		afterAs := false
		for _, c := range n.Children() {
			if c.Type(lang) == "as" {
				afterAs = true
			} else if afterAs && c.Type(lang) != "compound_statement" {
				add(c)
			}
		}
	case "assignment_expression":
		if left := n.ChildByFieldName("left", lang); left != nil && left.Type(lang) == "list_literal" {
			add(left)
		}
	}
	return out
}

// phpCompactReads returns the variables compact('a', 'b') reads.
func phpCompactReads(n *gts.Node, lang *gts.Language, src []byte) ([]string, bool) {
	if n.Type(lang) != "function_call_expression" || childText(n, lang, "function", src) != "compact" {
		return nil, true
	}
	args := n.ChildByFieldName("arguments", lang)
	if args == nil {
		return nil, true
	}
	var names []string
	for i := 0; i < args.NamedChildCount(); i++ {
		a := args.NamedChild(i)
		if a.Type(lang) == "argument" && a.NamedChildCount() == 1 {
			a = a.NamedChild(0)
		}
		if a.Type(lang) != "string" {
			return nil, false
		}
		names = append(names, "$"+strings.Trim(string(a.Text(src)), `'"`))
	}
	return names, true
}

// phpClosureUses returns the variables an anonymous function captures by
// value with use (...).
func phpClosureUses(fn *gts.Node, lang *gts.Language) []*gts.Node {
	var out []*gts.Node
	for _, c := range fn.Children() {
		if c.Type(lang) != "anonymous_function_use_clause" {
			continue
		}
		for _, v := range c.Children() {
			if v.Type(lang) == "variable_name" {
				out = append(out, v)
			}
		}
	}
	return out
}

// literalValue returns a string literal's content, or false when it has
// interpolation or is too short to matter.
func literalValue(n *gts.Node, lang *gts.Language, src []byte, minChars int) (string, bool) {
	for i := 0; i < n.NamedChildCount(); i++ {
		switch n.NamedChild(i).Type(lang) {
		case "interpolation", "template_substitution", "variable_name":
			return "", false
		}
	}
	text := string(n.Text(src))
	text = strings.TrimLeft(text, "rbufRBUF")
	if len(text) < 2 {
		return "", false
	}
	inner := text[1 : len(text)-1]
	if strings.HasPrefix(text, `"""`) || strings.HasPrefix(text, `'''`) {
		return "", false // docstrings and block text
	}
	if minChars == 0 {
		minChars = dupLiteralChars
	}
	if len([]rune(inner)) < minChars || strings.TrimSpace(inner) == "" {
		return "", false
	}
	return inner, true
}

// skipLiteralContext reports whether a literal is part of an import, a
// docstring or an annotation, where repeating it is how the language works.
func skipLiteralContext(n *gts.Node, lang *gts.Language, src []byte) bool {
	for p, depth := n.Parent(), 0; p != nil && depth < 4; p, depth = p.Parent(), depth+1 {
		t := p.Type(lang)
		switch {
		case strings.Contains(t, "import"), strings.Contains(t, "annotation"), t == "namespace_use_declaration", t == "jsx_attribute",
			t == "expression_statement" && depth == 0, t == "decorator", t == "include_expression", t == "require_once_expression",
			t == "require_expression", t == "include_once_expression":
			return true
		case t == "call_expression" || t == "call":
			fn := p.ChildByFieldName("function", lang)
			if fn == nil {
				fn = p.ChildByFieldName("method", lang)
			}
			if fn != nil && (string(fn.Text(src)) == "require" || string(fn.Text(src)) == "require_relative") {
				return true
			}
		}
	}
	return false
}

func scanSmells(root string) ([]model.Issue, error) {
	var issues []model.Issue
	err := walkSource(root, func(path string, d fs.DirEntry) error {
		rel, _ := filepath.Rel(root, path)
		if smellTestFileRe.MatchString(filepath.ToSlash(rel)) && !phpNamedLikeTest(filepath.ToSlash(rel), path) {
			return nil
		}
		if strings.HasSuffix(path, ".go") {
			issues = append(issues, goDuplicatedLiterals(path)...)
			return nil
		}
		sl := smellLangFor(path)
		if sl == nil {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		tree, err := gts.NewParser(sl.lang).Parse(src)
		if err != nil {
			return nil
		}
		issues = append(issues, smellsInFile(path, tree.RootNode(), sl, src)...)
		return nil
	})
	return issues, err
}

func smellsInFile(path string, root *gts.Node, sl *smellLang, src []byte) []model.Issue {
	var issues []model.Issue
	type lit struct {
		line, count int
	}
	literals := map[string]*lit{}
	var walkNode func(n *gts.Node)
	walkNode = func(n *gts.Node) {
		t := n.Type(sl.lang)
		if sl.strings[t] {
			if v, ok := literalValue(n, sl.lang, src, sl.minChars); ok && !skipLiteralContext(n, sl.lang, src) {
				if l := literals[v]; l != nil {
					l.count++
				} else {
					literals[v] = &lit{line: int(n.StartPoint().Row) + 1, count: 1}
				}
			}
			return
		}
		if sl.generic != nil {
			if msg := sl.generic(n, sl.lang, src); msg != "" {
				issues = append(issues, newIssue("quality-generic-exception", "LOW", path, int(n.StartPoint().Row)+1,
					"Generic exception", msg+"; catch or raise a specific type so unrelated errors aren't handled by accident"))
			}
		}
		if sl.spec.funcTypes[t] {
			issues = append(issues, unusedLocals(path, n, sl, src)...)
		}
		for _, c := range n.Children() {
			walkNode(c)
		}
	}
	walkNode(root)

	values := make([]string, 0, len(literals))
	for v, l := range literals {
		if l.count >= dupLiteralMin {
			values = append(values, v)
		}
	}
	sort.Slice(values, func(i, j int) bool { return literals[values[i]].line < literals[values[j]].line })
	for _, v := range values {
		issues = append(issues, duplicatedLiteralIssue(path, literals[v].line, v, literals[v].count))
	}
	return issues
}

func duplicatedLiteralIssue(path string, line int, v string, count int) model.Issue {
	shown := v
	if len(shown) > 40 {
		shown = shown[:40] + "..."
	}
	return newIssue("quality-duplicated-literal", "LOW", path, line, "Duplicated string literal",
		fmt.Sprintf("%q appears %d times in this file; define it once as a constant", shown, count))
}

// unusedLocals reports variables a function assigns but never reads.
func unusedLocals(path string, fn *gts.Node, sl *smellLang, src []byte) []model.Issue {
	body := fn.ChildByFieldName("body", sl.lang)
	if body == nil {
		return nil
	}
	if sl.dynamicRe != nil && sl.dynamicRe.MatchString(body.Text(src)) {
		return nil
	}
	type decl struct {
		line   int
		writes int
	}
	decls := map[string]*decl{}
	var order []string
	targets := map[[2]uint32]bool{}
	declare := func(name *gts.Node) {
		v := string(name.Text(src))
		if strings.HasPrefix(strings.TrimPrefix(v, "$"), "_") {
			return
		}
		if decls[v] == nil {
			decls[v] = &decl{line: int(name.StartPoint().Row) + 1}
			order = append(order, v)
		}
		decls[v].writes++
		targets[[2]uint32{name.StartByte(), name.EndByte()}] = true
	}
	if fn.Type(sl.lang) == "anonymous_function" {
		for _, v := range phpClosureUses(fn, sl.lang) {
			declare(v)
		}
	}
	var collect func(n *gts.Node)
	collect = func(n *gts.Node) {
		if n != body && sl.spec.funcTypes[n.Type(sl.lang)] {
			return
		}
		if name, ok := sl.assign(n, sl.lang, src); ok {
			declare(name)
		}
		if sl.bindings != nil {
			for _, name := range sl.bindings(n, sl.lang, src) {
				declare(name)
			}
		}
		for _, c := range n.Children() {
			collect(c)
		}
	}
	collect(body)
	if len(decls) == 0 {
		return nil
	}
	reads := map[string]int{}
	dynamic := false
	var count func(n *gts.Node)
	count = func(n *gts.Node) {
		if sl.ident[n.Type(sl.lang)] && !targets[[2]uint32{n.StartByte(), n.EndByte()}] {
			reads[string(n.Text(src))]++
		}
		if sl.nameReads != nil {
			names, ok := sl.nameReads(n, sl.lang, src)
			dynamic = dynamic || !ok
			for _, v := range names {
				reads[v]++
			}
		}
		for _, c := range n.Children() {
			count(c)
		}
	}
	count(body)
	if dynamic {
		return nil
	}
	var issues []model.Issue
	for _, v := range order {
		if reads[v] == 0 {
			issues = append(issues, newIssue("quality-unused-variable", "LOW", path, decls[v].line, "Unused local variable",
				v+" is assigned but never read; remove it, or use it"))
		}
	}
	return issues
}

// goDuplicatedLiterals reports string literals repeated in a Go file,
// leaving out imports and struct tags.
func goDuplicatedLiterals(path string) []model.Issue {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	type lit struct{ line, count int }
	literals := map[string]*lit{}
	skip := map[*ast.BasicLit]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ImportSpec:
			skip[x.Path] = true
		case *ast.Field:
			if x.Tag != nil {
				skip[x.Tag] = true
			}
		case *ast.BasicLit:
			if x.Kind != token.STRING || skip[x] {
				return true
			}
			v, err := strconv.Unquote(x.Value)
			if err != nil || len([]rune(v)) < dupLiteralChars || strings.TrimSpace(v) == "" {
				return true
			}
			if l := literals[v]; l != nil {
				l.count++
			} else {
				literals[v] = &lit{line: fset.Position(x.Pos()).Line, count: 1}
			}
		}
		return true
	})
	var values []string
	for v, l := range literals {
		if l.count >= dupLiteralMin {
			values = append(values, v)
		}
	}
	sort.Slice(values, func(i, j int) bool { return literals[values[i]].line < literals[values[j]].line })
	var issues []model.Issue
	for _, v := range values {
		issues = append(issues, duplicatedLiteralIssue(path, literals[v].line, v, literals[v].count))
	}
	return issues
}
