// Package sast statically analyzes source for common security anti-patterns:
// Go via the standard library's go/ast, Python via gotreesitter (a pure-Go,
// no-cgo tree-sitter runtime — see docs/guide/scanner/sast.md for why cgo
// was avoided) and its query engine.
//
// Rules are bespoke predicates/queries over syntax, with intraprocedural
// taint tracking and a name-resolved cross-file call graph (program.go).
// Treat findings as candidates for triage, not proven vulnerabilities.
package sast

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/walk"
)

type rule struct {
	id       string
	severity string
	check    func(f *ast.File, fset *token.FileSet, path string) []model.Issue
}

var rules = []rule{
	{"go-hardcoded-secret", "MEDIUM", checkHardcodedSecret},
	{"go-command-injection", "HIGH", checkCommandInjection},
	{"go-sql-injection", "HIGH", checkSQLInjection},
	{"go-weak-hash", "LOW", checkWeakHash},
	{"go-weak-cipher-des", "MEDIUM", checkWeakDES},
	{"go-insecure-random-for-secrets", "INFO", checkInsecureRandom},
	{"go-discarded-auth-error", "HIGH", checkDiscardedAuthError},
	{"go-tls-insecure-skip-verify", "HIGH", checkTLSInsecureSkipVerify},
	{"go-permissive-file-mode", "MEDIUM", checkPermissiveFileMode},
	{"go-open-redirect", "MEDIUM", checkOpenRedirect},
	{"go-jwt-none-algorithm", "HIGH", checkJWTNoneAlgorithm},
	{"go-cors-wildcard", "MEDIUM", checkCORSWildcard},
	{"go-insecure-cookie", "MEDIUM", checkInsecureCookie},
	{"go-path-traversal", "HIGH", checkPathTraversal},
	{"go-cookie-missing-flags", "LOW", checkCookieMissingFlags},
	{"go-ssrf", "HIGH", checkSSRF},
	{"go-ssti", "HIGH", checkSSTI},
	{"go-predictable-prng-seed", "MEDIUM", checkPredictablePRNGSeed},
	{"go-empty-block", "LOW", checkEmptyBlock},
}

// Scan walks root and runs every language's rule set against each source
// file. Each file is summarized first so taint can follow calls across files
// (see program.go), then parsed again for the rules, in walk order. Only one
// parse tree is held at a time.
func Scan(root string) ([]model.Issue, error) {
	type item struct {
		path string
		test bool
		spec *tsLangSpec // nil for Go
		lang *gts.Language
	}
	var items []item
	mods := goModules{}
	var goSums []goSummary
	tsSums := map[*tsLangSpec][]tsSummary{}

	err := walk.Walk(root, func(path string, d fs.DirEntry) error {
		if filepath.Base(path) == "go.mod" {
			if mod, ok := readGoModule(path); ok {
				mods[mod] = filepath.Dir(path)
			}
			return nil
		}
		test := isTestSource(relToRoot(root, path), path)
		if strings.HasSuffix(path, ".go") {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return nil // ponytail: skip files that don't parse, don't fail the whole scan
			}
			if !test {
				goSums = append(goSums, summarizeGo(path, f, fset))
			}
			items = append(items, item{path: path, test: test})
			return nil
		}
		spec, lang := tsSpecFor(path)
		if spec == nil {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		tree, err := gts.NewParser(lang).Parse(src)
		if err != nil {
			return nil // ponytail: skip files that don't parse, don't fail the whole scan
		}
		if !test {
			tsSums[spec] = append(tsSums[spec], summarizeTS(path, tree.RootNode(), lang, src, spec))
		}
		items = append(items, item{path: path, test: test, spec: spec, lang: lang})
		return nil
	})
	if err != nil {
		return nil, err
	}

	params := map[fnKey][]string{}
	edges := goEdges(goSums, params, mods)
	targets := map[callSite]fnKey{}
	var defs []tsFnDef
	for spec, sums := range tsSums {
		edges = append(edges, tsEdges(sums, spec, params, targets, &defs)...)
	}
	goSums, tsSums = nil, nil
	returns := returnFixpoint(defs, targets)
	seeds := programSeeds(params, edges, returns)
	sitesByPath := map[string][]callSite{}
	for site := range targets {
		sitesByPath[site.path] = append(sitesByPath[site.path], site)
	}
	defer func() { tsCurrentReturnSites = nil }()
	seedMode := func() int {
		if envTaintSources {
			return 1
		}
		return 0
	}

	var issues []model.Issue
	for _, it := range items {
		var got []model.Issue
		if it.spec == nil {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, it.path, nil, parser.ParseComments)
			if err != nil {
				continue
			}
			got = runEnvSplit(func() []model.Issue {
				goCurrentParamSeed = goSeedsForFile(it.path, f, fset, seeds[seedMode()])
				var out []model.Issue
				for _, r := range rules {
					out = append(out, r.check(f, fset, it.path)...)
				}
				return out
			})
		} else {
			src, err := os.ReadFile(it.path)
			if err != nil {
				continue
			}
			tree, err := gts.NewParser(it.lang).Parse(src)
			if err != nil {
				continue
			}
			root := tree.RootNode()
			got = runEnvSplit(func() []model.Issue {
				tsCurrentParamSeed = tsSeedsForFile(it.path, root, it.lang, src, it.spec, seeds[seedMode()])
				tsCurrentReturnSites = map[[2]uint32]bool{}
				for _, site := range sitesByPath[it.path] {
					if returns.site(seedMode(), site) {
						tsCurrentReturnSites[site.span] = true
					}
				}
				tsCurrentRoot = root
				return runTSRules(it.lang, root, src, it.path)
			})
		}
		if it.test {
			got = dropTestExempt(got)
		} else if Hotspots {
			if src, err := os.ReadFile(it.path); err == nil {
				got = append(got, scanHotspots(it.path, src)...)
			}
		}
		issues = append(issues, got...)
	}
	return categorize(issues), nil
}

// tsSpecFor returns the cross-file spec and grammar for a tree-sitter file.
func tsSpecFor(path string) (*tsLangSpec, *gts.Language) {
	switch {
	case strings.HasSuffix(path, ".py"):
		return &pySpec, pyLang
	case strings.HasSuffix(path, ".php"):
		return &phpSpec, phpLang
	case strings.HasSuffix(path, ".rb"):
		return &rubySpec, rubyLang
	case strings.HasSuffix(path, ".java"):
		return &javaSpec, javaLang
	}
	if lang := jsLangForPath(path); lang != nil {
		return &jsSpec, lang
	}
	return nil, nil
}

func runTSRules(lang *gts.Language, root *gts.Node, src []byte, path string) []model.Issue {
	var out []model.Issue
	switch lang {
	case pyLang:
		for _, r := range pyRules {
			out = append(out, r.check(root, src, path)...)
		}
	case phpLang:
		for _, r := range phpRules {
			out = append(out, r.check(root, src, path)...)
		}
	case rubyLang:
		for _, r := range rubyRules {
			out = append(out, r.check(root, src, path)...)
		}
	case javaLang:
		for _, r := range javaRules {
			out = append(out, r.check(root, src, path)...)
		}
	default:
		for _, r := range jsRules {
			out = append(out, r.check(root, lang, src, path)...)
		}
	}
	return out
}

// jsLangForPath maps a file extension to the grammar that parses it, or nil
// if the extension isn't JS/TS. .tsx gets its own grammar (JSX support
// layered onto TypeScript); plain .ts can't contain JSX.
func jsLangForPath(path string) *gts.Language {
	switch {
	case strings.HasSuffix(path, ".tsx"):
		return tsxLang
	case strings.HasSuffix(path, ".ts"), strings.HasSuffix(path, ".mts"), strings.HasSuffix(path, ".cts"):
		return tsLang
	case strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".jsx"), strings.HasSuffix(path, ".mjs"), strings.HasSuffix(path, ".cjs"):
		return jsLang
	default:
		return nil
	}
}

func relToRoot(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return filepath.Base(path)
	}
	return rel
}

func issueAt(id, severity, path, title, message string, fset *token.FileSet, pos token.Pos) model.Issue {
	p := fset.Position(pos)
	return model.Issue{
		Scanner:  "sast",
		RuleID:   id,
		Title:    title,
		Severity: severity,
		File:     path,
		Line:     p.Line,
		Message:  message,
		CWEs:     cweFor(id),
	}
}
