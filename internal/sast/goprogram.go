package sast

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// goFnKey names a function by package directory, receiver type and name.
// A call through an import has dir goImportPrefix+importPath until goEdges
// resolves it against the scanned modules.
type goFnKey struct{ dir, recv, name string }

const goImportPrefix = "import:"

// goModules maps module path -> directory, from every go.mod under the scan root.
type goModules map[string]string

func readGoModule(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "module"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			mod := strings.Trim(strings.TrimSpace(rest), `"`)
			return mod, mod != ""
		}
	}
	return "", false
}

// dirFor resolves an import path to a directory inside the scan, if it
// belongs to one of the scanned modules.
func (m goModules) dirFor(importPath string) (string, bool) {
	best, bestDir := "", ""
	for mod, dir := range m {
		if (importPath == mod || strings.HasPrefix(importPath, mod+"/")) && len(mod) > len(best) {
			best, bestDir = mod, dir
		}
	}
	if best == "" {
		return "", false
	}
	return filepath.Join(bestDir, filepath.FromSlash(strings.TrimPrefix(importPath, best))), true
}

func goRecvType(fn *ast.FuncDecl) (typ, name string) {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return "", ""
	}
	field := fn.Recv.List[0]
	t := field.Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	switch v := t.(type) {
	case *ast.IndexExpr:
		t = v.X
	case *ast.IndexListExpr:
		t = v.X
	}
	if id, ok := t.(*ast.Ident); ok {
		typ = id.Name
	}
	if len(field.Names) > 0 {
		name = field.Names[0].Name
	}
	return typ, name
}

func goBodyKey(path string, fset *token.FileSet, body *ast.BlockStmt) fnKey {
	return fnKey{path, fset.Position(body.Lbrace).Offset}
}

// goCall is one Go call site, with its target named but not yet looked up.
type goCall struct {
	caller fnKey
	target goFnKey
	args   []argDep
}

// goSummary is what Scan keeps of one Go file between passes.
type goSummary struct {
	defs  map[goFnKey]fnKey
	param map[fnKey][]string
	calls []goCall
}

// summarizeGo records a file's functions and its calls that could target
// a same-package function, a scanned module's package, or the caller's
// receiver type.
func summarizeGo(path string, f *ast.File, fset *token.FileSet) goSummary {
	s := goSummary{defs: map[goFnKey]fnKey{}, param: map[fnKey][]string{}}
	dir := filepath.Dir(path)
	imports := map[string]string{}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		imports[alias] = goImportPrefix + p
	}

	summarizeBody := func(body *ast.BlockStmt, caller fnKey, params []string, recvType, recvName string) {
		var base [2]map[string]bool
		for mode, env := range []bool{false, true} {
			envTaintSources = env
			base[mode] = goTaintEnvWithSeed(body, nil)
		}
		envTaintSources = false
		penv := map[string]map[string]bool{}
		for _, p := range params {
			if p != "" && p != "_" {
				penv[p] = goTaintEnvWithSeed(body, map[string]bool{p: true})
			}
		}
		envTaintSources = true

		inspectWithinFunc(body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			var target goFnKey
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				target = goFnKey{dir, "", fn.Name}
			case *ast.SelectorExpr:
				x, ok := fn.X.(*ast.Ident)
				switch {
				case !ok:
					return true
				case imports[x.Name] != "":
					target = goFnKey{imports[x.Name], "", fn.Sel.Name}
				case recvName != "" && x.Name == recvName:
					target = goFnKey{dir, recvType, fn.Sel.Name}
				default:
					return true
				}
			default:
				return true
			}
			c := goCall{caller: caller, target: target}
			for _, arg := range call.Args {
				var d argDep
				for mode, env := range []bool{false, true} {
					envTaintSources = env
					d.base[mode] = goExprTainted(arg, base[mode])
				}
				envTaintSources = false
				for p, e := range penv {
					if goExprTainted(arg, e) {
						d.params = append(d.params, p)
					}
				}
				envTaintSources = true
				c.args = append(c.args, d)
			}
			s.calls = append(s.calls, c)
			return true
		})
	}

	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		typ, recvName := goRecvType(fn)
		key := goBodyKey(path, fset, fn.Body)
		params := goParamNames(fn.Type.Params)
		if fn.Recv == nil || typ != "" {
			s.defs[goFnKey{dir, typ, fn.Name.Name}] = key
			s.param[key] = params
		}
		summarizeBody(fn.Body, key, params, typ, recvName)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				summarizeBody(lit.Body, fnKey{}, nil, typ, recvName)
			}
			return true
		})
	}
	return s
}

// goEdges resolves Go call sites into edges.
func goEdges(sums []goSummary, params map[fnKey][]string, mods goModules) []callEdge {
	reg := map[goFnKey]fnKey{}
	for _, s := range sums {
		for k, v := range s.defs {
			reg[k] = v
		}
		for k, v := range s.param {
			params[k] = v
		}
	}
	var edges []callEdge
	for _, s := range sums {
		for _, c := range s.calls {
			if p, ok := strings.CutPrefix(c.target.dir, goImportPrefix); ok {
				dir, ok := mods.dirFor(p)
				if !ok {
					continue
				}
				c.target.dir = dir
			}
			if callee, ok := reg[c.target]; ok {
				edges = append(edges, callEdge{caller: c.caller, callee: callee, args: c.args})
			}
		}
	}
	return edges
}

// goSeedsForFile maps a fresh parse's function bodies to their seeds.
func goSeedsForFile(path string, f *ast.File, fset *token.FileSet, seed map[fnKey]map[string]bool) map[*ast.BlockStmt]map[string]bool {
	out := map[*ast.BlockStmt]map[string]bool{}
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			if s := seed[goBodyKey(path, fset, fn.Body)]; s != nil {
				out[fn.Body] = s
			}
		}
	}
	return out
}
