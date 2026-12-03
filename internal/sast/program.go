package sast

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

// Cross-file interprocedural taint. Scan summarizes every file first (its
// functions, and for each call site which arguments are request-tainted on
// their own or through which of the caller's parameters), dropping the parse
// tree. One project-wide pass over those summaries then seeds callee
// parameters with the argument positions some call site passes request data
// to, and the rules run afterwards on a fresh parse of each file.
//
// Calls are resolved by name, not type:
//
//   - Go: a function in the same package, pkg.F for a package of a scanned
//     module, or a method on the caller's own receiver (goprogram.go);
//   - other languages: a function in the same file; a bare call to a
//     module-level function whose name is unique in the project; recv.f(...)
//     where recv is self/this/$this (same file), or names the file or class
//     defining f (utils.save, Util::save, userService.find -> UserService).
//
// Test files are left out of the graph: test code has no attacker. The pass
// runs to a fixpoint capped at seedRounds; the seed only grows.
const seedRounds = 8

// fnKey identifies a function body across parses: file and byte offset.
type fnKey struct {
	path string
	off  int
}

// argDep says when one call argument is tainted: on its own (per env mode,
// see runEnvSplit), or when any of the listed caller parameters is.
type argDep struct {
	base   [2]bool
	params []string
	calls  [][2]uint32 // spans of calls inside the argument
}

// callEdge is a resolved call from one function body to another.
type callEdge struct {
	path   string // the calling file
	caller fnKey
	callee fnKey
	offset int // leading callee parameters the call doesn't pass (self/cls)
	args   []argDep
}

// programSeeds runs the fixpoint and returns, per env mode, the tainted
// parameter names of each function.
func programSeeds(params map[fnKey][]string, edges []callEdge, returns callReturns) [2]map[fnKey]map[string]bool {
	var out [2]map[fnKey]map[string]bool
	for mode := range out {
		seed := map[fnKey]map[string]bool{}
		for round := 0; round < seedRounds; round++ {
			changed := false
			for _, e := range edges {
				cp := params[e.callee]
				for i, a := range e.args {
					pi := i + e.offset
					if pi >= len(cp) || cp[pi] == "" || seed[e.callee][cp[pi]] {
						continue
					}
					tainted := a.base[mode] || returns.any(mode, e.path, a.calls)
					for _, p := range a.params {
						if seed[e.caller][p] {
							tainted = true
							break
						}
					}
					if !tainted {
						continue
					}
					if seed[e.callee] == nil {
						seed[e.callee] = map[string]bool{}
					}
					seed[e.callee][cp[pi]] = true
					changed = true
				}
			}
			if !changed {
				break
			}
		}
		out[mode] = seed
	}
	return out
}

// tsLangSpec is what the cross-file pass needs from one language family.
type tsLangSpec struct {
	boundary    map[string]bool
	defs        func(lang *gts.Language) []*gts.Query // captures @fname @def @body
	calls       func(lang *gts.Language) []*gts.Query // captures @fn @args, optional @recv
	paramName   func(*gts.Node, *gts.Language, []byte) string
	assignInfo  func(*gts.Node, *gts.Language, []byte) (string, *gts.Node, bool)
	exprTainted func(*gts.Node, *gts.Language, []byte, map[string]bool) bool
	selfRecv    map[string]bool
	dropSelf    bool // Python methods take self/cls as their first parameter
}

var (
	pyQualCallQuery    = mustPyQuery(`(call function: (attribute object: (identifier) @recv attribute: (identifier) @fn) arguments: (argument_list) @args) @call`)
	jsQualCallQuery    = mustTriQuery(`(call_expression function: (member_expression object: (identifier) @recv property: (property_identifier) @fn) arguments: (arguments) @args) @call`)
	jsThisCallQuery    = mustTriQuery(`(call_expression function: (member_expression object: (this) @recv property: (property_identifier) @fn) arguments: (arguments) @args) @call`)
	jsMethodDefQuery   = mustTriQuery(`(method_definition name: (property_identifier) @fname body: (statement_block) @body) @def`)
	jsArrowDefQuery    = mustTriQuery(`(variable_declarator name: (identifier) @fname value: (arrow_function body: (_) @body) @def)`)
	jsFuncExprDefQuery = mustTriQuery(`(variable_declarator name: (identifier) @fname value: (function_expression body: (statement_block) @body) @def)`)
	jsPairDefQuery     = mustTriQuery(`(pair key: (property_identifier) @fname value: [(function_expression body: (statement_block) @body) (arrow_function body: (_) @body)] @def)`)
	phpMethodDefQuery  = mustPHPQuery(`(method_declaration name: (name) @fname body: (compound_statement) @body) @def`)
	phpStaticCallQuery = mustPHPQuery(`(scoped_call_expression scope: (name) @recv name: (name) @fn arguments: (arguments) @args) @call`)
	phpMemberCallQuery = mustPHPQuery(`(member_call_expression object: (variable_name) @recv name: (name) @fn arguments: (arguments) @args) @call`)
	rubySingletonQuery = mustRubyQuery(`(singleton_method name: (identifier) @fname body: (body_statement) @body) @def`)
)

func fixedQueries(qs ...*gts.Query) func(*gts.Language) []*gts.Query {
	return func(*gts.Language) []*gts.Query { return qs }
}

var (
	pySpec = tsLangSpec{
		boundary: pyFuncBoundary, defs: fixedQueries(funcDefQuery), calls: fixedQueries(pyFreeCallQuery, pyQualCallQuery),
		paramName: identifierParamName, assignInfo: pyAssignInfo, exprTainted: pyExprTainted,
		selfRecv: map[string]bool{"self": true, "cls": true}, dropSelf: true,
	}
	phpSpec = tsLangSpec{
		boundary: phpFuncBoundary, defs: fixedQueries(phpFuncDefQuery, phpMethodDefQuery),
		calls:     fixedQueries(phpFreeCallQuery, phpStaticCallQuery, phpMemberCallQuery),
		paramName: phpParamName, assignInfo: phpAssignInfo, exprTainted: phpExprTainted,
		selfRecv: map[string]bool{"$this": true, "self": true, "static": true},
	}
	rubySpec = tsLangSpec{
		boundary: rubyFuncBoundary, defs: fixedQueries(rubyMethodDefQuery, rubySingletonQuery), calls: fixedQueries(rubyFreeCallQuery),
		paramName: identifierParamName, assignInfo: rubyAssignInfo, exprTainted: rubyExprTainted,
		selfRecv: map[string]bool{"self": true},
	}
	javaSpec = tsLangSpec{
		boundary: javaFuncBoundary, defs: fixedQueries(javaMethodDefQuery), calls: fixedQueries(javaFreeCallQuery),
		paramName: identifierParamName, assignInfo: javaAssignInfo, exprTainted: javaExprTainted,
		selfRecv: map[string]bool{"this": true},
	}
	jsSpec = tsLangSpec{
		boundary: jsFuncBoundary,
		defs: func(l *gts.Language) []*gts.Query {
			return []*gts.Query{jsFuncDeclQuery.forLang(l), jsMethodDefQuery.forLang(l), jsArrowDefQuery.forLang(l), jsFuncExprDefQuery.forLang(l), jsPairDefQuery.forLang(l)}
		},
		calls: func(l *gts.Language) []*gts.Query {
			return []*gts.Query{jsFreeCallQuery.forLang(l), jsQualCallQuery.forLang(l), jsThisCallQuery.forLang(l)}
		},
		paramName: identifierParamName, assignInfo: jsAssignInfo, exprTainted: jsExprTainted,
		selfRecv: map[string]bool{"this": true, "self": true, "that": true, "_this": true},
	}
)

// tsFnDef is one function or method definition in a tree-sitter file.
type tsFnDef struct {
	key    fnKey
	name   string
	params []string
	file   string // normalized file stem
	class  string // normalized enclosing class/module name

	ret      [2]bool     // returns tainted data of its own, per env mode
	retCalls [][2]uint32 // spans of calls whose result it returns
}

// tsCall is one call site, before resolution.
type tsCall struct {
	path   string
	span   [2]uint32
	caller fnKey // zero if the call isn't inside a defined function
	callee string
	recv   string // "" for a free call
	args   []argDep
}

// tsSummary is what Scan keeps of one tree-sitter file between passes.
type tsSummary struct {
	defs  []tsFnDef
	calls []tsCall
}

// normName folds a file stem or identifier for loose matching:
// user_service, user-service, UserService and userService all match.
func normName(s string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "", "$", "").Replace(strings.ToLower(s))
}

func fileStem(path string) string {
	base := path
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	if i := strings.Index(base, "."); i > 0 {
		base = base[:i]
	}
	return normName(base)
}

// enclosingClassName returns the name of the nearest class/module around n.
func enclosingClassName(n *gts.Node, lang *gts.Language, src []byte) string {
	for p := n.Parent(); p != nil; p = p.Parent() {
		t := p.Type(lang)
		if strings.Contains(t, "class") && !strings.HasSuffix(t, "body") || t == "module" || t == "record_declaration" || t == "enum_declaration" {
			if name := p.ChildByFieldName("name", lang); name != nil {
				return normName(name.Text(src))
			}
		}
	}
	return ""
}

// tsDefBodies maps each defined function's body offset to its node.
func tsDefBodies(root *gts.Node, lang *gts.Language, src []byte, spec *tsLangSpec, visit func(name string, def, body *gts.Node)) {
	for _, q := range spec.defs(lang) {
		for _, m := range q.ExecuteNode(root, lang, src) {
			var fname, def, body *gts.Node
			for _, c := range m.Captures {
				switch c.Name {
				case "fname":
					fname = c.Node
				case "def":
					def = c.Node
				case "body":
					body = c.Node
				}
			}
			if fname != nil && def != nil && body != nil {
				visit(fname.Text(src), def, body)
			}
		}
	}
}

// summarizeTS records a file's definitions and call sites.
func summarizeTS(path string, root *gts.Node, lang *gts.Language, src []byte, spec *tsLangSpec) tsSummary {
	tsCurrentRoot, jsRemoteOn = root, true
	defer func() { tsCurrentRoot, jsRemoteOn = nil, false }()
	var s tsSummary
	defParams := map[int][]string{}
	bodies := map[int]*gts.Node{}
	tsDefBodies(root, lang, src, spec, func(name string, def, body *gts.Node) {
		k := fnKey{path, int(body.StartByte())}
		params := tsParamNames(def, lang, src, spec.paramName)
		defParams[k.off] = params
		bodies[k.off] = body
		s.defs = append(s.defs, tsFnDef{key: k, name: name, params: params, file: fileStem(path), class: enclosingClassName(def, lang, src)})
	})

	type bodyEnvs struct {
		base   [2]map[string]bool
		params map[string]map[string]bool
	}
	cache := map[*gts.Node]*bodyEnvs{}
	envsFor := func(body *gts.Node) *bodyEnvs {
		if e, ok := cache[body]; ok {
			return e
		}
		e := &bodyEnvs{params: map[string]map[string]bool{}}
		for mode, env := range []bool{false, true} {
			envTaintSources = env
			e.base[mode] = tsTaintEnvWithSeed(body, lang, src, spec.boundary, spec.assignInfo, spec.exprTainted, nil)
		}
		envTaintSources = false
		for _, p := range defParams[int(body.StartByte())] {
			if p != "" {
				e.params[p] = tsTaintEnvWithSeed(body, lang, src, spec.boundary, spec.assignInfo, spec.exprTainted, map[string]bool{p: true})
			}
		}
		envTaintSources = true
		cache[body] = e
		return e
	}

	for _, q := range spec.calls(lang) {
		for _, m := range q.ExecuteNode(root, lang, src) {
			var fn, args, recv, call *gts.Node
			for _, c := range m.Captures {
				switch c.Name {
				case "fn":
					fn = c.Node
				case "args":
					args = c.Node
				case "recv":
					recv = c.Node
				case "call":
					call = c.Node
				}
			}
			if fn == nil || args == nil {
				continue
			}
			if call == nil {
				call = args
			}
			c := tsCall{path: path, span: [2]uint32{call.StartByte(), call.EndByte()}, callee: fn.Text(src)}
			if recv != nil {
				c.recv = recv.Text(src)
			}
			body := tsEnclosingBody(call, lang, spec.boundary)
			var e *bodyEnvs
			if body != nil {
				e = envsFor(body)
				if _, ok := defParams[int(body.StartByte())]; ok {
					c.caller = fnKey{path, int(body.StartByte())}
				}
			}
			for i := 0; ; i++ {
				arg := tsArgAt(args, lang, i)
				if arg == nil {
					break
				}
				d := argDep{calls: tsCallSpans(arg, lang)}
				for mode, env := range []bool{false, true} {
					envTaintSources = env
					var base map[string]bool
					if e != nil {
						base = e.base[mode]
					}
					d.base[mode] = spec.exprTainted(arg, lang, src, base)
				}
				envTaintSources = false
				if e != nil {
					for p, penv := range e.params {
						if spec.exprTainted(arg, lang, src, penv) {
							d.params = append(d.params, p)
						}
					}
				}
				envTaintSources = true
				c.args = append(c.args, d)
			}
			s.calls = append(s.calls, c)
		}
	}
	for i := range s.defs {
		body := bodies[s.defs[i].key.off]
		e := envsFor(body)
		for _, r := range tsReturnExprs(body, lang, spec.boundary) {
			for mode, env := range []bool{false, true} {
				envTaintSources = env
				if spec.exprTainted(r, lang, src, e.base[mode]) {
					s.defs[i].ret[mode] = true
				}
			}
			envTaintSources = true
			s.defs[i].retCalls = append(s.defs[i].retCalls, tsCallSpans(r, lang)...)
		}
	}
	return s
}

// tsCallTypes are the call node types across the tree-sitter grammars.
var tsCallTypes = map[string]bool{
	"call_expression": true, "call": true, "function_call_expression": true, "member_call_expression": true,
	"scoped_call_expression": true, "nullsafe_member_call_expression": true, "method_invocation": true,
}

// tsCallSpans lists the spans of the calls in n.
func tsCallSpans(n *gts.Node, lang *gts.Language) [][2]uint32 {
	var out [][2]uint32
	var walk func(*gts.Node)
	walk = func(c *gts.Node) {
		if tsCallTypes[c.Type(lang)] {
			out = append(out, [2]uint32{c.StartByte(), c.EndByte()})
		}
		for _, ch := range c.Children() {
			walk(ch)
		}
	}
	walk(n)
	return out
}

// tsReturnExprs lists the values a function body returns: each return
// statement's expression, or an arrow function's expression body.
func tsReturnExprs(body *gts.Node, lang *gts.Language, boundary map[string]bool) []*gts.Node {
	switch body.Type(lang) {
	case "statement_block", "block", "compound_statement", "body_statement", "constructor_body":
	default:
		return []*gts.Node{body}
	}
	var out []*gts.Node
	tsWalkWithinScope(body, lang, boundary, func(n *gts.Node) {
		switch n.Type(lang) {
		case "return_statement", "return":
			if n.NamedChildCount() > 0 {
				out = append(out, n.NamedChild(0))
			}
		}
	})
	return out
}

// callSite is one call in one file.
type callSite struct {
	path string
	span [2]uint32
}

// callReturns knows, per env mode, which call sites return tainted data.
type callReturns struct {
	targets map[callSite]fnKey
	ret     [2]map[fnKey]bool
}

func (r callReturns) site(mode int, s callSite) bool {
	k, ok := r.targets[s]
	return ok && r.ret[mode][k]
}

func (r callReturns) any(mode int, path string, spans [][2]uint32) bool {
	for _, sp := range spans {
		if r.site(mode, callSite{path, sp}) {
			return true
		}
	}
	return false
}

// returnFixpoint decides which functions return tainted data: directly, or
// by returning the result of a call to one that does.
func returnFixpoint(defs []tsFnDef, targets map[callSite]fnKey) callReturns {
	r := callReturns{targets: targets}
	for mode := range r.ret {
		ret := map[fnKey]bool{}
		for _, d := range defs {
			if d.ret[mode] {
				ret[d.key] = true
			}
		}
		r.ret[mode] = ret
		for round := 0; round < seedRounds; round++ {
			changed := false
			for _, d := range defs {
				if !ret[d.key] && r.any(mode, d.key.path, d.retCalls) {
					ret[d.key] = true
					changed = true
				}
			}
			if !changed {
				break
			}
		}
	}
	return r
}

// tsEdges resolves the call sites of one language family into edges.
func tsEdges(sums []tsSummary, spec *tsLangSpec, params map[fnKey][]string, targets map[callSite]fnKey, defs *[]tsFnDef) []callEdge {
	reg := map[string][]tsFnDef{}
	for _, s := range sums {
		for _, d := range s.defs {
			reg[d.name] = append(reg[d.name], d)
			params[d.key] = d.params
			*defs = append(*defs, d)
		}
	}
	var edges []callEdge
	for _, s := range sums {
		for _, c := range s.calls {
			if d, off, ok := resolveTSCall(c, reg[c.callee], spec); ok {
				edges = append(edges, callEdge{path: c.path, caller: c.caller, callee: d.key, offset: off, args: c.args})
				targets[callSite{c.path, c.span}] = d.key
			}
		}
	}
	return edges
}

// resolveTSCall picks the definition a call site targets, and how many
// leading parameters (self/cls) the call doesn't pass.
func resolveTSCall(c tsCall, cands []tsFnDef, spec *tsLangSpec) (tsFnDef, int, bool) {
	if len(cands) == 0 {
		return tsFnDef{}, 0, false
	}
	pick := func(match func(tsFnDef) bool) (tsFnDef, bool) {
		var found tsFnDef
		n := 0
		for _, d := range cands {
			if match(d) {
				found = d
				n++
			}
		}
		return found, n == 1
	}
	takesSelf := func(d tsFnDef) bool {
		return spec.dropSelf && len(d.params) > 0 && spec.selfRecv[d.params[0]]
	}
	offset := func(d tsFnDef) int {
		if c.recv != "" && takesSelf(d) {
			return 1
		}
		return 0
	}

	if c.recv == "" || spec.selfRecv[c.recv] {
		if d, ok := pick(func(d tsFnDef) bool {
			return d.key.path == c.path && (c.recv != "" || !takesSelf(d))
		}); ok {
			return d, offset(d), true
		}
		if c.recv != "" {
			return tsFnDef{}, 0, false
		}
		// Another file: only a module-level function can be called bare,
		// and only if no method elsewhere shares its name.
		for _, d := range cands {
			if d.key.path != c.path && d.class != "" {
				return tsFnDef{}, 0, false
			}
		}
		if d, ok := pick(func(d tsFnDef) bool { return d.key.path != c.path }); ok {
			return d, 0, true
		}
		return tsFnDef{}, 0, false
	}
	r := normName(c.recv)
	if d, ok := pick(func(d tsFnDef) bool { return d.key.path != c.path && (d.file == r || d.class == r) }); ok {
		return d, offset(d), true
	}
	return tsFnDef{}, 0, false
}

// tsSeedsForFile maps a fresh parse's function bodies to their seeds.
func tsSeedsForFile(path string, root *gts.Node, lang *gts.Language, src []byte, spec *tsLangSpec, seed map[fnKey]map[string]bool) map[uint32]map[string]bool {
	out := map[uint32]map[string]bool{}
	tsDefBodies(root, lang, src, spec, func(_ string, _, body *gts.Node) {
		if s := seed[fnKey{path, int(body.StartByte())}]; s != nil {
			out[body.StartByte()] = s
		}
	})
	return out
}
