package sast

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

// Shared scaffolding for intraprocedural taint tracking across the
// tree-sitter-backed languages (Python, JS/TS/TSX, PHP, Ruby, Java) — the
// same idea as taint.go's Go-specific version, generalized over a node
// tree instead of go/ast. Verified directly (not assumed, per this
// project's usual rule) that every function/method/lambda/closure node
// across all five grammars exposes its body via a field literally named
// "body", including single-expression arrow/lambda bodies that aren't a
// block at all — so tsEnclosingBody below needs no per-node-type special
// casing.
//
// ponytail ceiling: same as Go's — a linear pass over the function body in
// tree order, not a real CFG (branch-insensitive), and taint doesn't cross
// a function call (a value passed to a helper and returned tainted isn't
// tracked). Each language supplies its own node-shape predicates
// (boundary type set, assignInfo, exprTainted) below in its own file.

// tsWalkWithinScope calls visit on every descendant of n, skipping
// subtrees rooted at a node whose type is in boundary — those get their
// own separate taint scope from their own top-level tsEnclosingBody/
// tsTaintEnv call, so a closure's locals don't leak into the enclosing
// function's env or vice versa.
func tsWalkWithinScope(n *gts.Node, lang *gts.Language, boundary map[string]bool, visit func(*gts.Node)) {
	for _, c := range n.Children() {
		if boundary[c.Type(lang)] {
			continue
		}
		visit(c)
		tsWalkWithinScope(c, lang, boundary, visit)
	}
}

// tsEnclosingBody walks n's ancestors for the nearest node whose type is
// in boundary, and returns its "body" field — nil if n isn't inside one of
// those, or that one has no body (e.g. an abstract/interface method).
func tsEnclosingBody(n *gts.Node, lang *gts.Language, boundary map[string]bool) *gts.Node {
	if body := tsWalkToBody(n, lang, boundary); body != nil {
		return body
	}
	// A node captured through a query wildcard can sit under a supertype
	// wrapper whose parent link is missing, so the walk up stops short.
	// Find the innermost body containing it from the root down instead.
	if tsCurrentRoot == nil {
		return nil
	}
	start, end := n.StartByte(), n.EndByte()
	var body *gts.Node
	for node := tsCurrentRoot; node != nil; {
		if boundary[node.Type(lang)] {
			if b := node.ChildByFieldName("body", lang); b != nil && b.StartByte() <= start && end <= b.EndByte() {
				body = b
			}
		}
		var next *gts.Node
		for i := 0; i < node.ChildCount(); i++ {
			c := node.Child(i)
			if c != nil && c.StartByte() <= start && end <= c.EndByte() && (c.StartByte() != start || c.EndByte() != end || c.Type(lang) != n.Type(lang)) {
				next = c
				break
			}
		}
		node = next
	}
	if body == nil {
		return tsCurrentRoot // top-level code: the file is the scope
	}
	return body
}

// tsCurrentRoot is the root of the file being scanned, for tsEnclosingBody.
var tsCurrentRoot *gts.Node

func tsWalkToBody(n *gts.Node, lang *gts.Language, boundary map[string]bool) *gts.Node {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if boundary[p.Type(lang)] {
			return p.ChildByFieldName("body", lang)
		}
	}
	return nil
}

// tsTaintEnv builds the set of local variable names assigned (directly, or
// transitively through a chain of assignments) from tainted input
// somewhere in body. assignInfo pulls (name, rhsExpr, ok) out of an
// assignment-shaped node; exprTainted decides whether a given expression
// evaluates from tainted input given the taint state built so far.
//
// Transparently seeded from tsCurrentParamSeed (see interproc.go) so every
// existing call site — and every sink rule that goes through it — sees a
// same-file interprocedurally-tainted parameter without any change of its
// own: the seed is folded into env before the usual intraprocedural pass
// runs, so a sink using that parameter directly behaves exactly as if the
// parameter had been r/req-rooted to begin with.
func tsTaintEnv(
	body *gts.Node,
	lang *gts.Language,
	src []byte,
	boundary map[string]bool,
	assignInfo func(n *gts.Node, lang *gts.Language, src []byte) (name string, rhs *gts.Node, ok bool),
	exprTainted func(n *gts.Node, lang *gts.Language, src []byte, env map[string]bool) bool,
) map[string]bool {
	return tsTaintEnvWithSeed(body, lang, src, boundary, assignInfo, exprTainted, bodySeed(body))
}

// tsTaintEnvWithSeed is tsTaintEnv's actual implementation, taking an
// explicit initial taint set instead of consulting the package-level
// tsCurrentParamSeed — used by tsComputeParamSeed itself (interproc.go),
// which needs to build each round's per-function env from its own
// in-progress seed map, not the previous file's leftover global state.
func tsTaintEnvWithSeed(
	body *gts.Node,
	lang *gts.Language,
	src []byte,
	boundary map[string]bool,
	assignInfo func(n *gts.Node, lang *gts.Language, src []byte) (name string, rhs *gts.Node, ok bool),
	exprTainted func(n *gts.Node, lang *gts.Language, src []byte, env map[string]bool) bool,
	seed map[string]bool,
) map[string]bool {
	env := map[string]bool{}
	for name := range seed {
		env[name] = true
	}
	if body == nil {
		return env
	}
	for range 2 { // second pass: a var tainted via another var assigned later in source order
		tsWalkWithinScope(body, lang, boundary, func(n *gts.Node) {
			name, rhs, ok := assignInfo(n, lang, src)
			if !ok {
				if name, rhs := tsAugmented(n, lang, src); rhs != nil && exprTainted(rhs, lang, src, env) {
					env[name] = true
					return
				}
				names, prhs := tsDestructure(n, lang, src)
				if prhs != nil && exprTainted(prhs, lang, src, env) {
					for _, nm := range names {
						env[nm] = true
					}
				}
				return
			}
			if exprTainted(rhs, lang, src, env) {
				env[name] = true
			}
		})
	}
	return env
}

// tsSkipComments returns n, or the first named sibling after it that isn't a
// comment; nil if there is none. A comment after a return is not dead code.
func tsSkipComments(n *gts.Node, lang *gts.Language) *gts.Node {
	for ; n != nil; n = n.NextSibling() {
		if n.IsNamed() && !strings.Contains(n.Type(lang), "comment") {
			return n
		}
	}
	return nil
}

func bodySeed(body *gts.Node) map[string]bool {
	if body == nil {
		return nil
	}
	return tsCurrentParamSeed[body.StartByte()]
}

// tsPatternTypes are destructuring targets: JS object and array patterns,
// Python tuple and list targets, PHP list() and [...] targets.
var tsPatternTypes = map[string]bool{
	"object_pattern": true, "array_pattern": true, "pattern_list": true, "tuple_pattern": true,
	"list_pattern": true, "list_literal": true, "array_creation_expression": true,
}

// tsDestructure returns the names a destructuring assignment binds and its
// right-hand side: const { q } = req.query, a, b = request.args, [$a] = $_GET.
func tsDestructure(n *gts.Node, lang *gts.Language, src []byte) ([]string, *gts.Node) {
	var target, rhs *gts.Node
	switch n.Type(lang) {
	case "variable_declarator":
		target, rhs = n.ChildByFieldName("name", lang), n.ChildByFieldName("value", lang)
	case "assignment_expression", "assignment":
		target, rhs = n.ChildByFieldName("left", lang), n.ChildByFieldName("right", lang)
	}
	if target == nil || rhs == nil || !tsPatternTypes[target.Type(lang)] {
		return nil, nil
	}
	var names []string
	var walk func(*gts.Node)
	walk = func(c *gts.Node) {
		switch c.Type(lang) {
		case "identifier", "shorthand_property_identifier_pattern", "variable_name":
			names = append(names, string(c.Text(src)))
			return
		case "pair_pattern":
			if v := c.ChildByFieldName("value", lang); v != nil {
				walk(v)
			}
			return
		case "assignment_pattern", "object_assignment_pattern":
			if l := c.ChildByFieldName("left", lang); l != nil {
				walk(l)
			}
			return
		}
		for _, ch := range c.Children() {
			walk(ch)
		}
	}
	walk(target)
	return names, rhs
}

// tsEnclosingFunc returns the innermost function node around n (a boundary
// type) and the node that holds it: the call it's passed to, or the
// assignment it's the value of. It walks down from the file's root, since
// a captured node's parent links can stop short.
func tsEnclosingFunc(n *gts.Node, lang *gts.Language, boundary map[string]bool) (fn, holder *gts.Node) {
	path := tsAncestors(n)
	for i := len(path) - 1; i >= 0; i-- {
		if boundary[path[i].Type(lang)] {
			for j := i - 1; j >= 0; j-- {
				switch path[j].Type(lang) {
				case "call_expression", "assignment_expression", "variable_declarator":
					return path[i], path[j]
				case "arguments", "parenthesized_expression":
					continue
				}
				return path[i], nil
			}
			return path[i], nil
		}
	}
	return nil, nil
}

// tsAncestors returns the nodes enclosing n, outermost first. It walks
// down from the file's root, since a captured node's parent links can
// stop short.
func tsAncestors(n *gts.Node) []*gts.Node {
	if tsCurrentRoot == nil {
		return nil
	}
	start, end := n.StartByte(), n.EndByte()
	var path []*gts.Node
	for node := tsCurrentRoot; node != nil; {
		path = append(path, node)
		var next *gts.Node
		for i := 0; i < node.ChildCount(); i++ {
			c := node.Child(i)
			if c != nil && c.StartByte() <= start && end <= c.EndByte() && (c.StartByte() != start || c.EndByte() != end) {
				next = c
				break
			}
		}
		node = next
	}
	return path
}

// tsAugmented returns the variable and right-hand side of a compound
// assignment ($html .= $x, s += x): tainted input appended taints it.
func tsAugmented(n *gts.Node, lang *gts.Language, src []byte) (string, *gts.Node) {
	switch n.Type(lang) {
	case "augmented_assignment_expression", "augmented_assignment", "operator_assignment":
	default:
		return "", nil
	}
	left, right := n.ChildByFieldName("left", lang), n.ChildByFieldName("right", lang)
	if left == nil || right == nil {
		return "", nil
	}
	switch left.Type(lang) {
	case "identifier", "variable_name":
		return string(left.Text(src)), right
	}
	return "", nil
}
