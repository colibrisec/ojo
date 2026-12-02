package sast

import gts "github.com/odvcencio/gotreesitter"

// tsCurrentParamSeed holds the project-wide interprocedural parameter taint
// seeds (program.go), keyed by function body node, consulted transparently
// by tsTaintEnv. Shared across all five tree-sitter-backed
// languages: each language's own parse produces distinct node pointers,
// and only one file is scanned at a time.
//
// ponytail: package-level global, relies on Scan running files
// sequentially, not concurrently — would need a per-goroutine/per-call
// context instead if file scanning is ever parallelized.
//
// Keyed by the body's start byte, not its node: walking up from a nested
// node can return a different *Node for the same body.
var tsCurrentParamSeed = map[uint32]map[string]bool{}

// identifierParamName handles Python/JS/Ruby/Java's parameter shapes: a
// plain identifier, or a wrapper (default/optional/splat/rest/typed
// parameter) with the identifier as a named child — verified against a
// real parse tree for every one of those wrapper shapes before writing
// this, not assumed from the simple case alone.
func identifierParamName(p *gts.Node, lang *gts.Language, src []byte) string {
	if p.Type(lang) == "identifier" {
		return string(p.Text(src))
	}
	for _, c := range p.Children() {
		if c.Type(lang) == "identifier" {
			return string(c.Text(src))
		}
	}
	return ""
}

// phpParamName handles PHP's simple_parameter/variadic_parameter shape: a
// variable_name child whose own .Text() already includes the "$" sigil —
// the same key phpAssignInfo/phpExprTainted already use for a plain
// variable, verified against a real parse tree before writing this.
func phpParamName(p *gts.Node, lang *gts.Language, src []byte) string {
	for _, c := range p.Children() {
		if c.Type(lang) == "variable_name" {
			return string(c.Text(src))
		}
	}
	return ""
}

// tsParamNames extracts positional parameter names off a function/method
// definition node's "parameters" field (the same field name every
// tree-sitter grammar here uses, per internal/quality/treesitter.go's own
// verification of the same fact) via the language-specific paramName.
func tsParamNames(def *gts.Node, lang *gts.Language, src []byte, paramName func(*gts.Node, *gts.Language, []byte) string) []string {
	params := def.ChildByFieldName("parameters", lang)
	if params == nil {
		return nil
	}
	var names []string
	for _, p := range params.Children() {
		if !p.IsNamed() {
			continue
		}
		names = append(names, paramName(p, lang, src))
	}
	return names
}

// tsArgAt returns call.args's i-th positional argument expression, or nil
// if there aren't that many — unwrapping PHP's "argument" wrapper node
// (arguments (argument (expr))) the same way phpExprTainted's own call-case
// already does, since PHP is the one language here whose argument list
// doesn't expose the bare expression as the direct named child.
func tsArgAt(args *gts.Node, lang *gts.Language, i int) *gts.Node {
	if i < 0 || i >= args.NamedChildCount() {
		return nil
	}
	a := args.NamedChild(i)
	if a.Type(lang) == "argument" && a.NamedChildCount() > 0 {
		return a.NamedChild(0)
	}
	return a
}

// tsCurrentReturnSites holds the spans of the calls in the file being
// scanned whose callee returns tainted data (program.go).
var tsCurrentReturnSites map[[2]uint32]bool

// tsCallReturnsTaint reports whether n is a call to a function that returns
// tainted data.
func tsCallReturnsTaint(n *gts.Node, lang *gts.Language) bool {
	return len(tsCurrentReturnSites) > 0 && tsCallTypes[n.Type(lang)] && tsCurrentReturnSites[[2]uint32{n.StartByte(), n.EndByte()}]
}
