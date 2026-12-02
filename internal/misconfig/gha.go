package misconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/colibrisec/ojo/internal/model"
)

// isGitHubActionsFile reports whether path is a workflow (GitHub's, or
// Forgejo's and Gitea's, which use the same syntax) or a composite action's
// action.yml.
func isGitHubActionsFile(path string) bool {
	slash := filepath.ToSlash(path)
	base := filepath.Base(slash)
	if base == "action.yml" || base == "action.yaml" {
		return true
	}
	if !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".yaml") {
		return false
	}
	for _, dir := range []string{".github/workflows/", ".forgejo/workflows/", ".gitea/workflows/"} {
		if strings.HasPrefix(slash, dir) || strings.Contains(slash, "/"+dir) {
			return true
		}
	}
	return false
}

var (
	ghaExprRe = regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)
	shaRe     = regexp.MustCompile(`^[0-9a-f]{40}$`)

	// Context values anyone who can open an issue, pull request or comment
	// controls.
	ghaUntrustedRe = regexp.MustCompile(`github\.event\.(?:` +
		`(?:issue|pull_request|discussion)\.(?:title|body)` +
		`|(?:comment|review|review_comment)\.body` +
		`|pull_request\.head\.(?:ref|label|repo\.default_branch)` +
		`|pages\b[^ ]*\.page_name` +
		`|(?:commits\b[^ ]*|head_commit)\.(?:message|author\.(?:email|name))` +
		`|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name)))` +
		`)|github\.head_ref`)
	ghaInputRe = regexp.MustCompile(`(?:^|[^.\w])(?:github\.event\.)?inputs\.`)
)

type ghaScan struct {
	path   string
	issues []model.Issue
}

func (s *ghaScan) add(rule, severity string, line int, title, msg string) {
	s.issues = append(s.issues, newIssue(rule, severity, s.path, line, title, msg))
}

func mapValue(n *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i], n.Content[i+1]
		}
	}
	return nil, nil
}

func get(n *yaml.Node, key string) *yaml.Node {
	_, v := mapValue(n, key)
	return v
}

func scanGitHubActions(path string) ([]model.Issue, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	root := doc.Content[0]
	s := &ghaScan{path: path}
	base := filepath.Base(path)
	if base == "action.yml" || base == "action.yaml" {
		runs := get(root, "runs")
		if u := get(runs, "using"); u == nil || u.Value != "composite" {
			return nil, nil
		}
		s.steps(get(runs, "steps"), nil)
		return s.issues, nil
	}
	jobs := get(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, nil
	}
	triggers := ghaTriggers(get(root, "on"))
	s.permissions(get(root, "permissions"))
	s.workflowEnv(get(root, "env"))
	var unset []string
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		job := jobs.Content[i+1]
		if p := get(job, "permissions"); p != nil {
			s.permissions(p)
		} else if get(job, "uses") == nil {
			unset = append(unset, jobs.Content[i].Value)
		}
		if u := get(job, "uses"); u != nil {
			s.uses(u)
		}
		s.steps(get(job, "steps"), triggers)
	}
	if jobsKey, _ := mapValue(root, "jobs"); get(root, "permissions") == nil && len(unset) > 0 {
		s.add("gha-missing-permissions", "LOW", jobsKey.Line, "Token permissions not set",
			fmt.Sprintf("the workflow sets no permissions, and neither do its jobs %s, so their GITHUB_TOKEN gets the repository's default permissions, which may include write access; set permissions: at the top (e.g. contents: read) and widen it per job", quoteList(unset)))
	}
	return s.issues, nil
}

func quoteList(names []string) string {
	const shown = 5
	q := make([]string, 0, shown+1)
	for i, n := range names {
		if i == shown {
			q = append(q, fmt.Sprintf("and %d more", len(names)-shown))
			break
		}
		q = append(q, fmt.Sprintf("%q", n))
	}
	return strings.Join(q, ", ")
}

// workflowEnv reports secrets set in the workflow-level env, which every
// step of every job, third-party actions included, can read.
func (s *ghaScan) workflowEnv(env *yaml.Node) {
	if env == nil || env.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		if strings.Contains(env.Content[i+1].Value, "secrets.") {
			s.add("gha-secret-in-workflow-env", "LOW", env.Content[i].Line, "Secret exposed to the whole workflow",
				env.Content[i].Value+" puts a secret in the workflow-level env, where every step of every job (third-party actions included) can read it; set it in env: on the steps that need it")
		}
	}
}

func ghaTriggers(on *yaml.Node) map[string]bool {
	t := map[string]bool{}
	if on == nil {
		return t
	}
	switch on.Kind {
	case yaml.ScalarNode:
		t[on.Value] = true
	case yaml.SequenceNode:
		for _, c := range on.Content {
			t[c.Value] = true
		}
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			t[on.Content[i].Value] = true
		}
	}
	return t
}

func (s *ghaScan) permissions(p *yaml.Node) {
	if p != nil && p.Kind == yaml.ScalarNode && p.Value == "write-all" {
		s.add("gha-permissions-write-all", "MEDIUM", p.Line, "Token granted write access to everything",
			"permissions: write-all gives the GITHUB_TOKEN write access to every scope; grant only the scopes the job needs")
	}
}

func (s *ghaScan) steps(steps *yaml.Node, triggers map[string]bool) {
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return
	}
	for _, step := range steps.Content {
		uses := get(step, "uses")
		if uses != nil {
			s.uses(uses)
		}
		if run := get(step, "run"); run != nil {
			s.injection(run, "run")
		}
		action := ""
		if uses != nil {
			action, _, _ = strings.Cut(uses.Value, "@")
		}
		with := get(step, "with")
		if action == "actions/github-script" {
			if script := get(with, "script"); script != nil {
				s.injection(script, "github-script")
			}
		}
		if action == "actions/checkout" && (triggers["pull_request_target"] || triggers["workflow_run"]) {
			if ref := get(with, "ref"); ref != nil && untrustedRef(ref.Value) {
				s.add("gha-untrusted-checkout", "CRITICAL", ref.Line, "Privileged workflow checks out untrusted code",
					"a pull_request_target or workflow_run workflow runs with secrets and a write token, and this checks out the pull request's code ("+ref.Value+"); anything that builds, installs or runs it executes attacker code with those privileges. Use pull_request, or keep untrusted code away from secrets and later steps")
			}
		}
	}
}

func untrustedRef(ref string) bool {
	return strings.Contains(ref, "github.event.pull_request.head") || strings.Contains(ref, "github.head_ref") ||
		strings.Contains(ref, "github.event.workflow_run.head") || strings.Contains(ref, "refs/pull/")
}

// injection reports a script that has ${{ }} expressions with untrusted
// text expanded into it, once per script.
func (s *ghaScan) injection(n *yaml.Node, where string) {
	var untrusted, inputs []string
	line := 0
	for _, loc := range ghaExprRe.FindAllStringSubmatchIndex(n.Value, -1) {
		expr := n.Value[loc[2]:loc[3]]
		var list *[]string
		switch {
		case ghaUntrustedRe.MatchString(expr):
			list = &untrusted
		case ghaInputRe.MatchString(expr):
			list = &inputs
		default:
			continue
		}
		if !slices.Contains(*list, expr) {
			*list = append(*list, expr)
		}
		if line == 0 {
			line = n.Line
			if n.Style == yaml.LiteralStyle || n.Style == yaml.FoldedStyle {
				line += 1 + strings.Count(n.Value[:loc[0]], "\n")
			}
		}
	}
	show := func(exprs []string) string {
		parts := make([]string, len(exprs))
		for i, e := range exprs {
			parts[i] = "${{ " + e + " }}"
		}
		return strings.Join(parts, ", ")
	}
	switch {
	case len(untrusted) > 0:
		s.add("gha-script-injection", "HIGH", line, "Untrusted input expanded into a script",
			fmt.Sprintf("%s is expanded into the %s script before it runs, so anyone who controls it (an issue or PR title, a branch name, a comment) can inject commands; pass it through env: and reference the variable instead", show(untrusted), where))
	case len(inputs) > 0:
		s.add("gha-script-injection", "LOW", line, "Input expanded into a script",
			fmt.Sprintf("%s is expanded into the %s script before it runs; a workflow or action input can carry shell syntax, so pass it through env: and reference the variable instead", show(inputs), where))
	}
}

// uses reports a third-party action or reusable workflow referenced by a
// movable tag or branch instead of a commit SHA.
func (s *ghaScan) uses(u *yaml.Node) {
	ref := u.Value
	if strings.HasPrefix(ref, "./") || ref == "" {
		return
	}
	if img, ok := strings.CutPrefix(ref, "docker://"); ok {
		if !strings.Contains(img, "@sha256:") {
			s.add("gha-unpinned-action", "MEDIUM", u.Line, "Container action not pinned to a digest",
				ref+" can change under the same tag; pin it with @sha256:<digest>")
		}
		return
	}
	name, version, ok := strings.Cut(ref, "@")
	if !ok || shaRe.MatchString(version) {
		return
	}
	owner, _, _ := strings.Cut(name, "/")
	severity := "MEDIUM"
	if owner == "actions" || owner == "github" {
		severity = "LOW"
	}
	s.add("gha-unpinned-action", severity, u.Line, "Action not pinned to a commit SHA",
		fmt.Sprintf("%s is referenced by %q, which its owner can move to different code; pin the full commit SHA (a version comment such as # %s keeps it readable)", name, version, version))
}
