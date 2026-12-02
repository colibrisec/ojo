package misconfig

import (
	"sort"
	"strconv"
	"strings"
	"testing"
)

func ghaFindings(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := writeTree(t, files)
	issues, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range issues {
		if !strings.HasPrefix(i.RuleID, "gha-") {
			continue
		}
		rel := strings.TrimPrefix(i.File, dir+"/")
		out = append(out, rel+":"+strconv.Itoa(i.Line)+" "+i.RuleID+" "+i.Severity)
	}
	sort.Strings(out)
	return out
}

const ghaWorkflow = `name: triage
on:
  issues:
  pull_request_target:
env:
  TOKEN: ${{ secrets.DEPLOY_TOKEN }}
  MODE: fast
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/lint-action@main
      - uses: some-org/pinned@0123456789abcdef0123456789abcdef01234567 # v2
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - name: echo title
        run: |
          echo "event ${{ github.event_name }}"
          echo "${{ github.event.issue.title }}"
          echo "${{ github.head_ref }}"
      - name: safe
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
      - uses: actions/github-script@v7
        with:
          script: console.log("${{ github.event.comment.body }}")
  build:
    permissions: write-all
    runs-on: ubuntu-latest
    steps:
      - run: make VERSION=${{ inputs.version }}
  shared:
    uses: some-org/workflows/.github/workflows/ci.yml@v1
`

func TestGitHubActionsWorkflow(t *testing.T) {
	got := ghaFindings(t, map[string]string{".github/workflows/triage.yml": ghaWorkflow})
	want := []string{
		".github/workflows/triage.yml:12 gha-unpinned-action LOW",
		".github/workflows/triage.yml:14 gha-untrusted-checkout CRITICAL",
		".github/workflows/triage.yml:15 gha-unpinned-action MEDIUM",
		".github/workflows/triage.yml:18 gha-unpinned-action MEDIUM",
		".github/workflows/triage.yml:22 gha-script-injection HIGH",
		".github/workflows/triage.yml:28 gha-unpinned-action LOW",
		".github/workflows/triage.yml:30 gha-script-injection HIGH",
		".github/workflows/triage.yml:32 gha-permissions-write-all MEDIUM",
		".github/workflows/triage.yml:35 gha-script-injection LOW",
		".github/workflows/triage.yml:37 gha-unpinned-action MEDIUM",
		".github/workflows/triage.yml:6 gha-secret-in-workflow-env LOW",
		".github/workflows/triage.yml:8 gha-missing-permissions LOW",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestGitHubActionsScope(t *testing.T) {
	got := ghaFindings(t, map[string]string{
		// Top-level permissions cover every job; a plain pull_request
		// checkout of the head is the normal, unprivileged case.
		".forgejo/workflows/ci.yaml": "on: pull_request\npermissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
		"actions/setup/action.yml":   "runs:\n  using: composite\n  steps:\n    - run: tar xf ${{ inputs.archive }}\n      shell: bash\n",
		"actions/node/action.yml":    "runs:\n  using: node20\n  main: index.js\n",
		"config/workflows/x.yml":     "on: push\njobs:\n  a:\n    steps:\n      - uses: foo/bar@main\n",
	})
	want := []string{
		".forgejo/workflows/ci.yaml:7 gha-unpinned-action LOW",
		"actions/setup/action.yml:4 gha-script-injection LOW",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
