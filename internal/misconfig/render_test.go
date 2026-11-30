package misconfig

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// findings returns "rule rel/path" for each k8s issue.
func findings(t *testing.T, dir string) []string {
	t.Helper()
	issues, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range issues {
		if !strings.HasPrefix(i.RuleID, "k8s-") {
			continue
		}
		rel, _ := filepath.Rel(dir, strings.SplitN(i.File, "!/", 2)[0])
		out = append(out, i.RuleID+" "+filepath.ToSlash(rel))
	}
	sort.Strings(out)
	return out
}

const helmDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "app.fullname" . }}
spec:
  template:
    spec:
      containers:
        - name: app
          image: "{{ .Values.image }}"
          securityContext:
            privileged: {{ .Values.privileged }}
            allowPrivilegeEscalation: false
            runAsNonRoot: true
          {{- with .Values.resources }}
          resources:
            {{- toYaml . | nindent 12 }}
          {{- end }}
`

func TestHelmChartRendered(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"chart/Chart.yaml":                           "apiVersion: v2\nname: app\nversion: 1.0.0\n",
		"chart/values.yaml":                          "image: app:1\nprivileged: false\nresources:\n  limits:\n    cpu: 100m\ndb:\n  enabled: true\n",
		"chart/templates/_helpers.tpl":               `{{- define "app.fullname" -}}{{ .Release.Name }}-{{ .Chart.Name }}{{- end -}}`,
		"chart/templates/deployment.yaml":            helmDeployment,
		"chart/templates/secret.yaml":                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  pw: {{ required \"pw is required\" .Values.pw | b64enc }}\n",
		"chart/templates/NOTES.txt":                  "Thanks for installing {{ .Chart.Name }}",
		"chart/charts/db/Chart.yaml":                 "apiVersion: v2\nname: db\nversion: 1.0.0\n",
		"chart/charts/db/values.yaml":                "image: postgres:16\n",
		"chart/charts/db/templates/statefulset.yaml": "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\nspec:\n  template:\n    spec:\n      containers:\n        - name: db\n          image: {{ .Values.image }}\n",
	})
	got := findings(t, dir)
	want := []string{
		"k8s-missing-resource-limits chart/charts/db/templates/statefulset.yaml",
		"k8s-run-as-root chart/charts/db/templates/statefulset.yaml",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n got %v\nwant %v", got, want)
	}

	// The same chart with a value turning privileged on fires there.
	os.WriteFile(filepath.Join(dir, "chart/values.yaml"), []byte("image: app:1\nprivileged: true\n"), 0o644)
	got = findings(t, dir)
	for _, w := range []string{"k8s-privileged-container chart/templates/deployment.yaml", "k8s-missing-resource-limits chart/templates/deployment.yaml"} {
		if !contains(got, w) {
			t.Errorf("missing %q in %v", w, got)
		}
	}
}

func TestHelmLibraryAndBrokenCharts(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"lib/Chart.yaml":            "apiVersion: v2\nname: lib\nversion: 1.0.0\ntype: library\n",
		"lib/templates/_common.tpl": `{{- define "lib.x" -}}x{{- end -}}`,
		"bad/Chart.yaml":            "apiVersion: v2\nname: bad\nversion: 1.0.0\n",
		"bad/templates/pod.yaml":    "apiVersion: v1\nkind: Pod\nspec: {{ .Values.missing.deeper }\n",
	})
	var warned []string
	Warn = func(s string) { warned = append(warned, s) }
	defer func() { Warn = nil }()
	if got := findings(t, dir); len(got) != 0 {
		t.Errorf("want no findings from a library chart or unrenderable templates, got %v", got)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "bad") {
		t.Errorf("want one warning about the broken chart, got %v", warned)
	}
}

const kBase = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: web:1\n"

func TestKustomizeOverlaysRendered(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml":          "resources:\n  - deployment.yaml\n",
		"base/deployment.yaml":             kBase,
		"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: harden.yaml\n",
		"overlays/prod/harden.yaml":        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          securityContext:\n            runAsNonRoot: true\n            allowPrivilegeEscalation: false\n          resources:\n            limits:\n              cpu: 100m\n",
		"overlays/dev/kustomization.yaml":  "resources:\n  - ../../base\nnamePrefix: dev-\n",
		"plain/pod.yaml":                   "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostPID: true\n  containers:\n    - name: c\n      image: c:1\n      securityContext:\n        runAsNonRoot: true\n        allowPrivilegeEscalation: false\n      resources:\n        limits:\n          cpu: 1\n",
	})
	got := findings(t, dir)
	// The base is flagged through the dev overlay only: prod's patch fixes it.
	want := []string{
		"k8s-host-pid plain/pod.yaml",
		"k8s-missing-resource-limits base/deployment.yaml",
		"k8s-run-as-root base/deployment.yaml",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n got %v\nwant %v", got, want)
	}
	issues, _ := Scan(dir)
	for _, i := range issues {
		if strings.HasSuffix(i.File, "deployment.yaml") && !strings.Contains(i.Message, filepath.Join("overlays", "dev", "kustomization.yaml")) {
			t.Errorf("finding should name the overlay that built it: %q", i.Message)
		}
	}
}

func TestKustomizeRemoteAndBrokenFallBack(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"remote/kustomization.yaml": "resources:\n  - deployment.yaml\n  - https://github.com/example/repo//manifests?ref=v1\n",
		"remote/deployment.yaml":    kBase,
		"broken/kustomization.yaml": "resources:\n  - deployment.yaml\n  - missing.yaml\n",
		"broken/deployment.yaml":    kBase,
	})
	var warned []string
	Warn = func(s string) { warned = append(warned, s) }
	defer func() { Warn = nil }()
	got := findings(t, dir)
	want := []string{
		"k8s-missing-resource-limits broken/deployment.yaml",
		"k8s-missing-resource-limits remote/deployment.yaml",
		"k8s-run-as-root broken/deployment.yaml",
		"k8s-run-as-root remote/deployment.yaml",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n got %v\nwant %v", got, want)
	}
	if len(warned) != 2 {
		t.Errorf("want a warning for each, got %v", warned)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
