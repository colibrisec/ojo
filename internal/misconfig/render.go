package misconfig

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"

	"github.com/colibrisec/ojo/internal/model"
)

// Helm charts and Kustomize overlays are rendered before the Kubernetes
// checks run, so findings reflect what would be applied: template values
// filled in from the chart's defaults, overlay patches applied. Their raw
// source files (templates, patches, bases consumed by an overlay) aren't
// checked on their own.

var kustomizationNames = []string{"kustomization.yaml", "kustomization.yml", "Kustomization"}

func isKustomization(name string) bool {
	for _, n := range kustomizationNames {
		if name == n {
			return true
		}
	}
	return false
}

// k8sDocChecks runs the Kubernetes checks on every manifest in a YAML stream.
func k8sDocChecks(data []byte, path, note string) []model.Issue {
	var issues []model.Issue
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		if doc["apiVersion"] == nil || doc["kind"] == nil {
			continue
		}
		for _, i := range k8sChecks(doc, path) {
			if note != "" {
				i.Message += " (" + note + ")"
			}
			issues = append(issues, i)
		}
	}
	return issues
}

// chartRoots drops charts nested inside another chart's charts/ directory;
// the parent renders them as subcharts.
func chartRoots(dirs []string) []string {
	sort.Strings(dirs)
	var roots []string
	for _, d := range dirs {
		nested := false
		for _, r := range roots {
			if strings.HasPrefix(d, filepath.Join(r, "charts")+string(filepath.Separator)) {
				nested = true
				break
			}
		}
		if !nested {
			roots = append(roots, d)
		}
	}
	return roots
}

// inChart reports whether path is a chart template or subchart file, which
// only makes sense rendered.
func inChart(path string, charts []string) bool {
	for _, c := range charts {
		for _, sub := range []string{"templates", "charts"} {
			if strings.HasPrefix(path, filepath.Join(c, sub)+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

// renderHelmChart renders a chart with its default values, as
// `helm template` would, and checks the output.
func renderHelmChart(dir string) ([]model.Issue, error) {
	chrt, err := loader.Load(dir)
	if err != nil {
		return nil, err
	}
	if chrt.Metadata != nil && chrt.Metadata.Type == "library" {
		return nil, nil
	}
	if err := chartutil.ProcessDependenciesWithMerge(chrt, chrt.Values); err != nil {
		return nil, err
	}
	vals, err := chartutil.ToRenderValues(chrt, chrt.Values, chartutil.ReleaseOptions{
		Name: "release", Namespace: "default", Revision: 1, IsInstall: true,
	}, chartutil.DefaultCapabilities)
	if err != nil {
		return nil, err
	}
	// Lint mode logs each missing required value through the default logger.
	prev := log.Writer()
	log.SetOutput(io.Discard)
	out, err := engine.Engine{LintMode: true}.Render(chrt, vals)
	log.SetOutput(prev)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out))
	for name := range out {
		names = append(names, name)
	}
	sort.Strings(names)
	var issues []model.Issue
	for _, name := range names {
		base := filepath.Base(name)
		if strings.HasPrefix(base, "_") || strings.EqualFold(base, "NOTES.txt") || strings.TrimSpace(out[name]) == "" {
			continue
		}
		issues = append(issues, k8sDocChecks([]byte(out[name]), chartSourcePath(dir, chrt.Name(), name), "rendered with the chart's default values")...)
	}
	return issues, nil
}

// chartSourcePath maps a rendered template name ("app/charts/db/templates/x.yaml")
// back to its file under the chart directory.
func chartSourcePath(dir, chartName, name string) string {
	rel := strings.TrimPrefix(name, chartName+"/")
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if _, err := os.Stat(p); err == nil {
		return p
	}
	// A subchart packaged as a .tgz: point at the archive.
	parts := strings.Split(rel, "/")
	if len(parts) > 2 && parts[0] == "charts" {
		matches, _ := filepath.Glob(filepath.Join(dir, "charts", parts[1]+"-*.tgz"))
		if len(matches) > 0 {
			return matches[0] + "!/" + strings.Join(parts[2:], "/")
		}
	}
	return p
}

// kustomization is the part of a kustomization file that names other files.
type kustomization struct {
	Resources             []string `yaml:"resources"`
	Bases                 []string `yaml:"bases"`
	Components            []string `yaml:"components"`
	Crds                  []string `yaml:"crds"`
	PatchesStrategicMerge []string `yaml:"patchesStrategicMerge"`
	Patches               []struct {
		Path string `yaml:"path"`
	} `yaml:"patches"`
	PatchesJSON6902 []struct {
		Path string `yaml:"path"`
	} `yaml:"patchesJson6902"`
	Transformers []string `yaml:"transformers"`
	Generators   []string `yaml:"generators"`
}

func readKustomization(dir string) (kustomization, bool) {
	for _, n := range kustomizationNames {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		var k kustomization
		if yaml.Unmarshal(data, &k) != nil {
			return kustomization{}, false
		}
		return k, true
	}
	return kustomization{}, false
}

func isRemoteRef(ref string) bool {
	return strings.Contains(ref, "://") || strings.HasPrefix(ref, "git@") || strings.HasPrefix(ref, "github.com/")
}

// kustomizeRefs returns the local files and directories a kustomization
// pulls in, and whether it references anything remote.
func kustomizeRefs(dir string, k kustomization) (refs []string, remote bool) {
	var all []string
	all = append(all, k.Resources...)
	all = append(all, k.Bases...)
	all = append(all, k.Components...)
	all = append(all, k.Crds...)
	all = append(all, k.PatchesStrategicMerge...)
	all = append(all, k.Transformers...)
	all = append(all, k.Generators...)
	for _, p := range k.Patches {
		all = append(all, p.Path)
	}
	for _, p := range k.PatchesJSON6902 {
		all = append(all, p.Path)
	}
	for _, r := range all {
		if r == "" || strings.ContainsAny(r, "\n{") {
			continue // an inline patch, not a file
		}
		if isRemoteRef(r) {
			remote = true
			continue
		}
		refs = append(refs, filepath.Clean(filepath.Join(dir, r)))
	}
	return refs, remote
}

// originFS reads the build's top-level kustomization with
// buildMetadata: [originAnnotations] added, in memory, so each output
// resource records the file it came from.
type originFS struct {
	filesys.FileSystem
	root string
}

func (f originFS) ReadFile(path string) ([]byte, error) {
	data, err := f.FileSystem.ReadFile(path)
	if err != nil || filepath.Dir(path) != f.root || !isKustomization(filepath.Base(path)) {
		return data, err
	}
	var k map[string]any
	if yaml.Unmarshal(data, &k) != nil || k == nil {
		return data, nil
	}
	meta, _ := k["buildMetadata"].([]any)
	k["buildMetadata"] = append(meta, "originAnnotations")
	out, err := yaml.Marshal(k)
	if err != nil {
		return data, nil
	}
	return out, nil
}

// kustomizeDoc is one resource of a build, with the file it came from.
type kustomizeDoc struct {
	yaml   []byte
	source string
}

// buildKustomization runs `kustomize build` on dir, in process.
func buildKustomization(dir string) ([]kustomizeDoc, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	k := krusty.MakeKustomizer(krusty.MakeDefaultOptions())
	m, err := k.Run(originFS{filesys.MakeFsOnDisk(), abs}, abs)
	if err != nil {
		return nil, err
	}
	var docs []kustomizeDoc
	for _, r := range m.Resources() {
		src := ""
		if o, err := r.GetOrigin(); err == nil && o != nil && o.Repo == "" {
			switch {
			case o.Path != "":
				src = filepath.Join(dir, filepath.FromSlash(o.Path))
			case o.ConfiguredIn != "":
				src = filepath.Join(dir, filepath.FromSlash(o.ConfiguredIn))
			}
		}
		y, err := r.AsYAML()
		if err != nil {
			continue
		}
		docs = append(docs, kustomizeDoc{yaml: y, source: src})
	}
	return docs, nil
}

// kustomizePlan decides which kustomizations to build (those no other
// kustomization consumes) and which files their builds cover.
type kustomizePlan struct {
	roots   []string
	covered map[string]bool // files and dirs consumed by a buildable kustomization
	skipped map[string]string
}

func planKustomize(dirs []string) kustomizePlan {
	plan := kustomizePlan{covered: map[string]bool{}, skipped: map[string]string{}}
	consumed := map[string]bool{}
	refsOf := map[string][]string{}
	for _, d := range dirs {
		k, ok := readKustomization(d)
		if !ok {
			continue
		}
		refs, remote := kustomizeRefs(d, k)
		if remote {
			plan.skipped[d] = "references a remote resource; ojo doesn't download it"
			continue
		}
		refsOf[d] = refs
		for _, r := range refs {
			consumed[r] = true
		}
	}
	for _, d := range dirs {
		if _, ok := refsOf[d]; !ok {
			continue
		}
		if !consumed[d] {
			plan.roots = append(plan.roots, d)
		}
	}
	sort.Strings(plan.roots)
	// Everything reachable from a root is covered by its build.
	var visit func(string)
	visit = func(p string) {
		if plan.covered[p] {
			return
		}
		plan.covered[p] = true
		for _, r := range refsOf[p] {
			visit(r)
		}
	}
	for _, r := range plan.roots {
		visit(r)
	}
	return plan
}

// coveredByKustomize reports whether a YAML file is consumed by a
// kustomization ojo builds: the kustomization file itself, a resource or
// patch file it names, or any file under a directory it names.
func (p kustomizePlan) coveredByKustomize(path string) bool {
	if p.covered[path] {
		return true
	}
	if isKustomization(filepath.Base(path)) && p.covered[filepath.Dir(path)] {
		return true
	}
	return false
}

func renderKustomization(dir string) ([]model.Issue, error) {
	docs, err := buildKustomization(dir)
	if err != nil {
		return nil, fmt.Errorf("kustomize build %s: %w", dir, err)
	}
	kfile := dir
	for _, n := range kustomizationNames {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			kfile = filepath.Join(dir, n)
			break
		}
	}
	var issues []model.Issue
	for _, d := range docs {
		path := d.source
		if path == "" {
			path = kfile
		}
		issues = append(issues, k8sDocChecks(d.yaml, path, "as built by "+kfile)...)
	}
	return issues, nil
}
