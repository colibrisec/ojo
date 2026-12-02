// Package misconfig checks Dockerfiles, Kubernetes manifests, Terraform,
// GitHub Actions workflows, MCP server configs, and Claude Code skill
// definitions for common security misconfigurations.
package misconfig

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/walk"
)

func newIssue(ruleID, severity, path string, line int, title, message string) model.Issue {
	return model.Issue{
		Scanner:  "misconfig",
		RuleID:   ruleID,
		Title:    title,
		Severity: severity,
		File:     path,
		Line:     line,
		Message:  message,
		CWEs:     ruleCWEs[ruleID],
	}
}

// Warn, when set, receives notes about files ojo couldn't render (a Helm
// chart or kustomization that failed to build).
var Warn func(string)

func warnf(format string, args ...any) {
	if Warn != nil {
		Warn(fmt.Sprintf(format, args...))
	}
}

func Scan(root string) ([]model.Issue, error) {
	var issues []model.Issue
	tfFilesByDir := map[string][]string{}
	var yamlFiles, chartDirs, kustomizeDirs []string

	err := walk.Walk(root, func(path string, d fs.DirEntry) error {
		name := d.Name()
		switch {
		case isDockerfile(name):
			found, err := scanDockerfile(path)
			if err != nil {
				return nil // ponytail: skip unparsable file, don't fail the whole scan
			}
			issues = append(issues, found...)
		case isSkillFile(name):
			found, err := scanSkill(path)
			if err != nil {
				return nil
			}
			issues = append(issues, found...)
		case isAPKFile(name):
			found, err := scanAndroidManifest(path)
			if err != nil {
				return nil // skip unparsable/non-APK-shaped .apk file, don't fail the whole scan
			}
			issues = append(issues, found...)
		case isKustomization(name):
			kustomizeDirs = append(kustomizeDirs, filepath.Dir(path))
			yamlFiles = append(yamlFiles, path)
		case strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml"):
			if isGitHubActionsFile(path) {
				if found, err := scanGitHubActions(path); err == nil {
					issues = append(issues, found...)
				}
			}
			if name == "Chart.yaml" {
				chartDirs = append(chartDirs, filepath.Dir(path))
			}
			yamlFiles = append(yamlFiles, path)
		case strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".template"):
			if found, err := scanCloudFormation(path); err == nil {
				issues = append(issues, found...)
			}
			if found, err := scanMCPConfig(path); err == nil {
				issues = append(issues, found...)
			}
		case strings.HasSuffix(name, ".tf"):
			// Grouped by directory, not scanned file-by-file: all .tf files in
			// one directory form a single Terraform module, sharing locals and
			// variables and routinely splitting one resource's related config
			// (e.g. an S3 bucket and its versioning) across files.
			dir := filepath.Dir(path)
			tfFilesByDir[dir] = append(tfFilesByDir[dir], path)
		}
		return nil
	})
	if err != nil {
		return issues, err
	}

	charts := chartRoots(chartDirs)
	plan := planKustomize(kustomizeDirs)
	for dir, why := range plan.skipped {
		warnf("kustomization %s not built: %s; its files are checked as plain manifests", dir, why)
	}
	fallback := map[string]bool{}
	for _, dir := range plan.roots {
		found, err := renderKustomization(dir)
		if err != nil {
			warnf("%v; its files are checked as plain manifests", err)
			fallback[dir] = true
			continue
		}
		issues = append(issues, found...)
	}
	if len(fallback) > 0 {
		plan = planKustomize(withoutDirs(kustomizeDirs, fallback))
	}
	for _, path := range yamlFiles {
		if inChart(path, charts) || plan.coveredByKustomize(path) {
			continue
		}
		// A YAML file is tried as both a Kubernetes manifest and a
		// CloudFormation template -- each is a no-op on a file that
		// doesn't look like its format, so there's no real ambiguity cost.
		if found, err := scanK8sManifest(path); err == nil {
			issues = append(issues, found...)
		}
		if found, err := scanCloudFormation(path); err == nil {
			issues = append(issues, found...)
		}
	}
	for _, dir := range charts {
		found, err := renderHelmChart(dir)
		if err != nil {
			warnf("Helm chart %s not rendered: %v", dir, err)
			continue
		}
		issues = append(issues, found...)
	}

	dirs := make([]string, 0, len(tfFilesByDir))
	for dir := range tfFilesByDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		issues = append(issues, scanTerraformDir(dir, tfFilesByDir)...)
	}
	return issues, nil
}

func withoutDirs(dirs []string, drop map[string]bool) []string {
	var out []string
	for _, d := range dirs {
		if !drop[d] {
			out = append(out, d)
		}
	}
	return out
}
