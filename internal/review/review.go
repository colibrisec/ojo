// Package review keeps people's decisions about findings (.ojo/reviews.yaml)
// and checks a scan against a quality gate.
package review

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/colibrisec/ojo/internal/ignore"
	"github.com/colibrisec/ojo/internal/model"
)

// DefaultPath is where reviews are kept, relative to where ojo runs.
const DefaultPath = ".ojo/reviews.yaml"

// Statuses. The first three suppress the finding; acknowledged keeps it
// reported, marked as reviewed.
const (
	Safe          = "safe"
	FalsePositive = "false-positive"
	Accepted      = "accepted"
	Acknowledged  = "acknowledged"
)

var statuses = map[string]bool{Safe: true, FalsePositive: true, Accepted: true, Acknowledged: true}

// Entry is one review.
type Entry struct {
	Fingerprint string `yaml:"fingerprint"`
	Rule        string `yaml:"rule,omitempty"`
	File        string `yaml:"file,omitempty"`
	Status      string `yaml:"status"`
	Reviewer    string `yaml:"reviewer,omitempty"`
	Date        string `yaml:"date,omitempty"`
	Comment     string `yaml:"comment"`
	Expires     string `yaml:"expires,omitempty"`
}

// Expired reports whether the review has lapsed as of now.
func (e Entry) Expired(now time.Time) bool {
	if e.Expires == "" {
		return false
	}
	t, err := time.Parse("2006-01-02", e.Expires)
	return err == nil && !now.Before(t)
}

// File is the reviews file.
type File struct {
	Reviews []Entry `yaml:"reviews"`
}

// Load reads path, or DefaultPath if path is "". A missing default file
// means no reviews; a missing explicit path is an error.
func Load(path string) (File, error) {
	explicit := path != ""
	if !explicit {
		path = DefaultPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return File{}, nil
		}
		return File{}, err
	}
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && err.Error() != "EOF" {
		return File{}, fmt.Errorf("parsing %s: %w", path, err)
	}
	for i, e := range f.Reviews {
		if e.Fingerprint == "" {
			return File{}, fmt.Errorf("%s: review %d has no fingerprint", path, i+1)
		}
		if !statuses[e.Status] {
			return File{}, fmt.Errorf("%s: review %d: status must be safe, false-positive, accepted or acknowledged, got %q", path, i+1, e.Status)
		}
		if e.Expires != "" {
			if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
				return File{}, fmt.Errorf("%s: review %d: expires must be YYYY-MM-DD", path, i+1)
			}
		}
	}
	return f, nil
}

// Save writes f to path, creating its directory.
func Save(path string, f File) error {
	if path == "" {
		path = DefaultPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteString("# Reviews of ojo findings. Add with `ojo review set <fingerprint>`.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(f); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// Set adds or replaces the review for e.Fingerprint.
func (f *File) Set(e Entry) error {
	if !statuses[e.Status] {
		return fmt.Errorf("status must be safe, false-positive, accepted or acknowledged, got %q", e.Status)
	}
	for i := range f.Reviews {
		if f.Reviews[i].Fingerprint == e.Fingerprint {
			f.Reviews[i] = e
			return nil
		}
	}
	f.Reviews = append(f.Reviews, e)
	return nil
}

func hash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func relSlash(root, path string) string {
	if root != "" {
		if rel, err := filepath.Rel(root, path); err == nil && !strings.HasPrefix(rel, "..") {
			path = rel
		}
	}
	return filepath.ToSlash(path)
}

// lineReader caches source files' lines for fingerprinting.
type lineReader map[string][]string

func (r lineReader) line(path string, n int) string {
	lines, ok := r[path]
	if !ok {
		if data, err := os.ReadFile(path); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
			for sc.Scan() {
				lines = append(lines, sc.Text())
			}
		}
		r[path] = lines
	}
	if n < 1 || n > len(lines) {
		return ""
	}
	return strings.Join(strings.Fields(lines[n-1]), " ")
}

// Fingerprint sets a stable fingerprint on every issue and vulnerability.
// An issue's is its rule, file and source line text (whitespace folded),
// plus which of several identical lines it is, so it survives code being
// added above it. A vulnerability's is its ID, package name and manifest,
// so it survives a version bump that doesn't fix it.
func Fingerprint(root string, findings []model.Finding, issues []model.Issue) {
	lines := lineReader{}
	seen := map[string]int{}
	order := make([]int, len(issues))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := issues[order[a]], issues[order[b]]
		if x.File != y.File {
			return x.File < y.File
		}
		return x.Line < y.Line
	})
	for _, i := range order {
		iss := &issues[i]
		text := lines.line(iss.File, iss.Line)
		if text == "" {
			text = iss.Message
		}
		key := hash(iss.RuleID, relSlash(root, iss.File), text)
		seen[key]++
		iss.Fingerprint = hash(key, strconv.Itoa(seen[key]))
	}
	for f := range findings {
		for v := range findings[f].Vulns {
			p := findings[f].Package
			findings[f].Vulns[v].Fingerprint = hash("vuln", findings[f].Vulns[v].ID, p.Name, relSlash(root, p.Source))
		}
	}
}

// Apply suppresses findings reviewed as safe, false-positive or accepted,
// and marks acknowledged ones. Expired reviews are ignored, and listed in
// the second return value.
func Apply(f File, findings []model.Finding, issues []model.Issue, now time.Time) (keptFindings []model.Finding, sf []ignore.SuppressedFinding, keptIssues []model.Issue, si []ignore.SuppressedIssue, expired []Entry) {
	byFP := map[string]Entry{}
	for _, e := range f.Reviews {
		if e.Expired(now) {
			expired = append(expired, e)
			continue
		}
		byFP[e.Fingerprint] = e
	}
	reason := func(e Entry) string {
		r := "reviewed " + e.Status
		if e.Reviewer != "" {
			r += " by " + e.Reviewer
		}
		if e.Date != "" {
			r += " on " + e.Date
		}
		if e.Comment != "" {
			r += ": " + e.Comment
		}
		return r
	}
	for _, fd := range findings {
		var kept []model.Vulnerability
		for _, v := range fd.Vulns {
			e, ok := byFP[v.Fingerprint]
			switch {
			case ok && e.Status != Acknowledged:
				sf = append(sf, ignore.SuppressedFinding{Package: fd.Package, Vuln: v, Reason: reason(e)})
			case ok:
				v.Review = &model.Review{Status: e.Status, Reviewer: e.Reviewer, Date: e.Date, Comment: e.Comment}
				kept = append(kept, v)
			default:
				kept = append(kept, v)
			}
		}
		if len(kept) > 0 {
			fd.Vulns = kept
			keptFindings = append(keptFindings, fd)
		}
	}
	for _, iss := range issues {
		e, ok := byFP[iss.Fingerprint]
		switch {
		case ok && e.Status != Acknowledged:
			si = append(si, ignore.SuppressedIssue{Issue: iss, Reason: reason(e)})
		case ok:
			iss.Review = &model.Review{Status: e.Status, Reviewer: e.Reviewer, Date: e.Date, Comment: e.Comment}
			keptIssues = append(keptIssues, iss)
		default:
			keptIssues = append(keptIssues, iss)
		}
	}
	return
}
