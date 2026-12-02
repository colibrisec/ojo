package quality

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/walk"
)

// Deliberately line-based, not token/AST-based: duplication detection
// doesn't need language-aware parsing (PMD CPD and jscpd both support
// plain lexical modes), and a line-based approach is language-agnostic for
// free — one algorithm for all six languages instead of six per-language
// token-stream extractors, for a "least effort, still correct" tradeoff
// specific to this metric.

const (
	dupMinChars = 100 // minimum non-whitespace characters in a window — filters trivial matches like runs of "}" and import lists
)

var dupExtensions = map[string]bool{
	".go": true,
	".py": true,
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".php":  true,
	".rb":   true,
	".java": true,
}

type dupLine struct {
	text string // trimmed
	line int    // 1-based original line number
}

type dupWindowRef struct {
	file  string
	lines []dupLine // this file's full significant-line sequence (shared, not copied per window)
	start int       // index into lines
}

func scanDuplicates(root string, window int) ([]model.Issue, error) {
	files := map[string][]dupLine{}
	err := walk.Walk(root, func(path string, d fs.DirEntry) error {
		if !dupExtensions[filepath.Ext(path)] {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var lines []dupLine
		for i, raw := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(raw)
			if t == "" {
				continue
			}
			lines = append(lines, dupLine{text: t, line: i + 1})
		}
		if len(lines) >= window {
			files[path] = lines
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	buckets := map[string][]dupWindowRef{}
	for file, lines := range files {
		for start := 0; start+window <= len(lines); start++ {
			joined := joinDupLines(lines[start : start+window])
			if nonSpaceLen(joined) < dupMinChars {
				continue
			}
			h := hashDupText(joined)
			buckets[h] = append(buckets[h], dupWindowRef{file: file, lines: lines, start: start})
		}
	}

	// Buckets in source order of their first occurrence, so a long
	// duplicate is reported once from its start, at full length, and the
	// overlapping windows after it are suppressed (reportedThrough).
	before := func(a, b dupWindowRef) bool {
		if a.file != b.file {
			return a.file < b.file
		}
		return a.start < b.start
	}
	hashes := make([]string, 0, len(buckets))
	for h, refs := range buckets {
		sort.Slice(refs, func(i, j int) bool { return before(refs[i], refs[j]) })
		hashes = append(hashes, h)
	}
	sort.Slice(hashes, func(i, j int) bool { return before(buckets[hashes[i]][0], buckets[hashes[j]][0]) })

	reportedThrough := map[string]int{} // file -> index just past the last reported block, suppresses overlap spam from one long duplicate
	var issues []model.Issue
	for _, h := range hashes {
		refs := buckets[h]
		if len(refs) < 2 {
			continue
		}

		var kept []dupWindowRef
		for _, r := range refs {
			if r.start < reportedThrough[r.file] {
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) < 2 {
			continue
		}

		blockLen := window + extendMatch(kept, window)
		locs := make([]string, len(kept))
		for i, r := range kept {
			locs[i] = fmt.Sprintf("%s:%d", r.file, r.lines[r.start].line)
		}

		// One finding per duplicated block, at its first occurrence.
		first := kept[0]
		issues = append(issues, newIssue("quality-duplicate-code", "MEDIUM", first.file, first.lines[first.start].line,
			"Duplicate code block",
			fmt.Sprintf("lines %d-%d (%d lines) are duplicated at %s", first.lines[first.start].line, first.lines[first.start+blockLen-1].line, blockLen, strings.Join(locs[1:], ", "))))
		for _, r := range kept {
			reportedThrough[r.file] = r.start + blockLen
		}
	}
	return issues, nil
}

// extendMatch returns how many additional lines (beyond the base window)
// every ref in refs keeps matching in lock-step — the minimum across all
// refs, so every occurrence reported for this group shares one common,
// fully-verified duplicate length.
func extendMatch(refs []dupWindowRef, window int) int {
	anchor := refs[0]
	extra := 0
	for {
		next := window + extra
		anchorIdx := anchor.start + next
		if anchorIdx >= len(anchor.lines) {
			return extra
		}
		want := anchor.lines[anchorIdx].text
		for _, r := range refs[1:] {
			idx := r.start + next
			if idx >= len(r.lines) || r.lines[idx].text != want {
				return extra
			}
		}
		extra++
	}
}

func joinDupLines(lines []dupLine) string {
	parts := make([]string, len(lines))
	for i, l := range lines {
		parts[i] = l.text
	}
	return strings.Join(parts, "\n")
}

func nonSpaceLen(s string) int {
	n := 0
	for _, r := range s {
		if r != ' ' && r != '\t' && r != '\n' {
			n++
		}
	}
	return n
}

func hashDupText(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
