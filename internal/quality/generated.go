package quality

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/colibrisec/ojo/internal/walk"
)

// generatedDirs hold build output and reports, not code anyone maintains.
var generatedDirs = map[string]bool{"dist": true, "build": true, "coverage": true, ".next": true, ".nuxt": true, "bower_components": true}

// walkSource walks root like walk.Walk, leaving out generated and minified
// files: quality findings in a bundle aren't actionable.
func walkSource(root string, fn func(path string, d fs.DirEntry) error) error {
	return walk.Walk(root, func(path string, d fs.DirEntry) error {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(rel)), "/") {
			if generatedDirs[part] {
				return nil
			}
		}
		base := strings.ToLower(filepath.Base(path))
		if strings.Contains(base, ".min.") || strings.Contains(base, ".bundle.") || minified(path) {
			return nil
		}
		return fn(path, d)
	})
}

// minified reports whether a file's start has a line no person wrote.
func minified(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 64<<10)
	n, _ := io.ReadFull(f, head)
	for _, line := range bytes.Split(head[:n], []byte("\n")) {
		if len(line) > 1000 {
			return true
		}
	}
	return false
}
