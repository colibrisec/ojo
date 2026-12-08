package image

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"strconv"

	"github.com/colibrisec/ojo/internal/model"
)

// ScanFS reads the OS and language packages of a filesystem tree -- a VM
// disk's root, say -- the same way Scan reads an image's, and with
// opts.Secrets its secrets. opts.Platform and opts.Signatures don't apply.
func ScanFS(fsys fs.FS, ref string, opts Options) (Result, error) {
	var files imageFiles
	var issues []model.Issue
	seen := map[string]bool{}
	isCandidate := opts.IsCandidate
	if isCandidate == nil {
		isCandidate = func(string) bool { return false }
	}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if name == "." {
				return err
			}
			return nil
		}
		if d.IsDir() {
			if fsSkipDirs[name] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		mode, size := int64(info.Mode().Perm()), info.Size()
		pkg := files.wanted(name, mode, size)
		sec := opts.Secrets != nil && size <= maxSecretFileSize && secretFileWanted(name, isCandidate)
		if !pkg && !sec {
			return nil
		}
		f, err := fsys.Open(name)
		if err != nil {
			return nil
		}
		defer f.Close()
		if !sec {
			files.add(name, true, mode, size, f)
			return nil
		}
		data, err := io.ReadAll(f)
		if err != nil {
			return nil
		}
		for _, i := range opts.Secrets("/"+name, data) {
			key := i.RuleID + "|" + i.File + "|" + strconv.Itoa(i.Line) + "|" + i.Match
			if !seen[key] {
				seen[key] = true
				issues = append(issues, i)
			}
		}
		if pkg {
			files.add(name, true, mode, size, bytes.NewReader(data))
		}
		return nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("reading %s: %w", ref, err)
	}
	pkgs, osLabel, err := files.packages(ref)
	if err != nil {
		return Result{}, err
	}
	return Result{Packages: pkgs, OS: osLabel, Issues: issues}, nil
}

// fsSkipDirs are a machine's runtime and pseudo-filesystem mount points,
// empty on disk.
var fsSkipDirs = map[string]bool{"proc": true, "sys": true, "dev": true, "run": true}
