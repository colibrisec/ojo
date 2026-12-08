package vm

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/masahiro331/go-ext4-filesystem/ext4"
	ext4log "github.com/masahiro331/go-ext4-filesystem/log"
	xfslog "github.com/masahiro331/go-xfs-filesystem/log"
	"github.com/masahiro331/go-xfs-filesystem/xfs"
	"go.uber.org/zap"
)

func init() {
	// Both libraries log at debug level to stderr by default.
	ext4log.SetLogger(zap.NewNop().Sugar())
	xfslog.SetLogger(zap.NewNop().Sugar())
}

// Root is a VM's filesystem tree: its root filesystem, with the others its
// /etc/fstab lists mounted on top.
type Root struct {
	FS fs.FS
	// Name says which volume the root filesystem was found on.
	Name string
	// Notes are volumes that couldn't be read, for the user to know what
	// the scan didn't cover.
	Notes []string
}

type filesystem struct {
	vol   volume
	kind  string
	uuid  string
	label string
	fsys  fs.FS
}

// Mount finds the Linux root filesystem on disks and mounts the
// filesystems its fstab names.
func Mount(disks []*Disk) (*Root, error) {
	var vols []volume
	for _, d := range disks {
		ps, err := partitions(d, d.Size, d.Name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.Name, err)
		}
		vols = append(vols, ps...)
	}
	var notes []string
	var pvs []lvmPV
	var plain []volume
	for _, v := range vols {
		if pv, ok := lvmLabel(v); ok {
			pvs = append(pvs, pv)
		} else {
			plain = append(plain, v)
		}
	}
	lvs, lvNotes := logicalVolumes(pvs)
	plain = append(plain, lvs...)
	notes = append(notes, lvNotes...)

	var fss []*filesystem
	for _, v := range plain {
		f, note := openFilesystem(v)
		if note != "" {
			notes = append(notes, note)
		}
		if f != nil {
			fss = append(fss, f)
		}
	}
	var root *filesystem
	for _, f := range fss {
		if exists(f.fsys, "etc/os-release") || exists(f.fsys, "usr/lib/os-release") {
			root = f
			break
		}
	}
	if root == nil {
		msg := "no Linux root filesystem (one with /etc/os-release) found"
		if len(notes) > 0 {
			msg += ": " + strings.Join(notes, "; ")
		}
		return nil, fmt.Errorf("%s", msg)
	}
	mounts := []mount{{prefix: "", fsys: root.fsys}}
	fstab, _ := fs.ReadFile(root.fsys, "etc/fstab")
	for _, e := range parseFstab(fstab) {
		f := findFilesystem(fss, e.spec)
		if f == nil {
			if fstabFilesystem(e.fstype) {
				notes = append(notes, fmt.Sprintf("/etc/fstab mounts %s at %s, but no such filesystem was found on the scanned disks", e.spec, e.dir))
			}
			continue
		}
		if f == root {
			continue
		}
		mounts = append(mounts, mount{prefix: strings.Trim(e.dir, "/"), fsys: f.fsys})
	}
	sort.SliceStable(mounts, func(i, j int) bool { return len(mounts[i].prefix) > len(mounts[j].prefix) })
	return &Root{FS: &mountFS{mounts: mounts}, Name: root.vol.name, Notes: notes}, nil
}

func exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, name)
	return err == nil
}

// openFilesystem opens vol's ext2/3/4 or XFS filesystem. It returns a note
// for volumes that hold something it can't read.
func openFilesystem(vol volume) (*filesystem, string) {
	head := make([]byte, 0x10100)
	if err := readFull(vol.r, head, 0); err != nil {
		return nil, fmt.Sprintf("%s: %v", vol.name, err)
	}
	sr := io.NewSectionReader(vol.r, 0, vol.size)
	switch {
	case head[1024+0x38] == 0x53 && head[1024+0x39] == 0xef:
		sb := head[1024:]
		fsys, err := ext4.NewFS(*sr, newCache())
		if err != nil {
			return nil, fmt.Sprintf("%s: unreadable ext filesystem: %v", vol.name, err)
		}
		return &filesystem{vol: vol, kind: "ext4", uuid: uuidString(sb[0x68:0x78]), label: cString(sb[0x78:0x88]), fsys: dirFS{fsys}}, ""
	case bytes.HasPrefix(head, []byte("XFSB")):
		fsys, err := xfs.NewFS(*sr, newCache())
		if err != nil {
			return nil, fmt.Sprintf("%s: unreadable XFS filesystem: %v", vol.name, err)
		}
		return &filesystem{vol: vol, kind: "xfs", uuid: uuidString(head[32:48]), label: cString(head[108:120]), fsys: dirFS{fsys}}, ""
	case string(head[0x10040:0x10048]) == "_BHRfS_M":
		return nil, vol.name + ": btrfs filesystems are not supported"
	case bytes.HasPrefix(head, []byte("LUKS\xba\xbe")):
		return nil, vol.name + ": encrypted (LUKS) volume skipped"
	case string(head[3:11]) == "NTFS    ":
		return nil, vol.name + ": NTFS (Windows) filesystems are not supported"
	}
	return nil, ""
}

func uuidString(b []byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

type fstabEntry struct{ spec, dir, fstype string }

func parseFstab(data []byte) []fstabEntry {
	var out []fstabEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || strings.HasPrefix(f[0], "#") || !strings.HasPrefix(f[1], "/") || f[1] == "/" {
			continue
		}
		out = append(out, fstabEntry{spec: f[0], dir: f[1], fstype: f[2]})
	}
	return out
}

// fstabFilesystem reports whether an fstab type is an on-disk filesystem
// worth warning about when it can't be found.
func fstabFilesystem(t string) bool {
	switch t {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "auto":
		return true
	}
	return false
}

func findFilesystem(fss []*filesystem, spec string) *filesystem {
	key, val, _ := strings.Cut(spec, "=")
	switch {
	case strings.HasPrefix(spec, "/dev/disk/by-uuid/"):
		key, val = "UUID", strings.TrimPrefix(spec, "/dev/disk/by-uuid/")
	case strings.HasPrefix(spec, "/dev/disk/by-label/"):
		key, val = "LABEL", strings.TrimPrefix(spec, "/dev/disk/by-label/")
	case strings.HasPrefix(spec, "/dev/disk/by-partuuid/"):
		key, val = "PARTUUID", strings.TrimPrefix(spec, "/dev/disk/by-partuuid/")
	case strings.HasPrefix(spec, "/dev/mapper/"):
		key, val = "LV", mapperName(strings.TrimPrefix(spec, "/dev/mapper/"))
	case strings.HasPrefix(spec, "/dev/") && strings.Count(spec, "/") == 3:
		key, val = "LV", strings.TrimPrefix(spec, "/dev/")
	}
	for _, f := range fss {
		switch key {
		case "UUID":
			if strings.EqualFold(f.uuid, val) {
				return f
			}
		case "LABEL":
			if f.label != "" && f.label == val {
				return f
			}
		case "PARTUUID":
			if f.vol.partUUID != "" && strings.EqualFold(f.vol.partUUID, val) {
				return f
			}
		case "LV":
			if f.vol.name == "lvm "+val {
				return f
			}
		}
	}
	return nil
}

// mapperName turns a device-mapper name, vg-lv with dashes in either
// doubled, into vg/lv.
func mapperName(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '-' {
			i++
			continue
		}
		return strings.ReplaceAll(s[:i], "--", "-") + "/" + strings.ReplaceAll(s[i+1:], "--", "-")
	}
	return s
}

type mount struct {
	prefix string
	fsys   fs.FS
}

// mountFS routes each path to the filesystem mounted deepest above it.
type mountFS struct{ mounts []mount }

func (m *mountFS) route(name string) (fs.FS, string) {
	for _, mt := range m.mounts {
		switch {
		case mt.prefix == "":
			return mt.fsys, name
		case name == mt.prefix:
			return mt.fsys, "."
		case strings.HasPrefix(name, mt.prefix+"/"):
			return mt.fsys, name[len(mt.prefix)+1:]
		}
	}
	return m.mounts[len(m.mounts)-1].fsys, name
}

func (m *mountFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, p := m.route(name)
	return f.Open(p)
}

func (m *mountFS) ReadDir(name string) ([]fs.DirEntry, error) {
	f, p := m.route(name)
	entries, err := fs.ReadDir(f, p)
	if err != nil {
		return nil, err
	}
	// A mount point the parent filesystem lacks still shows up.
	for _, mt := range m.mounts {
		dir, base := path.Split(mt.prefix)
		if mt.prefix == "" || strings.TrimSuffix(dir, "/") != strings.TrimPrefix(name, ".") {
			continue
		}
		if !slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == base }) {
			entries = append(entries, mountPoint(base))
		}
	}
	return entries, nil
}

type mountPoint string

func (m mountPoint) Name() string               { return string(m) }
func (m mountPoint) IsDir() bool                { return true }
func (m mountPoint) Type() fs.FileMode          { return fs.ModeDir }
func (m mountPoint) Info() (fs.FileInfo, error) { return m, nil }
func (m mountPoint) Size() int64                { return 0 }
func (m mountPoint) Mode() fs.FileMode          { return fs.ModeDir | 0o755 }
func (m mountPoint) ModTime() time.Time         { return time.Time{} }
func (m mountPoint) Sys() any                   { return nil }

func (m *mountFS) Stat(name string) (fs.FileInfo, error) {
	f, p := m.route(name)
	return fs.Stat(f, p)
}

// rawFS is what both filesystem libraries implement.
type rawFS interface {
	fs.FS
	ReadDir(string) ([]fs.DirEntry, error)
	Stat(string) (fs.FileInfo, error)
}

// dirFS adapts a library filesystem to io/fs path conventions: "." is the
// root directory.
type dirFS struct{ r rawFS }

func (d dirFS) Open(name string) (fs.File, error) { return d.r.Open(name) }

func (d dirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "." {
		name = "/"
	}
	return d.r.ReadDir(name)
}

func (d dirFS) Stat(name string) (fs.FileInfo, error) {
	if name == "." {
		name = "/"
	}
	return d.r.Stat(name)
}

// cache is the bounded inode/directory cache both libraries take.
type cache struct {
	mu sync.Mutex
	m  map[string]any
}

const maxCacheEntries = 1 << 16

func newCache() *cache { return &cache{m: map[string]any{}} }

func (c *cache) Add(k string, v any) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= maxCacheEntries {
		clear(c.m)
	}
	c.m[k] = v
	return true
}

func (c *cache) Get(k string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[k]
	return v, ok
}
