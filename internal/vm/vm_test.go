package vm

import (
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture decompresses testdata/<name>.gz, any extent files next to it and
// the files in also into a temporary directory and returns name's path
// there.
func fixture(t *testing.T, name string, also ...string) string {
	t.Helper()
	dir := t.TempDir()
	stem := strings.TrimSuffix(name, filepath.Ext(name))
	matches, _ := filepath.Glob(filepath.Join("testdata", stem+"*.gz"))
	for _, a := range also {
		matches = append(matches, filepath.Join("testdata", a+".gz"))
	}
	for _, m := range matches {
		in, err := os.Open(m)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(in)
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.Create(filepath.Join(dir, strings.TrimSuffix(filepath.Base(m), ".gz")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, zr); err != nil {
			t.Fatal(err)
		}
		in.Close()
		out.Close()
	}
	return filepath.Join(dir, name)
}

func mountFixture(t *testing.T, name string, also ...string) (*Disk, *Root) {
	t.Helper()
	d, err := OpenFile(fixture(t, name, also...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	root, err := Mount([]*Disk{d})
	if err != nil {
		t.Fatal(err)
	}
	return d, root
}

func wantFile(t *testing.T, fsys fs.FS, name, want string) {
	t.Helper()
	got, err := fs.ReadFile(fsys, name)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if string(got) != want {
		t.Errorf("%s = %q, want %q", name, got, want)
	}
}

func TestDiskFormats(t *testing.T) {
	raw, err := os.ReadFile(fixture(t, "gpt.raw"))
	if err != nil {
		t.Fatal(err)
	}
	for name, format := range map[string]string{
		"gpt.raw":              "raw",
		"gpt.qcow2":            "qcow2",
		"gpt-compressed.qcow2": "qcow2",
		"gpt-sparse.vmdk":      "vmdk",
		"gpt-stream.vmdk":      "vmdk",
		"gpt-flat.vmdk":        "vmdk",
		"gpt-split.vmdk":       "vmdk",
		"gpt-fixed.vhd":        "vhd",
		"gpt-dynamic.vhd":      "vhd",
		"gpt.vhdx":             "vhdx",
		"gpt.vdi":              "vdi",
		"gpt.ova":              "ova/vmdk",
		"gpt-overlay.qcow2":    "qcow2",
	} {
		t.Run(name, func(t *testing.T) {
			d, root := mountFixture(t, name, "gpt.qcow2")
			if d.Format != format {
				t.Errorf("format = %q, want %q", d.Format, format)
			}
			if d.Size < int64(len(raw)) {
				t.Fatalf("size = %d, want at least %d", d.Size, len(raw))
			}
			got := make([]byte, len(raw))
			if _, err := d.ReadAt(got, 0); err != nil && err != io.EOF {
				t.Fatal(err)
			}
			if string(got) != string(raw) {
				t.Error("disk contents differ from the raw image")
			}
			wantFile(t, root.FS, "srv/root.txt", "root file\n")
			wantFile(t, root.FS, "data/sub/hello.txt", "data file\n")
			if !strings.HasSuffix(root.Name, name+" p2") {
				t.Errorf("root on %q, want partition 2", root.Name)
			}
		})
	}
}

func TestLogicalPartition(t *testing.T) {
	_, root := mountFixture(t, "logical.raw")
	if !strings.HasSuffix(root.Name, "logical.raw p5") {
		t.Errorf("root on %q, want logical partition 5", root.Name)
	}
	wantFile(t, root.FS, "srv/root.txt", "root file\n")
}

func TestLVMAndFstab(t *testing.T) {
	_, root := mountFixture(t, "lvm.qcow2")
	if root.Name != "lvm vg-0/root" {
		t.Errorf("root on %q, want lvm vg-0/root", root.Name)
	}
	wantFile(t, root.FS, "srv/root.txt", "root file\n")
	wantFile(t, root.FS, "boot/vmlinuz", "boot file\n")
	wantFile(t, root.FS, "var/lib/pkgs/db", "var file\n")
	wantFile(t, root.FS, "usr/bin/tool150", "150\n")
	if len(root.Notes) != 1 || !strings.Contains(root.Notes[0], "/missing") {
		t.Errorf("notes = %q, want one about the missing /missing filesystem", root.Notes)
	}
	var files int
	err := fs.WalkDir(root.FS, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			files++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files != 306 {
		t.Errorf("walked %d files, want 306", files)
	}
}

func TestNoRootFilesystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blank.img")
	if err := os.WriteFile(path, make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := Mount([]*Disk{d}); err == nil || !strings.Contains(err.Error(), "no Linux root filesystem") {
		t.Errorf("err = %v", err)
	}
}

func TestCompressedImageRejected(t *testing.T) {
	_, err := OpenFile(filepath.Join("testdata", "gpt.raw.gz"))
	if err == nil || !strings.Contains(err.Error(), "decompress") {
		t.Errorf("err = %v", err)
	}
}

func TestMapperName(t *testing.T) {
	for in, want := range map[string]string{
		"rhel-root":      "rhel/root",
		"vg--0-var":      "vg-0/var",
		"a--b-c--d":      "a-b/c-d",
		"centos-lv_swap": "centos/lv_swap",
	} {
		if got := mapperName(in); got != want {
			t.Errorf("mapperName(%q) = %q, want %q", in, got, want)
		}
	}
}
