package vm

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"testing"
)

// failAfter fails every read that reaches past limit.
type failAfter struct {
	r     *bytes.Reader
	limit int64
}

var errInjected = errors.New("injected read error")

func (f failAfter) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > f.limit {
		return 0, errInjected
	}
	return f.r.ReadAt(p, off)
}

// TestReadErrors cuts each fixture off at a range of offsets: opening,
// mounting and walking must fail cleanly rather than panic or hang.
func TestReadErrors(t *testing.T) {
	for _, name := range []string{"gpt.qcow2", "gpt-compressed.qcow2", "gpt-sparse.vmdk", "gpt-stream.vmdk", "gpt-dynamic.vhd", "gpt-fixed.vhd", "gpt.vhdx", "gpt.vdi", "gpt.ova", "logical.raw", "lvm.qcow2"} {
		data, err := os.ReadFile(fixture(t, name))
		if err != nil {
			t.Fatal(err)
		}
		for limit := int64(0); limit < int64(len(data)); limit = limit*2 + 256 {
			d := &Disk{Name: name}
			r := failAfter{bytes.NewReader(data), limit}
			if err := d.open(r, int64(len(data)), name, 0); err != nil {
				continue
			}
			root, err := Mount([]*Disk{d})
			if err != nil {
				continue
			}
			fs.WalkDir(root.FS, ".", func(path string, e fs.DirEntry, err error) error {
				if err == nil && e.Type().IsRegular() {
					fs.ReadFile(root.FS, path)
				}
				return nil
			})
		}
	}
}
