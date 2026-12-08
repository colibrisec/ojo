package vm

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// FuzzDiskLayout feeds mutated disk images through the format, partition
// and LVM readers, which parse untrusted headers.
func FuzzDiskLayout(f *testing.F) {
	for _, name := range []string{"gpt.qcow2", "gpt-stream.vmdk", "gpt-sparse.vmdk", "gpt-dynamic.vhd", "gpt.vhdx", "gpt.vdi", "logical.raw"} {
		in, err := os.Open(filepath.Join("testdata", name+".gz"))
		if err != nil {
			f.Fatal(err)
		}
		zr, _ := gzip.NewReader(in)
		b, _ := io.ReadAll(io.LimitReader(zr, 1<<20))
		in.Close()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d := &Disk{}
		if err := d.open(bytes.NewReader(data), int64(len(data)), "fuzz", 0); err != nil {
			return
		}
		buf := make([]byte, 4096)
		for _, off := range []int64{0, 512, 1 << 20, d.Size - 4096, d.Size / 2} {
			if off >= 0 {
				d.ReadAt(buf, off)
			}
		}
		vols, err := partitions(d, d.Size, "fuzz")
		if err != nil {
			return
		}
		var pvs []lvmPV
		for _, v := range vols {
			if pv, ok := lvmLabel(v); ok {
				pvs = append(pvs, pv)
			}
		}
		lvs, _ := logicalVolumes(pvs)
		for _, v := range append(vols, lvs...) {
			v.r.ReadAt(buf, 0)
		}
	})
}
