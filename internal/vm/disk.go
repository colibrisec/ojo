// Package vm reads virtual machine disks -- local disk images and Amazon
// EBS snapshots -- down to the Linux filesystems on them, without mounting
// anything or needing root.
package vm

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Disk is a virtual disk's contents as a flat byte range.
type Disk struct {
	io.ReaderAt
	Size   int64
	Format string
	Name   string

	closers []io.Closer
}

func (d *Disk) Close() error {
	var first error
	for _, c := range d.closers {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// OpenFile opens a disk image: raw, VMDK, OVA, QCOW2, VHD, VHDX or VDI.
func OpenFile(path string) (*Disk, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.IsDir() {
		f.Close()
		return nil, fmt.Errorf("%s is a directory; use ojo fs to scan a directory", path)
	}
	d := &Disk{Name: path, closers: []io.Closer{f}}
	if err := d.open(f, st.Size(), path, 0); err != nil {
		d.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}

const maxNesting = 4

var (
	qcowMagic = []byte("QFI\xfb")
	vhdxMagic = []byte("vhdxfile")
	vhdCookie = []byte("conectix")
	vmdkMagic = []byte("KDMV")
	vdiMagic  = []byte{0x7f, 0x10, 0xda, 0xbe}
	gzipMagic = []byte{0x1f, 0x8b}
	xzMagic   = []byte{0xfd, '7', 'z', 'X', 'Z', 0}
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// open detects r's format and sets d to its virtual contents. path names
// the file r came from, for formats that reference sibling files.
func (d *Disk) open(r io.ReaderAt, size int64, path string, depth int) error {
	if depth > maxNesting {
		return fmt.Errorf("disk images nested too deeply")
	}
	head := make([]byte, 512)
	n, _ := r.ReadAt(head, 0)
	head = head[:n]
	set := func(ra io.ReaderAt, sz int64, format string) error {
		d.ReaderAt, d.Size, d.Format = ra, sz, format
		return nil
	}
	switch {
	case bytes.HasPrefix(head, qcowMagic):
		q, err := openQCOW2(d, r, size, path, depth)
		if err != nil {
			return err
		}
		return set(q, q.size, "qcow2")
	case bytes.HasPrefix(head, vhdxMagic):
		v, err := openVHDX(r, size)
		if err != nil {
			return err
		}
		return set(v, v.size, "vhdx")
	case bytes.HasPrefix(head, vmdkMagic):
		v, err := openSparseVMDK(r, size)
		if err != nil {
			return err
		}
		return set(v, v.Size(), "vmdk")
	case bytes.HasPrefix(head, []byte("# Disk DescriptorFile")):
		ra, sz, err := d.openVMDKDescriptor(r, size, path, depth)
		if err != nil {
			return err
		}
		return set(ra, sz, "vmdk")
	case len(head) >= 0x48 && bytes.Equal(head[0x40:0x44], vdiMagic):
		v, err := openVDI(r)
		if err != nil {
			return err
		}
		return set(v, v.size, "vdi")
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return d.openOVA(r, size, path, depth)
	case bytes.HasPrefix(head, gzipMagic), bytes.HasPrefix(head, xzMagic), bytes.HasPrefix(head, zstdMagic):
		return fmt.Errorf("compressed disk image; decompress it first")
	}
	if v, ok, err := openVHD(r, size); ok {
		if err != nil {
			return err
		}
		return set(v, v.size, "vhd")
	}
	return set(r, size, "raw")
}

// openOVA opens the first disk inside an OVA (a tar of an OVF descriptor
// and its disks). Tar stores entries uncompressed, so the disk is read in
// place.
func (d *Disk) openOVA(r io.ReaderAt, size int64, path string, depth int) error {
	cr := &countingReader{r: io.NewSectionReader(r, 0, size)}
	tr := tar.NewReader(cr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("no disk image found in the OVA")
		}
		if err != nil {
			return fmt.Errorf("reading OVA: %w", err)
		}
		ext := strings.ToLower(filepath.Ext(hdr.Name))
		if hdr.Typeflag != tar.TypeReg || (ext != ".vmdk" && ext != ".img" && ext != ".raw" && ext != ".qcow2" && ext != ".vhd" && ext != ".vhdx") {
			continue
		}
		if err := d.open(io.NewSectionReader(r, cr.n, hdr.Size), hdr.Size, path, depth+1); err != nil {
			return fmt.Errorf("%s in the OVA: %w", hdr.Name, err)
		}
		d.Format = "ova/" + d.Format
		return nil
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// maxDiskSize bounds the virtual size an image header may claim: 1 PiB.
const maxDiskSize = 1 << 50

func validSize(n int64) bool { return n > 0 && n <= maxDiskSize }

// zeroReader reads as zeros, for unallocated regions.
type zeroReader struct{}

func (zeroReader) ReadAt(p []byte, _ int64) (int, error) {
	clear(p)
	return len(p), nil
}

// blockReader serves ReadAt from fixed-size blocks, so formats only map
// one block at a time.
type blockReader struct {
	size      int64
	blockSize int64
	// read fills p (at most one block, starting at off within block idx).
	read func(p []byte, idx, off int64) error
}

func (b *blockReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset")
	}
	if off >= b.size {
		return 0, io.EOF
	}
	n := 0
	var err error
	if rem := b.size - off; int64(len(p)) > rem {
		p, err = p[:rem], io.EOF
	}
	for n < len(p) {
		idx, in := (off+int64(n))/b.blockSize, (off+int64(n))%b.blockSize
		chunk := min(int64(len(p)-n), b.blockSize-in)
		if e := b.read(p[n:n+int(chunk)], idx, in); e != nil {
			return n, e
		}
		n += int(chunk)
	}
	return n, err
}

// readFull reads exactly len(p) bytes at off, treating a short read past
// the end of a backing file as zeros.
func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == io.EOF {
		clear(p[n:])
		return nil
	}
	return err
}
