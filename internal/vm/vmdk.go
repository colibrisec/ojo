package vm

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Sparse VMDK extents (monolithicSparse, twoGbMaxExtentSparse and
// streamOptimized, the format AWS and OVAs export): a grain directory of
// grain tables of grain offsets. streamOptimized grains are
// zlib-compressed and the directory may sit in a footer.
type sparseVMDK struct {
	r          io.ReaderAt
	size       int64
	grain      int64 // bytes
	gtEntries  int64
	gd         []uint32
	compressed bool

	mu      sync.Mutex
	gtCache map[uint32][]uint32
	lastSec uint32
	last    []byte
}

const gdAtEnd = 0xffffffffffffffff

func openSparseVMDK(r io.ReaderAt, fileSize int64) (*sparseVMDK, error) {
	hdr := make([]byte, 512)
	if err := readFull(r, hdr, 0); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	if le.Uint64(hdr[56:]) == gdAtEnd {
		if fileSize < 1536 {
			return nil, fmt.Errorf("truncated streamOptimized VMDK")
		}
		if err := readFull(r, hdr, fileSize-1024); err != nil {
			return nil, err
		}
		if !bytes.HasPrefix(hdr, vmdkMagic) {
			return nil, fmt.Errorf("streamOptimized VMDK footer not found")
		}
	}
	v := &sparseVMDK{
		r:          r,
		size:       int64(le.Uint64(hdr[12:])) * 512,
		grain:      int64(le.Uint64(hdr[20:])) * 512,
		gtEntries:  int64(le.Uint32(hdr[44:])),
		compressed: le.Uint32(hdr[8:])&(1<<16) != 0,
		gtCache:    map[uint32][]uint32{},
	}
	if !validSize(v.size) || v.grain <= 0 || v.grain > 16<<20 || v.gtEntries == 0 || v.gtEntries > 1<<16 {
		return nil, fmt.Errorf("invalid VMDK header")
	}
	if alg := le.Uint16(hdr[77:]); v.compressed && alg != 1 {
		return nil, fmt.Errorf("unsupported VMDK compression algorithm %d", alg)
	}
	n := (v.size + v.grain*v.gtEntries - 1) / (v.grain * v.gtEntries)
	if n > maxTableEntries || n*4 > fileSize {
		return nil, fmt.Errorf("invalid VMDK grain directory size")
	}
	raw := make([]byte, n*4)
	if err := readFull(r, raw, int64(le.Uint64(hdr[56:]))*512); err != nil {
		return nil, fmt.Errorf("reading VMDK grain directory: %w", err)
	}
	v.gd = make([]uint32, n)
	for i := range v.gd {
		v.gd[i] = le.Uint32(raw[i*4:])
	}
	return v, nil
}

func (v *sparseVMDK) Size() int64 { return v.size }

func (v *sparseVMDK) ReadAt(p []byte, off int64) (int, error) {
	br := blockReader{size: v.size, blockSize: v.grain, read: v.readGrain}
	return br.ReadAt(p, off)
}

func (v *sparseVMDK) readGrain(p []byte, idx, in int64) error {
	gdi, gti := idx/v.gtEntries, idx%v.gtEntries
	if gdi >= int64(len(v.gd)) || v.gd[gdi] == 0 {
		clear(p)
		return nil
	}
	gt, err := v.table(v.gd[gdi])
	if err != nil {
		return err
	}
	sec := gt[gti]
	if sec <= 1 { // 0 unallocated, 1 zeroed
		clear(p)
		return nil
	}
	if !v.compressed {
		return readFull(v.r, p, int64(sec)*512+in)
	}
	data, err := v.compressedGrain(sec)
	if err != nil {
		return err
	}
	copy(p, data[in:])
	return nil
}

func (v *sparseVMDK) table(sec uint32) ([]uint32, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if t, ok := v.gtCache[sec]; ok {
		return t, nil
	}
	raw := make([]byte, v.gtEntries*4)
	if err := readFull(v.r, raw, int64(sec)*512); err != nil {
		return nil, fmt.Errorf("reading VMDK grain table: %w", err)
	}
	t := make([]uint32, v.gtEntries)
	for i := range t {
		t[i] = binary.LittleEndian.Uint32(raw[i*4:])
	}
	if len(v.gtCache) >= 4096 {
		clear(v.gtCache)
	}
	v.gtCache[sec] = t
	return t, nil
}

func (v *sparseVMDK) compressedGrain(sec uint32) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if sec == v.lastSec && v.last != nil {
		return v.last, nil
	}
	marker := make([]byte, 12)
	if err := readFull(v.r, marker, int64(sec)*512); err != nil {
		return nil, err
	}
	n := int64(binary.LittleEndian.Uint32(marker[8:]))
	if n > 2*v.grain+1024 {
		return nil, fmt.Errorf("invalid VMDK compressed grain size")
	}
	comp := make([]byte, n)
	if err := readFull(v.r, comp, int64(sec)*512+12); err != nil {
		return nil, err
	}
	zr, err := zlib.NewReader(bytes.NewReader(comp))
	if err != nil {
		return nil, fmt.Errorf("decompressing VMDK grain: %w", err)
	}
	out := make([]byte, v.grain)
	if _, err := io.ReadFull(zr, out); err != nil && err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("decompressing VMDK grain: %w", err)
	}
	v.lastSec, v.last = sec, out
	return out, nil
}

// openVMDKDescriptor opens a text descriptor's extents (FLAT, VMFS, SPARSE,
// ZERO) from the files next to it, as one disk.
func (d *Disk) openVMDKDescriptor(r io.ReaderAt, size int64, path string, depth int) (io.ReaderAt, int64, error) {
	if size > 1<<20 {
		return nil, 0, fmt.Errorf("VMDK descriptor too large")
	}
	text := make([]byte, size)
	if err := readFull(r, text, 0); err != nil {
		return nil, 0, err
	}
	var c concat
	sc := bufio.NewScanner(bytes.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "parentFileNameHint") {
			return nil, 0, fmt.Errorf("VMDK snapshots (delta disks) are not supported; consolidate the disk first")
		}
		f := strings.Fields(line)
		if len(f) < 3 || (f[0] != "RW" && f[0] != "RDONLY" && f[0] != "NOACCESS") {
			continue
		}
		sectors, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			continue
		}
		n := sectors * 512
		if f[2] == "ZERO" {
			c.add(zeroReader{}, n)
			continue
		}
		if len(f) < 4 {
			return nil, 0, fmt.Errorf("VMDK extent %q has no file", line)
		}
		name := strings.Trim(strings.Join(f[3:], " "), `"`)
		var offset int64
		if i := strings.LastIndex(line, `"`); i >= 0 {
			if rest := strings.Fields(line[i+1:]); len(rest) > 0 {
				offset, _ = strconv.ParseInt(rest[0], 10, 64)
			}
			name = line[strings.Index(line, `"`)+1 : i]
		}
		ef, err := os.Open(filepath.Join(filepath.Dir(path), name))
		if err != nil {
			return nil, 0, fmt.Errorf("opening VMDK extent: %w", err)
		}
		d.closers = append(d.closers, ef)
		switch f[2] {
		case "FLAT", "VMFS":
			c.add(io.NewSectionReader(ef, offset*512, n), n)
		case "SPARSE", "VMFSSPARSE":
			st, err := ef.Stat()
			if err != nil {
				return nil, 0, err
			}
			sv, err := openSparseVMDK(ef, st.Size())
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", name, err)
			}
			c.add(sv, n)
		default:
			return nil, 0, fmt.Errorf("unsupported VMDK extent type %s", f[2])
		}
	}
	if len(c.parts) == 0 {
		return nil, 0, fmt.Errorf("VMDK descriptor lists no extents")
	}
	return &c, c.size, nil
}

// concat joins readers end to end.
type concat struct {
	parts []concatPart
	size  int64
}

type concatPart struct {
	r          io.ReaderAt
	start, len int64
}

func (c *concat) add(r io.ReaderAt, n int64) {
	c.parts = append(c.parts, concatPart{r, c.size, n})
	c.size += n
}

func (c *concat) ReadAt(p []byte, off int64) (int, error) {
	if off >= c.size {
		return 0, io.EOF
	}
	n := 0
	for _, part := range c.parts {
		if n == len(p) {
			break
		}
		cur := off + int64(n)
		if cur >= part.start+part.len || cur < part.start {
			continue
		}
		chunk := min(int64(len(p)-n), part.start+part.len-cur)
		if err := readFull(part.r, p[n:n+int(chunk)], cur-part.start); err != nil {
			return n, err
		}
		n += int(chunk)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
