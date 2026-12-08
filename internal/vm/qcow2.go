package vm

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// QCOW2 (QEMU), versions 2 and 3: a two-level table maps each guest
// cluster to a host cluster, which may be deflate-compressed. Unallocated
// clusters read from the backing file if there is one, else as zeros.
type qcow2 struct {
	r           io.ReaderAt
	size        int64
	clusterBits uint32
	l1          []uint64
	backing     io.ReaderAt

	mu        sync.Mutex
	l2Cache   map[uint64][]uint64
	lastEntry uint64
	lastData  []byte
}

const (
	qcowOffsetMask   = 0x00fffffffffffe00
	qcowCompressed   = 1 << 62
	qcowZeroFlag     = 1
	maxL2CacheTables = 256
)

func openQCOW2(owner *Disk, r io.ReaderAt, fileSize int64, path string, depth int) (*qcow2, error) {
	hdr := make([]byte, 112)
	if err := readFull(r, hdr, 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	version := be.Uint32(hdr[4:])
	if version != 2 && version != 3 {
		return nil, fmt.Errorf("unsupported qcow2 version %d", version)
	}
	q := &qcow2{
		r:           r,
		size:        int64(be.Uint64(hdr[24:])),
		clusterBits: be.Uint32(hdr[20:]),
		l2Cache:     map[uint64][]uint64{},
	}
	if !validSize(q.size) {
		return nil, fmt.Errorf("invalid qcow2 disk size")
	}
	if q.clusterBits < 9 || q.clusterBits > 21 {
		return nil, fmt.Errorf("invalid qcow2 cluster size 2^%d", q.clusterBits)
	}
	if be.Uint32(hdr[32:]) != 0 {
		return nil, fmt.Errorf("encrypted qcow2 images are not supported")
	}
	if version == 3 {
		if incompat := be.Uint64(hdr[72:]); incompat&^0b11 != 0 {
			// bit 0 dirty and bit 1 corrupt don't change the layout;
			// external data files, compression types other than deflate
			// and extended L2 entries do.
			return nil, fmt.Errorf("unsupported qcow2 features (incompatible feature bits %#x)", incompat)
		}
	}
	l1Size := be.Uint32(hdr[36:])
	if l1Size > maxTableEntries || int64(l1Size)*8 > fileSize {
		return nil, fmt.Errorf("invalid qcow2 L1 table size")
	}
	raw := make([]byte, int(l1Size)*8)
	if err := readFull(r, raw, int64(be.Uint64(hdr[40:]))); err != nil {
		return nil, fmt.Errorf("reading qcow2 L1 table: %w", err)
	}
	q.l1 = make([]uint64, l1Size)
	for i := range q.l1 {
		q.l1[i] = be.Uint64(raw[i*8:])
	}
	if off, n := be.Uint64(hdr[8:]), be.Uint32(hdr[16:]); off != 0 && n > 0 {
		name := make([]byte, min(n, 1023))
		if err := readFull(r, name, int64(off)); err != nil {
			return nil, err
		}
		b, err := openBacking(owner, string(name), path, depth)
		if err != nil {
			return nil, err
		}
		q.backing = b
	}
	return q, nil
}

// openBacking opens a differencing image's parent, relative to the child.
// owner closes it.
func openBacking(owner *Disk, name, child string, depth int) (io.ReaderAt, error) {
	if !filepath.IsAbs(name) {
		name = filepath.Join(filepath.Dir(child), name)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("opening backing file: %w", err)
	}
	owner.closers = append(owner.closers, f)
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	d := &Disk{}
	if err := d.open(f, st.Size(), name, depth+1); err != nil {
		owner.closers = append(owner.closers, d.closers...)
		return nil, fmt.Errorf("backing file %s: %w", name, err)
	}
	owner.closers = append(owner.closers, d.closers...)
	return d, nil
}

func (q *qcow2) ReadAt(p []byte, off int64) (int, error) {
	br := blockReader{size: q.size, blockSize: 1 << q.clusterBits, read: q.readCluster}
	return br.ReadAt(p, off)
}

func (q *qcow2) readCluster(p []byte, idx, in int64) error {
	clusterSize := int64(1) << q.clusterBits
	l2Entries := clusterSize / 8
	l1i, l2i := idx/l2Entries, idx%l2Entries
	var entry uint64
	if l1i < int64(len(q.l1)) {
		if l2off := q.l1[l1i] & qcowOffsetMask; l2off != 0 {
			l2, err := q.l2Table(l2off)
			if err != nil {
				return err
			}
			entry = l2[l2i]
		}
	}
	switch {
	case entry&qcowCompressed != 0:
		data, err := q.compressedCluster(entry)
		if err != nil {
			return err
		}
		copy(p, data[in:])
		return nil
	case entry&qcowZeroFlag != 0:
		clear(p)
		return nil
	case entry&qcowOffsetMask != 0:
		return readFull(q.r, p, int64(entry&qcowOffsetMask)+in)
	case q.backing != nil:
		return readFull(q.backing, p, idx*clusterSize+in)
	}
	clear(p)
	return nil
}

func (q *qcow2) l2Table(off uint64) ([]uint64, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if t, ok := q.l2Cache[off]; ok {
		return t, nil
	}
	raw := make([]byte, 1<<q.clusterBits)
	if err := readFull(q.r, raw, int64(off)); err != nil {
		return nil, fmt.Errorf("reading qcow2 L2 table: %w", err)
	}
	t := make([]uint64, len(raw)/8)
	for i := range t {
		t[i] = binary.BigEndian.Uint64(raw[i*8:])
	}
	if len(q.l2Cache) >= maxL2CacheTables {
		clear(q.l2Cache)
	}
	q.l2Cache[off] = t
	return t, nil
}

func (q *qcow2) compressedCluster(entry uint64) ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if entry == q.lastEntry && q.lastData != nil {
		return q.lastData, nil
	}
	clusterSize := 1 << q.clusterBits
	x := 62 - (q.clusterBits - 8)
	off := int64(entry & (1<<x - 1))
	sectors := int64((entry>>x)&(1<<(q.clusterBits-8)-1)) + 1
	n := sectors*512 - off%512
	comp := make([]byte, n)
	if err := readFull(q.r, comp, off); err != nil {
		return nil, err
	}
	out := make([]byte, clusterSize)
	_, err := io.ReadFull(flate.NewReader(bytes.NewReader(comp)), out)
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("decompressing qcow2 cluster: %w", err)
	}
	q.lastEntry, q.lastData = entry, out
	return out, nil
}
