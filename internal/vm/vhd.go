package vm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// VHD (Hyper-V, Azure, VirtualPC): a 512-byte footer, plus for dynamic
// disks a block allocation table of sector offsets. Fixed disks are raw
// data followed by the footer.
type vhd struct {
	r         io.ReaderAt
	size      int64
	blockSize int64
	bitmap    int64 // bytes of sector bitmap before each block's data
	bat       []uint32
}

// maxTableEntries bounds the block tables read from image headers: 2^24
// entries map 32 TiB in 2 MiB blocks.
const maxTableEntries = 1 << 24

const (
	vhdFixed        = 2
	vhdDynamic      = 3
	vhdDifferencing = 4
)

// openVHD returns ok=false if r has no VHD footer.
func openVHD(r io.ReaderAt, fileSize int64) (*vhd, bool, error) {
	if fileSize < 512 {
		return nil, false, nil
	}
	footer := make([]byte, 512)
	if err := readFull(r, footer, fileSize-512); err != nil || !bytes.HasPrefix(footer, vhdCookie) {
		// Disks whose size isn't a multiple of 512 store a 511-byte footer.
		if err := readFull(r, footer[:511], fileSize-511); err != nil || !bytes.HasPrefix(footer, vhdCookie) {
			if err := readFull(r, footer, 0); err != nil || !bytes.HasPrefix(footer, vhdCookie) {
				return nil, false, nil
			}
		}
	}
	be := binary.BigEndian
	v := &vhd{r: r, size: int64(be.Uint64(footer[48:]))}
	if !validSize(v.size) {
		return nil, true, fmt.Errorf("invalid VHD disk size")
	}
	switch typ := be.Uint32(footer[60:]); typ {
	case vhdFixed:
		v.size = min(v.size, fileSize-512)
		return v, true, nil
	case vhdDynamic:
	case vhdDifferencing:
		return nil, true, fmt.Errorf("differencing VHDs are not supported; merge it into its parent first")
	default:
		return nil, true, fmt.Errorf("unknown VHD disk type %d", typ)
	}
	dyn := make([]byte, 1024)
	if err := readFull(r, dyn, int64(be.Uint64(footer[16:]))); err != nil {
		return nil, true, err
	}
	if !bytes.HasPrefix(dyn, []byte("cxsparse")) {
		return nil, true, fmt.Errorf("missing VHD dynamic disk header")
	}
	entries := be.Uint32(dyn[28:])
	v.blockSize = int64(be.Uint32(dyn[32:]))
	if v.blockSize == 0 || v.blockSize%512 != 0 || entries > maxTableEntries || int64(entries)*4 > fileSize {
		return nil, true, fmt.Errorf("invalid VHD dynamic disk header")
	}
	v.bitmap = (v.blockSize/512/8 + 511) / 512 * 512
	raw := make([]byte, int(entries)*4)
	if err := readFull(r, raw, int64(be.Uint64(dyn[16:]))); err != nil {
		return nil, true, fmt.Errorf("reading VHD block table: %w", err)
	}
	v.bat = make([]uint32, entries)
	for i := range v.bat {
		v.bat[i] = be.Uint32(raw[i*4:])
	}
	return v, true, nil
}

func (v *vhd) ReadAt(p []byte, off int64) (int, error) {
	if v.bat == nil {
		if off >= v.size {
			return 0, io.EOF
		}
		if rem := v.size - off; int64(len(p)) > rem {
			n, err := v.r.ReadAt(p[:rem], off)
			if err == nil {
				err = io.EOF
			}
			return n, err
		}
		return v.r.ReadAt(p, off)
	}
	br := blockReader{size: v.size, blockSize: v.blockSize, read: func(p []byte, idx, in int64) error {
		if idx >= int64(len(v.bat)) || v.bat[idx] == 0xffffffff {
			clear(p)
			return nil
		}
		return readFull(v.r, p, int64(v.bat[idx])*512+v.bitmap+in)
	}}
	return br.ReadAt(p, off)
}

// VHDX (Hyper-V): a region table locates the block allocation table and
// the metadata (block size, disk size, sector size). Sector-bitmap entries
// are interleaved into the BAT every chunkRatio payload blocks.
type vhdx struct {
	r          io.ReaderAt
	size       int64
	blockSize  int64
	chunkRatio int64
	bat        []uint64
}

var (
	vhdxBATRegion      = guid("2DC27766-F623-4200-9D64-115E9BFD4A08")
	vhdxMetadataRegion = guid("8B7CA206-4790-4B9A-B8FE-575F050F886E")
	vhdxFileParams     = guid("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
	vhdxDiskSize       = guid("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
	vhdxSectorSize     = guid("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
)

const (
	vhdxBlockFullyPresent = 6
	vhdxBlockPartially    = 7
)

func openVHDX(r io.ReaderAt, fileSize int64) (*vhdx, error) {
	le := binary.LittleEndian
	regions := make([]byte, 64<<10)
	if err := readFull(r, regions, 192<<10); err != nil {
		return nil, err
	}
	if string(regions[:4]) != "regi" {
		return nil, fmt.Errorf("missing VHDX region table")
	}
	var batOff, batLen, metaOff int64 = -1, 0, -1
	count := int(le.Uint32(regions[8:]))
	for i := 0; i < count && 16+(i+1)*32 <= len(regions); i++ {
		e := regions[16+i*32:]
		switch [16]byte(e[:16]) {
		case vhdxBATRegion:
			batOff, batLen = int64(le.Uint64(e[16:])), int64(le.Uint32(e[24:]))
		case vhdxMetadataRegion:
			metaOff = int64(le.Uint64(e[16:]))
		}
	}
	if batOff < 0 || metaOff < 0 || batLen > fileSize || batLen > 8*maxTableEntries {
		return nil, fmt.Errorf("VHDX region table has no BAT or metadata region")
	}
	meta := make([]byte, 64<<10)
	if err := readFull(r, meta, metaOff); err != nil {
		return nil, err
	}
	if string(meta[:8]) != "metadata" {
		return nil, fmt.Errorf("missing VHDX metadata table")
	}
	v := &vhdx{r: r}
	var sectorSize int64
	item := func(off uint32, n int) []byte {
		b := make([]byte, n)
		if readFull(r, b, metaOff+int64(off)) != nil {
			return make([]byte, n)
		}
		return b
	}
	for i := 0; i < int(le.Uint16(meta[10:])) && 32+(i+1)*32 <= len(meta); i++ {
		e := meta[32+i*32:]
		off := le.Uint32(e[16:])
		switch [16]byte(e[:16]) {
		case vhdxFileParams:
			b := item(off, 8)
			v.blockSize = int64(le.Uint32(b))
			if le.Uint32(b[4:])&2 != 0 {
				return nil, fmt.Errorf("differencing VHDXs are not supported; merge it into its parent first")
			}
		case vhdxDiskSize:
			v.size = int64(le.Uint64(item(off, 8)))
		case vhdxSectorSize:
			sectorSize = int64(le.Uint32(item(off, 4)))
		}
	}
	if v.blockSize <= 0 || sectorSize <= 0 || !validSize(v.size) {
		return nil, fmt.Errorf("incomplete VHDX metadata")
	}
	v.chunkRatio = (1 << 23) * sectorSize / v.blockSize
	raw := make([]byte, batLen)
	if err := readFull(r, raw, batOff); err != nil {
		return nil, fmt.Errorf("reading VHDX BAT: %w", err)
	}
	v.bat = make([]uint64, batLen/8)
	for i := range v.bat {
		v.bat[i] = le.Uint64(raw[i*8:])
	}
	return v, nil
}

func (v *vhdx) ReadAt(p []byte, off int64) (int, error) {
	br := blockReader{size: v.size, blockSize: v.blockSize, read: func(p []byte, idx, in int64) error {
		i := idx + idx/v.chunkRatio
		if i >= int64(len(v.bat)) {
			clear(p)
			return nil
		}
		e := v.bat[i]
		if state := e & 7; state != vhdxBlockFullyPresent && state != vhdxBlockPartially {
			clear(p)
			return nil
		}
		return readFull(v.r, p, int64(e>>20)<<20+in)
	}}
	return br.ReadAt(p, off)
}

// guid encodes a GUID string the way Microsoft formats store it: the first
// three fields little-endian.
func guid(s string) [16]byte {
	var b [16]byte
	hex := func(c byte) byte {
		switch {
		case c >= '0' && c <= '9':
			return c - '0'
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10
		default:
			return c - 'A' + 10
		}
	}
	var raw []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '-' {
			continue
		}
		raw = append(raw, hex(s[i])<<4|hex(s[i+1]))
		i++
	}
	copy(b[:], raw)
	b[0], b[1], b[2], b[3] = raw[3], raw[2], raw[1], raw[0]
	b[4], b[5] = raw[5], raw[4]
	b[6], b[7] = raw[7], raw[6]
	return b
}

// VDI (VirtualBox): a block map of indexes into the data area.
type vdi struct {
	r         io.ReaderAt
	size      int64
	blockSize int64
	extra     int64
	dataOff   int64
	blocks    []uint32
}

func openVDI(r io.ReaderAt) (*vdi, error) {
	hdr := make([]byte, 400)
	if err := readFull(r, hdr, 0); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	switch typ := le.Uint32(hdr[76:]); typ {
	case 1, 2: // normal (dynamic), fixed
	case 4:
		return nil, fmt.Errorf("differencing VDIs are not supported; clone it to a full disk first")
	default:
		return nil, fmt.Errorf("unsupported VDI image type %d", typ)
	}
	v := &vdi{
		r:         r,
		size:      int64(le.Uint64(hdr[368:])),
		blockSize: int64(le.Uint32(hdr[376:])),
		extra:     int64(le.Uint32(hdr[380:])),
		dataOff:   int64(le.Uint32(hdr[344:])),
	}
	n := le.Uint32(hdr[384:])
	if v.blockSize <= 0 || v.extra < 0 || !validSize(v.size) || n > maxTableEntries || int64(n)*v.blockSize < v.size {
		return nil, fmt.Errorf("invalid VDI header")
	}
	raw := make([]byte, int(n)*4)
	if err := readFull(r, raw, int64(le.Uint32(hdr[340:]))); err != nil {
		return nil, fmt.Errorf("reading VDI block map: %w", err)
	}
	v.blocks = make([]uint32, n)
	for i := range v.blocks {
		v.blocks[i] = le.Uint32(raw[i*4:])
	}
	return v, nil
}

func (v *vdi) ReadAt(p []byte, off int64) (int, error) {
	br := blockReader{size: v.size, blockSize: v.blockSize, read: func(p []byte, idx, in int64) error {
		if idx >= int64(len(v.blocks)) || v.blocks[idx] >= 0xfffffffe {
			clear(p)
			return nil
		}
		return readFull(v.r, p, v.dataOff+int64(v.blocks[idx])*(v.blockSize+v.extra)+v.extra+in)
	}}
	return br.ReadAt(p, off)
}
