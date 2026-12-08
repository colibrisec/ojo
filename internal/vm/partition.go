package vm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// volume is a byte range on a disk that may hold a filesystem: a
// partition, a logical volume, or a whole unpartitioned disk.
type volume struct {
	r        io.ReaderAt
	size     int64
	name     string // e.g. "disk.vmdk p2", "lvm rhel/root"
	partUUID string // GPT unique partition GUID, lowercase
}

// partitions lists a disk's partitions from its GPT or MBR, or the whole
// disk if it has neither.
func partitions(r io.ReaderAt, size int64, name string) ([]volume, error) {
	lba := make([]byte, 512)
	if err := readFull(r, lba, 0); err != nil {
		return nil, err
	}
	if lba[510] != 0x55 || lba[511] != 0xaa {
		return []volume{{r: r, size: size, name: name}}, nil
	}
	for _, sector := range []int64{512, 4096} {
		hdr := make([]byte, 92)
		if err := readFull(r, hdr, sector); err == nil && bytes.HasPrefix(hdr, []byte("EFI PART")) {
			return gptPartitions(r, size, name, hdr, sector)
		}
	}
	vols := mbrPartitions(r, size, name, lba)
	if len(vols) == 0 && !hasPartitionEntries(lba) {
		// A boot sector with no partition table, e.g. a filesystem
		// written to the whole disk.
		return []volume{{r: r, size: size, name: name}}, nil
	}
	return vols, nil
}

func hasPartitionEntries(mbr []byte) bool {
	for i := range 4 {
		if mbr[446+i*16+4] != 0 {
			return true
		}
	}
	return false
}

func gptPartitions(r io.ReaderAt, size int64, name string, hdr []byte, sector int64) ([]volume, error) {
	le := binary.LittleEndian
	start := int64(le.Uint64(hdr[72:])) * sector
	count := int64(le.Uint32(hdr[80:]))
	entrySize := int64(le.Uint32(hdr[84:]))
	if entrySize < 56 || entrySize > 4096 || count > 4096 {
		return nil, fmt.Errorf("invalid GPT header")
	}
	table := make([]byte, count*entrySize)
	if err := readFull(r, table, start); err != nil {
		return nil, fmt.Errorf("reading GPT: %w", err)
	}
	var vols []volume
	for i := range count {
		e := table[i*entrySize:]
		if bytes.Equal(e[:16], make([]byte, 16)) {
			continue
		}
		first, last := int64(le.Uint64(e[32:]))*sector, (int64(le.Uint64(e[40:]))+1)*sector
		if first >= last || first >= size {
			continue
		}
		vols = append(vols, volume{
			r:        io.NewSectionReader(r, first, min(last, size)-first),
			size:     min(last, size) - first,
			name:     fmt.Sprintf("%s p%d", name, i+1),
			partUUID: guidString(e[16:32]),
		})
	}
	return vols, nil
}

func mbrPartitions(r io.ReaderAt, size int64, name string, mbr []byte) []volume {
	le := binary.LittleEndian
	var vols []volume
	add := func(start, n int64, num int) {
		if n <= 0 || start >= size {
			return
		}
		n = min(n, size-start)
		vols = append(vols, volume{r: io.NewSectionReader(r, start, n), size: n, name: fmt.Sprintf("%s p%d", name, num)})
	}
	for i := range 4 {
		e := mbr[446+i*16:]
		typ, start, n := e[4], int64(le.Uint32(e[8:]))*512, int64(le.Uint32(e[12:]))*512
		switch typ {
		case 0:
		case 0x05, 0x0f, 0x85:
			// Extended partition: a chain of EBRs, each describing one
			// logical partition and the next EBR.
			ebr := start
			for num := 5; num < 128; num++ {
				b := make([]byte, 512)
				if readFull(r, b, ebr) != nil || b[510] != 0x55 || b[511] != 0xaa {
					break
				}
				add(ebr+int64(le.Uint32(b[446+8:]))*512, int64(le.Uint32(b[446+12:]))*512, num)
				next := int64(le.Uint32(b[462+8:])) * 512
				if b[462+4] == 0 || next == 0 {
					break
				}
				ebr = start + next
			}
		default:
			add(start, n, i+1)
		}
	}
	return vols
}

// guidString formats a mixed-endian on-disk GUID.
func guidString(b []byte) string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}
