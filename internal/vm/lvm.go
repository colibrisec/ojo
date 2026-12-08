package vm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// LVM2: a physical volume's label points at a text metadata area that
// describes its volume group's logical volumes as runs of extents. Linear
// and single-stripe segments are mapped; thin and RAID volumes are not.

type lvmPV struct {
	vol  volume
	uuid string // without dashes
	meta string
}

// lvmLabel returns the PV on vol, or ok=false if vol isn't one.
func lvmLabel(vol volume) (lvmPV, bool) {
	head := make([]byte, 4*512)
	if err := readFull(vol.r, head, 0); err != nil {
		return lvmPV{}, false
	}
	le := binary.LittleEndian
	for s := range 4 {
		lbl := head[s*512 : (s+1)*512]
		if !bytes.HasPrefix(lbl, []byte("LABELONE")) || string(lbl[24:32]) != "LVM2 001" {
			continue
		}
		off := le.Uint32(lbl[20:])
		if off < 32 || off > 512-56 {
			continue
		}
		pvh := lbl[off:]
		pv := lvmPV{vol: vol, uuid: string(pvh[:32])}
		p := 40
		for p+16 <= len(pvh) && le.Uint64(pvh[p:]) != 0 { // data areas
			p += 16
		}
		p += 16
		for p+16 <= len(pvh) && le.Uint64(pvh[p:]) != 0 { // metadata areas
			meta, err := lvmMetadata(vol.r, int64(le.Uint64(pvh[p:])))
			if err == nil && meta != "" {
				pv.meta = meta
				break
			}
			p += 16
		}
		// A PV may carry no metadata copy; another PV of its VG does.
		return pv, true
	}
	return lvmPV{}, false
}

func lvmMetadata(r io.ReaderAt, mdaStart int64) (string, error) {
	hdr := make([]byte, 512)
	if err := readFull(r, hdr, mdaStart); err != nil {
		return "", err
	}
	if string(hdr[4:20]) != " LVM2 x[5A%r0N*>" {
		return "", fmt.Errorf("bad LVM metadata area")
	}
	le := binary.LittleEndian
	mdaSize := int64(le.Uint64(hdr[32:]))
	off, n := int64(le.Uint64(hdr[40:])), int64(le.Uint64(hdr[48:]))
	if n == 0 || n > 64<<20 || off >= mdaSize {
		return "", fmt.Errorf("empty LVM metadata area")
	}
	buf := make([]byte, n)
	if first := min(n, mdaSize-off); first < n {
		// The text wraps around the circular buffer after the header.
		if err := readFull(r, buf[:first], mdaStart+off); err != nil {
			return "", err
		}
		if err := readFull(r, buf[first:], mdaStart+512); err != nil {
			return "", err
		}
	} else if err := readFull(r, buf, mdaStart+off); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(buf, "\x00")), nil
}

// logicalVolumes maps the LVs of every VG whose PVs are all present.
func logicalVolumes(pvs []lvmPV) ([]volume, []string) {
	byUUID := map[string]lvmPV{}
	for _, pv := range pvs {
		byUUID[pv.uuid] = pv
	}
	var vols []volume
	var notes []string
	seen := map[string]bool{}
	for _, pv := range pvs {
		if pv.meta == "" {
			continue
		}
		cfg, err := parseLVMConfig(pv.meta)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: unreadable LVM metadata: %v", pv.vol.name, err))
			continue
		}
		for vgName, v := range cfg {
			vg, ok := v.(lvmSection)
			if !ok || seen[vgName] {
				continue
			}
			seen[vgName] = true
			vs, ns := vgVolumes(vgName, vg, byUUID)
			vols = append(vols, vs...)
			notes = append(notes, ns...)
		}
	}
	if len(pvs) > 0 && len(seen) == 0 && len(notes) == 0 {
		notes = append(notes, "LVM physical volumes found, but none has readable metadata")
	}
	return vols, notes
}

func vgVolumes(vgName string, vg lvmSection, byUUID map[string]lvmPV) ([]volume, []string) {
	extent := vg.int("extent_size") * 512
	type pvRef struct {
		pv      lvmPV
		peStart int64
		ok      bool
	}
	refs := map[string]pvRef{}
	pvSec, _ := vg["physical_volumes"].(lvmSection)
	for name, v := range pvSec {
		s, _ := v.(lvmSection)
		pv, ok := byUUID[strings.ReplaceAll(s.str("id"), "-", "")]
		refs[name] = pvRef{pv: pv, peStart: s.int("pe_start") * 512, ok: ok}
	}
	var vols []volume
	var notes []string
	lvSec, _ := vg["logical_volumes"].(lvmSection)
	names := make([]string, 0, len(lvSec))
	for name := range lvSec {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		lv, _ := lvSec[name].(lvmSection)
		if !lv.hasFlag("status", "VISIBLE") {
			continue
		}
		var c concat
		problem := ""
		for i := 1; i <= int(lv.int("segment_count")); i++ {
			seg, _ := lv["segment"+strconv.Itoa(i)].(lvmSection)
			stripes, _ := seg["stripes"].([]any)
			if seg.str("type") != "striped" || seg.int("stripe_count") != 1 || len(stripes) != 2 {
				problem = fmt.Sprintf("%s segments are not supported", seg.str("type"))
				break
			}
			pvName, _ := stripes[0].(string)
			startExt, _ := stripes[1].(int64)
			ref, ok := refs[pvName]
			if !ok || !ref.ok {
				problem = "its physical volume is on a disk that wasn't scanned"
				break
			}
			off := ref.peStart + startExt*extent
			n := seg.int("extent_count") * extent
			c.add(io.NewSectionReader(ref.pv.vol.r, off, n), n)
		}
		lvName := vgName + "/" + name
		if problem != "" {
			notes = append(notes, fmt.Sprintf("skipped logical volume %s: %s", lvName, problem))
			continue
		}
		if c.size > 0 {
			vols = append(vols, volume{r: &c, size: c.size, name: "lvm " + lvName})
		}
	}
	return vols, notes
}

// lvmSection is a parsed block of LVM's text metadata format: values are
// int64, string, []any or nested sections.
type lvmSection map[string]any

func (s lvmSection) int(k string) int64  { v, _ := s[k].(int64); return v }
func (s lvmSection) str(k string) string { v, _ := s[k].(string); return v }

func (s lvmSection) hasFlag(k, flag string) bool {
	list, _ := s[k].([]any)
	for _, v := range list {
		if v == flag {
			return true
		}
	}
	return false
}

func parseLVMConfig(text string) (lvmSection, error) {
	p := &lvmParser{s: text}
	return p.section(true)
}

type lvmParser struct {
	s string
	i int
}

func (p *lvmParser) skip() {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		case unicode.IsSpace(rune(c)):
			p.i++
		default:
			return
		}
	}
}

func (p *lvmParser) ident() string {
	start := p.i
	for p.i < len(p.s) {
		c := rune(p.s[p.i])
		if !(unicode.IsLetter(c) || unicode.IsDigit(c) || strings.ContainsRune("_-.+", c)) {
			break
		}
		p.i++
	}
	return p.s[start:p.i]
}

func (p *lvmParser) section(top bool) (lvmSection, error) {
	sec := lvmSection{}
	for {
		p.skip()
		if p.i >= len(p.s) {
			if top {
				return sec, nil
			}
			return nil, fmt.Errorf("unterminated section")
		}
		if p.s[p.i] == '}' {
			if top {
				return nil, fmt.Errorf("unexpected }")
			}
			p.i++
			return sec, nil
		}
		key := p.ident()
		if key == "" {
			return nil, fmt.Errorf("unexpected %q at offset %d", p.s[p.i], p.i)
		}
		p.skip()
		if p.i >= len(p.s) {
			return nil, fmt.Errorf("truncated metadata")
		}
		switch p.s[p.i] {
		case '{':
			p.i++
			sub, err := p.section(false)
			if err != nil {
				return nil, err
			}
			sec[key] = sub
		case '=':
			p.i++
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			sec[key] = v
		default:
			return nil, fmt.Errorf("unexpected %q after %s", p.s[p.i], key)
		}
	}
}

func (p *lvmParser) value() (any, error) {
	p.skip()
	if p.i >= len(p.s) {
		return nil, fmt.Errorf("truncated metadata")
	}
	switch c := p.s[p.i]; {
	case c == '"':
		p.i++
		var b strings.Builder
		for p.i < len(p.s) && p.s[p.i] != '"' {
			if p.s[p.i] == '\\' && p.i+1 < len(p.s) {
				p.i++
			}
			b.WriteByte(p.s[p.i])
			p.i++
		}
		p.i++
		return b.String(), nil
	case c == '[':
		p.i++
		var list []any
		for {
			p.skip()
			if p.i >= len(p.s) {
				return nil, fmt.Errorf("unterminated list")
			}
			if p.s[p.i] == ']' {
				p.i++
				return list, nil
			}
			if p.s[p.i] == ',' {
				p.i++
				continue
			}
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
	default:
		start := p.i
		for p.i < len(p.s) && (p.s[p.i] == '-' || p.s[p.i] == '.' || (p.s[p.i] >= '0' && p.s[p.i] <= '9')) {
			p.i++
		}
		if start == p.i {
			return nil, fmt.Errorf("unexpected %q at offset %d", c, p.i)
		}
		if n, err := strconv.ParseInt(p.s[start:p.i], 10, 64); err == nil {
			return n, nil
		}
		return p.s[start:p.i], nil
	}
}
