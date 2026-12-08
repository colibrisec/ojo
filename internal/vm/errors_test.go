package vm

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openBytes(t *testing.T, data []byte) (*Disk, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := OpenFile(path)
	if err == nil {
		t.Cleanup(func() { d.Close() })
	}
	return d, err
}

func TestUnsupportedImages(t *testing.T) {
	be, le := binary.BigEndian, binary.LittleEndian
	qcow := func(version, crypt uint32) []byte {
		b := make([]byte, 4096)
		copy(b, qcowMagic)
		be.PutUint32(b[4:], version)
		be.PutUint32(b[20:], 16)
		be.PutUint64(b[24:], 1<<20)
		be.PutUint32(b[32:], crypt)
		return b
	}
	vhdFooter := func(typ uint32) []byte {
		b := make([]byte, 1024)
		f := b[512:]
		copy(f, vhdCookie)
		be.PutUint64(f[48:], 512)
		be.PutUint32(f[60:], typ)
		return b
	}
	qcowWith := func(mod func([]byte)) []byte {
		b := qcow(3, 0)
		mod(b)
		return b
	}
	vmdkHdr := func(mod func([]byte)) []byte {
		b := make([]byte, 2048)
		copy(b, vmdkMagic)
		le.PutUint64(b[12:], 2048) // capacity in sectors
		le.PutUint64(b[20:], 128)  // grain size in sectors
		le.PutUint32(b[44:], 512)  // entries per grain table
		le.PutUint64(b[56:], 1)    // grain directory sector
		mod(b)
		return b
	}
	vdi := func(typ uint32) []byte {
		b := make([]byte, 512)
		copy(b[0x40:], vdiMagic)
		le.PutUint32(b[76:], typ)
		return b
	}
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"qcow2 v1":           {qcow(1, 0), "unsupported qcow2 version"},
		"qcow2 encrypted":    {qcow(3, 1), "encrypted qcow2"},
		"vhd differencing":   {vhdFooter(4), "differencing VHDs"},
		"vhd unknown type":   {vhdFooter(9), "unknown VHD disk type"},
		"vdi differencing":   {vdi(4), "differencing VDIs"},
		"vdi unknown type":   {vdi(7), "unsupported VDI image type"},
		"vmdk bad header":    {append([]byte("KDMV"), make([]byte, 1020)...), "invalid VMDK header"},
		"vhdx no regions":    {append([]byte("vhdxfile"), make([]byte, 256<<10)...), "missing VHDX region table"},
		"qcow2 cluster":      {qcowWith(func(b []byte) { be.PutUint32(b[20:], 30) }), "invalid qcow2 cluster size"},
		"qcow2 size":         {qcowWith(func(b []byte) { be.PutUint64(b[24:], 1<<62) }), "invalid qcow2 disk size"},
		"qcow2 features":     {qcowWith(func(b []byte) { be.PutUint64(b[72:], 1<<4) }), "unsupported qcow2 features"},
		"qcow2 L1":           {qcowWith(func(b []byte) { be.PutUint32(b[36:], 1<<20) }), "invalid qcow2 L1 table size"},
		"qcow2 backing":      {qcowWith(func(b []byte) { be.PutUint64(b[8:], 512); be.PutUint32(b[16:], 4); copy(b[512:], "gone") }), "opening backing file"},
		"vmdk compression":   {vmdkHdr(func(b []byte) { le.PutUint32(b[8:], 1<<16); le.PutUint16(b[77:], 9) }), "unsupported VMDK compression"},
		"vmdk stream footer": {vmdkHdr(func(b []byte) { le.PutUint64(b[56:], gdAtEnd) }), "footer not found"},
		"vmdk truncated":     {append([]byte("KDMV"), bytes.Repeat([]byte{0xff}, 1020)...), "truncated streamOptimized"},
		"vmdk sparse extent": {[]byte("# Disk DescriptorFile\nRW 100 SPARSE \"disk\"\n"), "invalid VMDK header"},
		"vmdk no file":       {[]byte("# Disk DescriptorFile\nRW 100 FLAT\n"), "has no file"},
		"xz":                 {append([]byte{0xfd, '7', 'z', 'X', 'Z', 0}, make([]byte, 100)...), "decompress it first"},
		"vmdk delta":         {[]byte("# Disk DescriptorFile\nparentFileNameHint=\"base.vmdk\"\n"), "delta disks"},
		"vmdk no extents":    {[]byte("# Disk DescriptorFile\ncreateType=\"monolithicFlat\"\n"), "lists no extents"},
		"vmdk bad extent":    {[]byte("# Disk DescriptorFile\nRW 100 SESPARSE \"x.vmdk\"\n"), "opening VMDK extent"},
		"empty ova":          {tarOf(t, "disk.ovf", []byte("<Envelope/>")), "no disk image found in the OVA"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := openBytes(t, tc.data); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func tarOf(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	tw.Write(data)
	tw.Close()
	return buf.Bytes()
}

func TestVMDKZeroExtent(t *testing.T) {
	d, err := openBytes(t, []byte("# Disk DescriptorFile\nRW 8 ZERO\n"))
	if err != nil {
		t.Fatal(err)
	}
	buf := bytes.Repeat([]byte{1}, 4096)
	n, err := d.ReadAt(buf, 0)
	if n != 4096 || err != nil || !bytes.Equal(buf, make([]byte, 4096)) {
		t.Errorf("read %d, %v", n, err)
	}
	if n, err := d.ReadAt(buf, 4000); n != 96 || err != io.EOF {
		t.Errorf("read past end: %d, %v", n, err)
	}
}

func TestWholeDiskFilesystem(t *testing.T) {
	raw, err := os.ReadFile(fixture(t, "gpt.raw"))
	if err != nil {
		t.Fatal(err)
	}
	// Partition 2 of the GPT fixture starts at 2 MiB (1 MiB alignment plus
	// partition 1) and is 4 MiB.
	d, err := openBytes(t, raw[2<<20:6<<20])
	if err != nil {
		t.Fatal(err)
	}
	root, err := Mount([]*Disk{d})
	if err != nil {
		t.Fatal(err)
	}
	wantFile(t, root.FS, "srv/root.txt", "root file\n")
	if len(root.Notes) != 1 || !strings.Contains(root.Notes[0], "LABEL=data") {
		t.Errorf("notes = %q", root.Notes)
	}
}

func TestUnreadableVolumes(t *testing.T) {
	mk := func(off int, sig string) volume {
		b := make([]byte, 0x20000)
		copy(b[off:], sig)
		return volume{r: bytes.NewReader(b), size: int64(len(b)), name: "v"}
	}
	for want, v := range map[string]volume{
		"btrfs":          mk(0x10040, "_BHRfS_M"),
		"LUKS":           mk(0, "LUKS\xba\xbe"),
		"NTFS":           mk(3, "NTFS    "),
		"unreadable ext": mk(1024+0x38, "\x53\xef"),
		"unreadable XFS": mk(0, "XFSB"),
		"":               mk(0, ""),
	} {
		f, note := openFilesystem(v)
		if f != nil || !strings.Contains(note, want) || (want == "") != (note == "") {
			t.Errorf("%q: fs %v, note %q", want, f, note)
		}
	}
}

func TestFindFilesystem(t *testing.T) {
	fss := []*filesystem{
		{uuid: "1111-2222", label: "root", vol: volume{name: "d p1", partUUID: "aaaa"}},
		{vol: volume{name: "lvm vg/var"}},
	}
	for spec, want := range map[string]int{
		"UUID=1111-2222":              0,
		"/dev/disk/by-uuid/1111-2222": 0,
		"LABEL=root":                  0,
		"/dev/disk/by-label/root":     0,
		"PARTUUID=AAAA":               0,
		"/dev/disk/by-partuuid/aaaa":  0,
		"/dev/mapper/vg-var":          1,
		"/dev/vg/var":                 1,
		"UUID=nope":                   -1,
		"/dev/sda1":                   -1,
		"tmpfs":                       -1,
	} {
		got := findFilesystem(fss, spec)
		if (want < 0 && got != nil) || (want >= 0 && got != fss[want]) {
			t.Errorf("%s: got %+v", spec, got)
		}
	}
}

func TestParseLVMConfig(t *testing.T) {
	cfg, err := parseLVMConfig(`# comment
contents = "Text Format Volume Group"
vg { extent_size = 8192 # 4 MiB
  status = ["READ", "WRITE"]
  name = "a \"quoted\" name"
  ratio = 1.5
}`)
	if err != nil {
		t.Fatal(err)
	}
	vg := cfg["vg"].(lvmSection)
	if vg.int("extent_size") != 8192 || !vg.hasFlag("status", "WRITE") || vg.str("name") != `a "quoted" name` || vg["ratio"] != "1.5" {
		t.Errorf("parsed %#v", vg)
	}
	for _, bad := range []string{"vg {", "}", "a = ", "a = [1, 2", "a ! 1", "= 1", "a = @"} {
		if _, err := parseLVMConfig(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestUnsupportedLogicalVolumes(t *testing.T) {
	meta := `vg {
extent_size = 8
physical_volumes { pv0 { id = "abc" pe_start = 2048 } pv1 { id = "missing" pe_start = 2048 } }
logical_volumes {
  thin { status = ["READ", "VISIBLE"] segment_count = 1 segment1 { start_extent = 0 extent_count = 1 type = "thin" } }
  far { status = ["VISIBLE"] segment_count = 1 segment1 { start_extent = 0 extent_count = 1 type = "striped" stripe_count = 1 stripes = ["pv1", 0] } }
  hidden { status = ["READ"] segment_count = 0 }
}
}`
	pv := lvmPV{vol: volume{r: bytes.NewReader(make([]byte, 1<<20)), name: "p"}, uuid: "abc", meta: meta}
	vols, notes := logicalVolumes([]lvmPV{pv})
	if len(vols) != 0 || len(notes) != 2 || !strings.Contains(strings.Join(notes, "\n"), "thin segments are not supported") || !strings.Contains(strings.Join(notes, "\n"), "wasn't scanned") {
		t.Errorf("vols %v, notes %q", vols, notes)
	}
	_, notes = logicalVolumes([]lvmPV{{uuid: "x"}})
	if len(notes) != 1 || !strings.Contains(notes[0], "none has readable metadata") {
		t.Errorf("notes %q", notes)
	}
	_, notes = logicalVolumes([]lvmPV{{uuid: "x", meta: "vg {", vol: volume{name: "p"}}})
	if len(notes) != 1 || !strings.Contains(notes[0], "unreadable LVM metadata") {
		t.Errorf("notes %q", notes)
	}
}

func TestMountPointEntries(t *testing.T) {
	_, root := mountFixture(t, "lvm.qcow2")
	entries, err := fs.ReadDir(root.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range entries {
		if e.Name() != "boot" {
			continue
		}
		found = true
		info, err := e.Info()
		if err != nil || !info.IsDir() || info.Mode()&fs.ModeDir == 0 || info.Size() != 0 || !info.ModTime().IsZero() || info.Sys() != nil || e.Type() != fs.ModeDir {
			t.Errorf("boot entry: %+v %v", info, err)
		}
	}
	if !found {
		t.Error("the /boot mount point isn't listed")
	}
	if _, err := root.FS.Open("../etc"); err == nil {
		t.Error("opened an invalid path")
	}
	if info, err := fs.Stat(root.FS, "var"); err != nil || !info.IsDir() {
		t.Errorf("stat var: %v %v", info, err)
	}
}

func TestFixedVHDReadPastEnd(t *testing.T) {
	d, _ := mountFixture(t, "gpt-fixed.vhd")
	buf := make([]byte, 1024)
	if n, err := d.ReadAt(buf, d.Size-512); n != 512 || err != io.EOF {
		t.Errorf("read across the end: %d, %v", n, err)
	}
	if _, err := d.ReadAt(buf, d.Size); err != io.EOF {
		t.Errorf("read at the end: %v", err)
	}
	if _, err := d.ReadAt(buf, -1); err == nil {
		t.Error("negative offset accepted")
	}
}
