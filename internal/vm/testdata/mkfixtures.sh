#!/bin/bash
# Builds the disk image fixtures in this directory. Needs root (loop devices
# and LVM), qemu-img, mkfs.ext4, mkfs.xfs, sfdisk and lvm2, e.g.:
#   docker run --rm --privileged -v "$PWD:/w" -w /w debian:trixie-slim sh -c '
#     apt-get update && apt-get install -y qemu-utils xfsprogs e2fsprogs lvm2 fdisk &&
#     for i in $(seq 0 15); do [ -e /dev/loop$i ] || mknod /dev/loop$i b 7 $i; done &&
#     ./mkfixtures.sh'
# The partitions are attached as loop devices, so a desktop automounter on
# the host may briefly mount them.
set -euo pipefail
out=$(pwd)
tmp=$(mktemp -d)
loops=()
detach() {
	for l in "${loops[@]}"; do losetup -d "$l" 2>/dev/null || true; done
	loops=()
}
trap 'umount -q $tmp/m* 2>/dev/null || true; vgchange -an vg-0 >/dev/null 2>&1 || true; detach; rm -rf "$tmp"' EXIT
lvm="--config devices{obtain_device_list_from_udev=0}activation{udev_sync=0udev_rules=0}"

# part IMAGE N attaches partition N of IMAGE to a loop device and prints it.
part() {
	local start size
	read -r start size < <(sfdisk -d "$1" | awk -v n="$1$2" '$1 == n { gsub(",", ""); print $4, $6 }')
	losetup -f --show -o $((start * 512)) --sizelimit $((size * 512)) "$1"
}

root() {
	mkdir -p "$1/etc" "$1/srv/app" "$1/var/lib/dpkg"
	printf 'ID=debian\nVERSION_ID="12"\n' >"$1/etc/os-release"
	printf '%s\n' "$2" >"$1/etc/fstab"
	echo "root file" >"$1/srv/root.txt"
	printf 'Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.11-1~deb12u2\n\n' >"$1/var/lib/dpkg/status"
	printf 'GITHUB_TOKEN=ghp_%s\n' "$(printf 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8')" >"$1/srv/app/.env"
}

# GPT: p1 unformatted, p2 ext4 root, p3 ext4 labelled "data" mounted at /data.
truncate -s 8M "$tmp/gpt.raw"
printf 'label: gpt\nsize=1MiB\nsize=4MiB\n,\n' | sfdisk -q "$tmp/gpt.raw"
root "$tmp/r" "LABEL=data /data ext4 defaults 0 2"
mkdir -p "$tmp/d/sub" && echo "data file" >"$tmp/d/sub/hello.txt"
p2=$(part "$tmp/gpt.raw" 2)
p3=$(part "$tmp/gpt.raw" 3)
loops+=("$p2" "$p3")
mkfs.ext4 -q -d "$tmp/r" "$p2"
mkfs.ext4 -q -L data -d "$tmp/d" "$p3"
detach
qemu-img convert -O qcow2 "$tmp/gpt.raw" "$tmp/gpt.qcow2"
qemu-img convert -c -O qcow2 "$tmp/gpt.raw" "$tmp/gpt-compressed.qcow2"
qemu-img convert -O vmdk -o subformat=monolithicSparse "$tmp/gpt.raw" "$tmp/gpt-sparse.vmdk"
qemu-img convert -O vmdk -o subformat=streamOptimized "$tmp/gpt.raw" "$tmp/gpt-stream.vmdk"
qemu-img convert -O vmdk -o subformat=monolithicFlat "$tmp/gpt.raw" "$tmp/gpt-flat.vmdk"
qemu-img convert -O vmdk -o subformat=twoGbMaxExtentSparse "$tmp/gpt.raw" "$tmp/gpt-split.vmdk"
qemu-img convert -O vpc -o subformat=fixed "$tmp/gpt.raw" "$tmp/gpt-fixed.vhd"
qemu-img convert -O vpc -o subformat=dynamic "$tmp/gpt.raw" "$tmp/gpt-dynamic.vhd"
qemu-img convert -O vhdx "$tmp/gpt.raw" "$tmp/gpt.vhdx"
qemu-img convert -O vdi "$tmp/gpt.raw" "$tmp/gpt.vdi"
qemu-img create -q -f qcow2 -b gpt.qcow2 -F qcow2 "$tmp/gpt-overlay.qcow2"
printf '<?xml version="1.0"?><Envelope/>\n' >"$tmp/gpt.ovf"
tar -C "$tmp" -cf "$tmp/gpt.ova" gpt.ovf gpt-stream.vmdk

# MBR with the root filesystem on logical partition 5.
truncate -s 8M "$tmp/logical.raw"
printf 'label: dos\nsize=1MiB\ntype=5\nsize=5MiB\n' | sfdisk -q "$tmp/logical.raw"
p5=$(part "$tmp/logical.raw" 5)
loops+=("$p5")
mkdir -p "$tmp/l"
root "$tmp/l" ""
mkfs.ext4 -q -d "$tmp/l" "$p5"
detach

# MBR: p1 ext4 /boot (by UUID), p2 LVM PV of VG "vg-0" with an XFS root
# and an ext4 /var (by device-mapper name).
truncate -s 360M "$tmp/lvm.raw"
printf 'label: dos\nsize=8MiB\n,\n' | sfdisk -q "$tmp/lvm.raw"
p1=$(part "$tmp/lvm.raw" 1)
p2=$(part "$tmp/lvm.raw" 2)
loops+=("$p1" "$p2")
mkdir -p "$tmp/b" && echo "boot file" >"$tmp/b/vmlinuz"
mkfs.ext4 -q -d "$tmp/b" "$p1"
boot=$(blkid -s UUID -o value "$p1")
pvcreate -q -y -ff $lvm "$p2"
vgcreate -q $lvm vg-0 "$p2"
lvcreate -q $lvm -an -Zn -L 320M -n root vg-0
lvcreate -q $lvm -an -Zn -L 16M -n var vg-0
vgchange -q $lvm -ay vg-0
vgmknodes -q $lvm vg-0
mkfs.xfs -q /dev/vg-0/root
mkdir "$tmp/m1" && mount /dev/vg-0/root "$tmp/m1"
root "$tmp/m1" "$(printf 'UUID=%s /boot ext4 defaults 0 2\n/dev/mapper/vg--0-var /var ext4 defaults 0 2\nUUID=0000 /missing xfs defaults 0 0' "$boot")"
mkdir -p "$tmp/m1/usr/bin" && for i in $(seq 1 300); do echo "$i" >"$tmp/m1/usr/bin/tool$i"; done
umount "$tmp/m1"
mkdir -p "$tmp/v/lib/pkgs" && echo "var file" >"$tmp/v/lib/pkgs/db"
mkfs.ext4 -q -d "$tmp/v" /dev/vg-0/var
vgchange -q $lvm -an vg-0
detach
qemu-img convert -c -O qcow2 "$tmp/lvm.raw" "$tmp/lvm.qcow2"

cd "$tmp"
rm -f "$out"/*.gz
for f in gpt.raw gpt*.qcow2 gpt*.vmdk gpt*.vhd gpt.vhdx gpt.vdi gpt.ova logical.raw lvm.qcow2; do
	gzip -9 -n -c "$f" >"$out/$f.gz"
done
