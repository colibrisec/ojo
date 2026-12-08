# Target: Virtual Machine

```console
$ ojo vm [disk image | ami-ID | snap-ID]...
```

Reads a virtual machine's disks without booting, mounting or attaching them, finds its Linux root filesystem, and scans the packages installed there the same way [`ojo image`](container-image.md) scans a container image: OS packages (apk, dpkg, rpm) and installed language packages, checked against OSV.dev or, for Amazon Linux, Amazon's advisories. `-f sbom` and `-f spdx` list them instead.

`--scanners` takes `vuln` (the default), `license` and `secret`. Everything else is the same as `ojo image`: [supported package managers](container-image.md#supported-package-managers), [language packages](container-image.md#language-packages), [OS detection](container-image.md#osversion-detection), output formats and flags.

```console
$ ojo vm ubuntu-24.04-server-cloudimg-amd64.img
$ ojo vm app-server.ova -f sbom > app-server.cdx.json
$ ojo vm ami-0abcdef1234567890 --region us-east-1 --scanners vuln,secret
$ ojo vm snap-0123456789abcdef0 -f json
```

## Disk image formats

| Format | Produced by | Notes |
|---|---|---|
| Raw (`.img`, `.raw`) | `dd`, cloud images, `aws ec2 export-image` | |
| QCOW2 | QEMU/KVM, OpenStack, most Linux cloud images | Versions 2 and 3, compressed clusters, backing files (opened from the path the image records, relative to it). Encrypted images and zstd compression aren't supported. |
| VMDK | VMware, VirtualBox, `aws ec2 export-image` | `monolithicSparse`, `streamOptimized`, `monolithicFlat`, `twoGbMaxExtentSparse` and vSphere's descriptor + `-flat.vmdk` pairs. Pass the descriptor; its extent files are opened next to it. Snapshot delta disks aren't supported. |
| OVA | VMware, VirtualBox exports | The first disk in the archive. |
| VHD | Hyper-V, Azure | Fixed and dynamic. Differencing disks aren't supported. |
| VHDX | Hyper-V | Differencing disks aren't supported. |
| VDI | VirtualBox | Normal (dynamic) and fixed. |

The format is detected from the file's contents, not its name. A gzip, xz or zstd compressed image is refused: decompress it first, since compressed data can't be read at random offsets.

## AMIs and EBS snapshots

An `ami-…` or `snap-…` target is read through the [EBS direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-accessing-snapshot.html): ojo lists the snapshot's blocks and downloads only the ones the scan reads, in 512 KiB blocks. Nothing is launched, no volume is created, and nothing is copied to S3. For an AMI, every EBS snapshot in its block device mappings is read, so filesystems on extra volumes (a separate `/var`, say) are found too.

Credentials and region come from the usual AWS sources: environment variables, `~/.aws/config` and `~/.aws/credentials`, SSO, or an instance or task role. `--region` and `--profile` override them.

The credentials need:

| Permission | For |
|---|---|
| `ec2:DescribeImages` | AMI targets |
| `ebs:ListSnapshotBlocks` | AMI and snapshot targets |
| `ebs:GetSnapshotBlock` | AMI and snapshot targets |
| `kms:Decrypt` on the snapshot's key | Encrypted snapshots |

The snapshot has to be one your account can read: your own, or shared with your account. AWS Marketplace AMIs and public AMIs owned by other accounts can't be read through the EBS direct APIs; launch an instance from one and scan a snapshot of its volume instead. EBS direct API requests are [billed per request](https://aws.amazon.com/ebs/pricing/). Scanning stock Debian, Ubuntu, Amazon Linux and Rocky Linux cloud images reads 500 to 1,000 blocks (250 to 500 MB), most of it executables checked for Go build info; recently read blocks are kept in memory (up to 128 MB) and the next few are fetched ahead.

## Partitions, volumes and filesystems

ojo reads the disk's partition table (GPT or MBR, including extended and logical partitions), LVM2 physical volumes, and the filesystems on them. A disk with no partition table is read as one filesystem.

| | Status |
|---|---|
| ext2, ext3, ext4 | ✅ |
| XFS | ✅ |
| LVM2 linear volumes | ✅ Including volume groups spread over several disks, if all are given |
| LVM thin, striped, RAID and cached volumes | ❌ Skipped with a warning |
| btrfs (Fedora, openSUSE) | ❌ Skipped with a warning |
| LUKS-encrypted volumes | ❌ Skipped with a warning |
| NTFS (Windows) | ❌ Windows VMs aren't supported |

The root filesystem is the first one with `/etc/os-release`. The filesystems its `/etc/fstab` lists (by `UUID=`, `LABEL=`, `PARTUUID=`, `/dev/disk/by-*` or LVM device names) are mounted where it says, so packages under a separate `/var` or `/usr` are found. An fstab entry whose filesystem isn't on the scanned disks is reported as a warning, since anything under it wasn't scanned. A machine with several disks is scanned by giving all of them:

```console
$ ojo vm server-disk1.vmdk server-disk2.vmdk
```

## Secrets

`--scanners secret` checks the files of the mounted filesystems with the same rules and file selection as [`ojo image`'s secret scan](container-image.md#secrets): config-shaped files, shell scripts and history, SSH keys and credential files, skipping OS and language package directories. Findings report the path on the machine (`/home/deploy/.aws/credentials`).

## What isn't covered

- Packages are read from the root filesystem and what its fstab mounts. Filesystems that are only mounted by systemd mount units, automount or scripts aren't found.
- Windows, BSD and other non-Linux guests.
- Kernel modules and firmware that aren't tracked by the package manager.
- Running state: a disk image shows what's installed, not what's running.
