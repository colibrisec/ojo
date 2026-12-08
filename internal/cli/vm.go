package cli

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/image"
	"github.com/colibrisec/ojo/internal/vm"
)

func vmCmd() *cobra.Command {
	var t packageTarget
	var aws vm.AWSOptions

	cmd := &cobra.Command{
		Use:   "vm [disk image | ami-ID | snap-ID]...",
		Short: "Scan a virtual machine disk image, AMI or EBS snapshot for vulnerable packages and secrets",
		Long: `Scan a virtual machine's disks for vulnerable OS and language packages, and
with --scanners secret for secrets, or list its packages with -f sbom.

A target is a local disk image (raw, VMDK, OVA, QCOW2, VHD, VHDX or VDI), an
AMI ID or an EBS snapshot ID. AMIs and snapshots are read through the EBS
direct APIs with your AWS credentials, so nothing is launched, attached or
copied. Give several targets to scan the disks of one machine together, so
filesystems its /etc/fstab mounts from other disks are found.

The root filesystem is the one with /etc/os-release, on a partition (GPT or
MBR), an LVM logical volume or the whole disk. ext2/3/4 and XFS are read.`,
		Example: `  ojo vm ubuntu-24.04-server-cloudimg-amd64.img
  ojo vm app-server.ova -f sbom
  ojo vm ami-0abcdef1234567890 --region us-east-1 --scanners vuln,secret
  ojo vm snap-0123456789abcdef0 -f json`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			run, _, err := t.prepare(cmd, "vm")
			if err != nil {
				return err
			}
			var disks []*vm.Disk
			defer func() {
				for _, d := range disks {
					d.Close()
				}
			}()
			for _, target := range args {
				ds, err := vmOpen(cmd.Context(), cmd, target, aws)
				if err != nil {
					return err
				}
				disks = append(disks, ds...)
			}
			ref := strings.Join(args, " ")
			res, err := scanDisks(cmd, disks, ref, run.opts)
			if err != nil {
				return err
			}
			return t.report(cmd, run, ref, res)
		},
	}

	t.register(cmd, "comma-separated scanners to run: vuln, license, secret")
	cmd.Flags().StringVar(&aws.Region, "region", "", "AWS region of the AMI or snapshot (default: AWS_REGION or the profile's region)")
	cmd.Flags().StringVar(&aws.Profile, "profile", "", "AWS shared config profile for AMIs and snapshots (default: AWS_PROFILE, else the default profile)")
	return cmd
}

// scanDisks mounts disks and scans the root filesystem. A corrupt image
// can trip up the filesystem readers, so a panic becomes an error.
func scanDisks(cmd *cobra.Command, disks []*vm.Disk, ref string, opts image.Options) (res image.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: unreadable disk image (corrupt or unsupported): %v", ref, r)
		}
	}()
	root, err := vm.Mount(disks)
	if err != nil {
		return image.Result{}, err
	}
	for _, n := range root.Notes {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+n)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Scanning the root filesystem on %s...\n", root.Name)
	return image.ScanFS(root.FS, ref, opts)
}

var (
	amiIDRe      = regexp.MustCompile(`^ami-[0-9a-f]{8,17}$`)
	snapshotIDRe = regexp.MustCompile(`^snap-[0-9a-f]{8,17}$`)
)

// openVMTarget opens a disk image file, or an AMI's or snapshot's EBS
// snapshots.
func openVMTarget(ctx context.Context, cmd *cobra.Command, target string, aws vm.AWSOptions) ([]*vm.Disk, error) {
	if _, err := os.Stat(target); err == nil {
		d, err := vm.OpenFile(target)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Reading %s disk image %s...\n", d.Format, target)
		return []*vm.Disk{d}, nil
	}
	switch {
	case amiIDRe.MatchString(target):
		fmt.Fprintf(cmd.ErrOrStderr(), "Reading %s through the EBS direct APIs...\n", target)
		return vm.OpenAMI(ctx, aws, target)
	case snapshotIDRe.MatchString(target):
		fmt.Fprintf(cmd.ErrOrStderr(), "Reading %s through the EBS direct APIs...\n", target)
		d, err := vm.OpenSnapshot(ctx, aws, target)
		if err != nil {
			return nil, err
		}
		return []*vm.Disk{d}, nil
	}
	return nil, fmt.Errorf("%s: no such file, and not an AMI ID (ami-...) or EBS snapshot ID (snap-...)", target)
}
