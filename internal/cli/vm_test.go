package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/vm"
)

func runVM(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := vmCmd()
	var out, errb bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errb.String(), err
}

// vmFixture decompresses one of internal/vm's disk image fixtures.
func vmFixture(t *testing.T, name string) string {
	t.Helper()
	in, err := os.Open(filepath.Join("..", "vm", "testdata", name+".gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, zr); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVMCmd_SBOM(t *testing.T) {
	disk := vmFixture(t, "gpt.qcow2")
	out, stderr, err := runVM(t, "-f", "sbom", "--no-license-lookup", disk)
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	if !strings.Contains(out, "pkg:deb/debian/openssl@3.0.11-1~deb12u2") {
		t.Errorf("SBOM is missing the disk's dpkg package:\n%s", out)
	}
	if !strings.Contains(stderr, "Reading qcow2 disk image") || !strings.Contains(stderr, "gpt.qcow2 p2") {
		t.Errorf("progress output: %s", stderr)
	}
}

func TestVMCmd_Secrets(t *testing.T) {
	disk := vmFixture(t, "gpt-stream.vmdk")
	out, stderr, err := runVM(t, "--scanners", "secret", "-f", "json", disk)
	if !errors.Is(err, ErrFindingsFound) {
		t.Fatalf("expected findings, got %v: %s", err, stderr)
	}
	if !strings.Contains(out, "/srv/app/.env") || !strings.Contains(out, "github") {
		t.Errorf("expected the GitHub token in /srv/app/.env: %s", out)
	}
}

func TestVMCmd_Warnings(t *testing.T) {
	disk := vmFixture(t, "lvm.qcow2")
	_, stderr, err := runVM(t, "-f", "sbom", "--no-license-lookup", disk)
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	if !strings.Contains(stderr, "warning: /etc/fstab mounts UUID=0000 at /missing") || !strings.Contains(stderr, "lvm vg-0/root") {
		t.Errorf("stderr: %s", stderr)
	}
}

func TestVMCmd_Targets(t *testing.T) {
	var got []string
	old := vmOpen
	vmOpen = func(ctx context.Context, cmd *cobra.Command, target string, aws vm.AWSOptions) ([]*vm.Disk, error) {
		got = append(got, target+"@"+aws.Region)
		return nil, errors.New("stop")
	}
	t.Cleanup(func() { vmOpen = old })
	if _, _, err := runVM(t, "--region", "eu-west-1", "ami-0123456789abcdef0"); err == nil || got[0] != "ami-0123456789abcdef0@eu-west-1" {
		t.Errorf("err = %v, opened %q", err, got)
	}
	vmOpen = old
	for _, target := range []string{"nope.vmdk", "ami-xyz", "snap-"} {
		_, _, err := runVM(t, target)
		if err == nil || !strings.Contains(err.Error(), "not an AMI ID") {
			t.Errorf("%s: err = %v", target, err)
		}
	}
	if _, _, err := runVM(t, "--scanners", "signature", "x"); err == nil || !strings.Contains(err.Error(), "ojo vm also takes secret") {
		t.Errorf("err = %v", err)
	}
}
