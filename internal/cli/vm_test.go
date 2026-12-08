package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/image"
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

func TestVMCmd_AWSTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		if r.URL.Query().Get("Action") == "DescribeImages" {
			fmt.Fprint(w, `<Response><Errors><Error><Code>InvalidAMIID.NotFound</Code><Message>gone</Message></Error></Errors></Response>`)
			return
		}
		fmt.Fprint(w, `{"message":"no such snapshot"}`)
	}))
	t.Cleanup(srv.Close)
	none := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIDTEST", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_ENDPOINT_URL": srv.URL,
		"AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(k, v)
	}
	_, stderr, err := runVM(t, "--region", "us-east-2", "ami-0123456789abcdef0")
	if err == nil || !strings.Contains(err.Error(), "InvalidAMIID.NotFound") || !strings.Contains(stderr, "EBS direct APIs") {
		t.Errorf("AMI: err = %v, stderr %s", err, stderr)
	}
	if _, _, err := runVM(t, "--region", "us-east-2", "snap-0123456789abcdef0"); err == nil || !strings.Contains(err.Error(), "ebs:ListSnapshotBlocks") {
		t.Errorf("snapshot: err = %v", err)
	}
	if _, _, err := runVM(t, t.TempDir()); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("directory: err = %v", err)
	}
}

func TestVMCmd_CorruptImage(t *testing.T) {
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)
	disk := &vm.Disk{ReaderAt: panicReader{}, Size: 1 << 20, Name: "bad"}
	if _, err := scanDisks(cmd, []*vm.Disk{disk}, "bad.img", image.Options{}); err == nil || !strings.Contains(err.Error(), "unreadable disk image") {
		t.Errorf("err = %v", err)
	}
}

type panicReader struct{}

func (panicReader) ReadAt([]byte, int64) (int, error) { panic("corrupt") }
