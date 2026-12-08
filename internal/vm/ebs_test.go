package vm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeAWS serves DescribeImages and the EBS direct APIs for one AMI whose
// root snapshot holds disk.
func fakeAWS(t *testing.T, disk []byte) *atomic.Int64 {
	t.Helper()
	const blockSize = 512 << 10
	var gets atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			http.Error(w, "unsigned", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Query().Get("Action") == "DescribeImages":
			if r.URL.Query().Get("ImageId.1") != "ami-0123" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `<Response><Errors><Error><Code>InvalidAMIID.NotFound</Code><Message>The image id does not exist</Message></Error></Errors></Response>`)
				return
			}
			fmt.Fprint(w, `<DescribeImagesResponse><imagesSet><item><imageId>ami-0123</imageId><rootDeviceName>/dev/xvda</rootDeviceName>
<blockDeviceMapping><item><deviceName>/dev/sdb</deviceName><virtualName>ephemeral0</virtualName></item>
<item><deviceName>/dev/xvda</deviceName><ebs><snapshotId>snap-0abc</snapshotId></ebs></item></blockDeviceMapping></item></imagesSet></DescribeImagesResponse>`)
		case r.URL.Path == "/snapshots/snap-0abc/blocks":
			var blocks []map[string]any
			for i := 0; i*blockSize < len(disk); i++ {
				if !bytes.Equal(disk[i*blockSize:min((i+1)*blockSize, len(disk))], make([]byte, min(blockSize, len(disk)-i*blockSize))) {
					blocks = append(blocks, map[string]any{"BlockIndex": i, "BlockToken": "tok" + strconv.Itoa(i)})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"BlockSize": blockSize, "VolumeSize": 1, "Blocks": blocks})
		case strings.HasPrefix(r.URL.Path, "/snapshots/snap-0abc/blocks/"):
			i, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/snapshots/snap-0abc/blocks/"))
			if r.URL.Query().Get("blockToken") != "tok"+strconv.Itoa(i) {
				http.Error(w, "bad token", http.StatusBadRequest)
				return
			}
			gets.Add(1)
			block := make([]byte, blockSize)
			copy(block, disk[i*blockSize:])
			w.Header().Set("x-amz-Data-Length", strconv.Itoa(blockSize))
			w.Write(block)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	empty := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIDTEST", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "",
		"AWS_REGION": "us-east-1", "AWS_ENDPOINT_URL": srv.URL, "AWS_PROFILE": "",
		"AWS_CONFIG_FILE": empty, "AWS_SHARED_CREDENTIALS_FILE": empty, "AWS_EC2_METADATA_DISABLED": "true",
	} {
		t.Setenv(k, v)
	}
	return &gets
}

func TestOpenAMI(t *testing.T) {
	raw, err := os.ReadFile(fixture(t, "gpt.raw"))
	if err != nil {
		t.Fatal(err)
	}
	gets := fakeAWS(t, raw)
	disks, err := OpenAMI(context.Background(), AWSOptions{}, "ami-0123")
	if err != nil {
		t.Fatal(err)
	}
	if len(disks) != 1 || disks[0].Name != "snap-0abc /dev/xvda" || disks[0].Size != 1<<30 {
		t.Fatalf("disks = %+v", disks)
	}
	root, err := Mount(disks)
	if err != nil {
		t.Fatal(err)
	}
	wantFile(t, root.FS, "srv/root.txt", "root file\n")
	wantFile(t, root.FS, "data/sub/hello.txt", "data file\n")
	if n := gets.Load(); n == 0 || n > int64(len(raw)/(512<<10)) {
		t.Errorf("fetched %d blocks; want each written block at most once", n)
	}
}

func TestOpenAMIErrors(t *testing.T) {
	fakeAWS(t, nil)
	_, err := OpenAMI(context.Background(), AWSOptions{}, "ami-9999")
	if err == nil || !strings.Contains(err.Error(), "InvalidAMIID.NotFound") {
		t.Errorf("err = %v", err)
	}
	t.Setenv("AWS_REGION", "")
	if _, err := OpenSnapshot(context.Background(), AWSOptions{}, "snap-0abc"); err == nil || !strings.Contains(err.Error(), "region") {
		t.Errorf("err = %v", err)
	}
}

func fakeEC2(t *testing.T, image string, blocks http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Action") == "DescribeImages" {
			fmt.Fprint(w, `<DescribeImagesResponse><imagesSet><item>`+image+`</item></imagesSet></DescribeImagesResponse>`)
			return
		}
		blocks(w, r)
	}))
	t.Cleanup(srv.Close)
	empty := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIDTEST", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_REGION": "eu-west-1",
		"AWS_ENDPOINT_URL": srv.URL, "AWS_CONFIG_FILE": empty, "AWS_SHARED_CREDENTIALS_FILE": empty,
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(k, v)
	}
}

func TestOpenAMIUnsupported(t *testing.T) {
	fakeEC2(t, `<imageId>ami-0123</imageId><platform>windows</platform>`, http.NotFound)
	if _, err := OpenAMI(context.Background(), AWSOptions{}, "ami-0123"); err == nil || !strings.Contains(err.Error(), "Windows AMI") {
		t.Errorf("err = %v", err)
	}
	fakeEC2(t, `<imageId>ami-0123</imageId><rootDeviceName>/dev/sda1</rootDeviceName><blockDeviceMapping><item><deviceName>/dev/sda1</deviceName><virtualName>ephemeral0</virtualName></item></blockDeviceMapping>`, http.NotFound)
	if _, err := OpenAMI(context.Background(), AWSOptions{}, "ami-0123"); err == nil || !strings.Contains(err.Error(), "no EBS snapshots") {
		t.Errorf("err = %v", err)
	}
	fakeEC2(t, `<imageId>ami-0123</imageId><rootDeviceName>/dev/xvda</rootDeviceName><blockDeviceMapping><item><deviceName>/dev/xvda</deviceName><ebs><snapshotId>snap-0abc</snapshotId></ebs></item></blockDeviceMapping>`, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"not authorized"}`)
	})
	if _, err := OpenAMI(context.Background(), AWSOptions{}, "ami-0123"); err == nil || !strings.Contains(err.Error(), "ebs:ListSnapshotBlocks") {
		t.Errorf("err = %v", err)
	}
}

func TestSnapshotBlockErrors(t *testing.T) {
	var calls atomic.Int64
	fakeEC2(t, "", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/snapshots/snap-0abc/blocks" && r.URL.Query().Get("pageToken") == "":
			json.NewEncoder(w).Encode(map[string]any{"BlockSize": 512 << 10, "VolumeSize": 1, "Blocks": []map[string]any{{"BlockIndex": 0, "BlockToken": "t0"}}, "NextToken": "p2"})
		case r.URL.Path == "/snapshots/snap-0abc/blocks":
			json.NewEncoder(w).Encode(map[string]any{"BlockSize": 512 << 10, "VolumeSize": 1, "Blocks": []map[string]any{{"BlockIndex": 1, "BlockToken": "t1"}}})
		case r.URL.Path == "/snapshots/snap-0abc/blocks/0":
			// Fails once, then succeeds.
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Write(bytes.Repeat([]byte{7}, 100))
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"message":"bad block"}`)
		}
	})
	d, err := OpenSnapshot(context.Background(), AWSOptions{}, "snap-0abc")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 200)
	if _, err := d.ReadAt(buf, 0); err != nil || buf[99] != 7 || buf[100] != 0 {
		t.Errorf("block 0: %v %v", err, buf[98:102])
	}
	if _, err := d.ReadAt(buf, 512<<10); err == nil || !strings.Contains(err.Error(), "ebs:GetSnapshotBlock") {
		t.Errorf("block 1: err = %v", err)
	}
	if _, err := d.ReadAt(buf, 5<<20); err != nil || buf[0] != 0 {
		t.Errorf("unwritten block: %v", err)
	}
}
