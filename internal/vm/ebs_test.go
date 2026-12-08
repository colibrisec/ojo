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
