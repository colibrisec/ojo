package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
)

// AWSOptions selects the AWS account and region to read AMIs and EBS
// snapshots from. Empty fields fall back to the usual AWS environment
// variables and shared config.
type AWSOptions struct {
	Region  string
	Profile string
}

func (o AWSOptions) load(ctx context.Context) (aws.Config, error) {
	var opts []func(*config.LoadOptions) error
	if o.Region != "" {
		opts = append(opts, config.WithRegion(o.Region))
	}
	if o.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(o.Profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("loading AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		return aws.Config{}, fmt.Errorf("no AWS region: pass --region or set AWS_REGION")
	}
	return cfg, nil
}

// OpenAMI opens the EBS snapshots behind an AMI's block devices, root
// device first.
func OpenAMI(ctx context.Context, o AWSOptions, id string) ([]*Disk, error) {
	cfg, err := o.load(ctx)
	if err != nil {
		return nil, err
	}
	img, err := describeImage(ctx, cfg, id)
	if err != nil {
		return nil, err
	}
	if img.Platform == "windows" {
		return nil, fmt.Errorf("%s is a Windows AMI; only Linux AMIs can be scanned", id)
	}
	var disks []*Disk
	for _, m := range img.rootFirst() {
		if m.Ebs.SnapshotID == "" {
			continue
		}
		d, err := openSnapshot(ctx, cfg, m.Ebs.SnapshotID)
		if err != nil {
			for _, d := range disks {
				d.Close()
			}
			return nil, fmt.Errorf("%s (%s): %w", m.Ebs.SnapshotID, m.DeviceName, err)
		}
		d.Name = fmt.Sprintf("%s %s", m.Ebs.SnapshotID, m.DeviceName)
		disks = append(disks, d)
	}
	if len(disks) == 0 {
		return nil, fmt.Errorf("%s has no EBS snapshots (instance-store AMIs can't be scanned)", id)
	}
	return disks, nil
}

// OpenSnapshot opens one EBS snapshot.
func OpenSnapshot(ctx context.Context, o AWSOptions, id string) (*Disk, error) {
	cfg, err := o.load(ctx)
	if err != nil {
		return nil, err
	}
	return openSnapshot(ctx, cfg, id)
}

type amiMapping struct {
	DeviceName string `xml:"deviceName"`
	Ebs        struct {
		SnapshotID string `xml:"snapshotId"`
	} `xml:"ebs"`
}

type amiImage struct {
	ImageID        string       `xml:"imageId"`
	Platform       string       `xml:"platform"`
	RootDeviceName string       `xml:"rootDeviceName"`
	Mappings       []amiMapping `xml:"blockDeviceMapping>item"`
}

func (img amiImage) rootFirst() []amiMapping {
	var out []amiMapping
	for _, m := range img.Mappings {
		if m.DeviceName == img.RootDeviceName {
			out = append([]amiMapping{m}, out...)
		} else {
			out = append(out, m)
		}
	}
	return out
}

// describeImage calls EC2 DescribeImages through EC2's query API, which
// spares ojo the (very large) generated EC2 client.
func describeImage(ctx context.Context, cfg aws.Config, id string) (amiImage, error) {
	endpoint := "https://ec2." + cfg.Region + ".amazonaws.com"
	if strings.HasPrefix(cfg.Region, "cn-") {
		endpoint += ".cn"
	}
	if cfg.BaseEndpoint != nil {
		endpoint = strings.TrimRight(*cfg.BaseEndpoint, "/")
	}
	q := url.Values{"Action": {"DescribeImages"}, "Version": {"2016-11-15"}, "ImageId.1": {id}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/?"+q.Encode(), nil)
	if err != nil {
		return amiImage{}, err
	}
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return amiImage{}, fmt.Errorf("getting AWS credentials: %w", err)
	}
	empty := sha256.Sum256(nil)
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(empty[:]), "ec2", cfg.Region, time.Now()); err != nil {
		return amiImage{}, err
	}
	var client aws.HTTPClient = http.DefaultClient
	if cfg.HTTPClient != nil {
		client = cfg.HTTPClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return amiImage{}, fmt.Errorf("describing %s: %w", id, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return amiImage{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Code    string `xml:"Errors>Error>Code"`
			Message string `xml:"Errors>Error>Message"`
		}
		if xml.Unmarshal(body, &e) == nil && e.Code != "" {
			return amiImage{}, fmt.Errorf("describing %s: %s: %s", id, e.Code, e.Message)
		}
		return amiImage{}, fmt.Errorf("describing %s: HTTP %d", id, resp.StatusCode)
	}
	var out struct {
		Images []amiImage `xml:"imagesSet>item"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return amiImage{}, fmt.Errorf("describing %s: %w", id, err)
	}
	if len(out.Images) == 0 {
		return amiImage{}, fmt.Errorf("AMI %s not found in %s", id, cfg.Region)
	}
	return out.Images[0], nil
}

// ebsReader reads a snapshot block by block through the EBS direct APIs,
// keeping recent blocks in memory and fetching a few ahead.
type ebsReader struct {
	ctx       context.Context
	client    *ebs.Client
	id        string
	blockSize int64
	tokens    map[int32]string

	mu       sync.Mutex
	cache    map[int32][]byte
	order    []int32
	inflight map[int32]*ebsFetch
	sem      chan struct{}
}

type ebsFetch struct {
	done chan struct{}
	data []byte
	err  error
}

const (
	ebsCacheBlocks = 256 // 128MiB of 512KiB blocks
	ebsReadAhead   = 8
	ebsParallel    = 16
)

func openSnapshot(ctx context.Context, cfg aws.Config, id string) (*Disk, error) {
	r := &ebsReader{
		ctx:      ctx,
		client:   ebs.NewFromConfig(cfg),
		id:       id,
		tokens:   map[int32]string{},
		cache:    map[int32][]byte{},
		inflight: map[int32]*ebsFetch{},
		sem:      make(chan struct{}, ebsParallel),
	}
	var size int64
	var next *string
	for {
		out, err := r.client.ListSnapshotBlocks(ctx, &ebs.ListSnapshotBlocksInput{SnapshotId: &id, NextToken: next, MaxResults: aws.Int32(10000)})
		if err != nil {
			return nil, fmt.Errorf("listing snapshot blocks (needs ebs:ListSnapshotBlocks): %w", err)
		}
		r.blockSize = int64(aws.ToInt32(out.BlockSize))
		size = aws.ToInt64(out.VolumeSize) << 30
		for _, b := range out.Blocks {
			r.tokens[aws.ToInt32(b.BlockIndex)] = aws.ToString(b.BlockToken)
		}
		if next = out.NextToken; next == nil || *next == "" {
			break
		}
	}
	if r.blockSize == 0 || size == 0 {
		return nil, fmt.Errorf("snapshot %s reports no size", id)
	}
	br := &blockReader{size: size, blockSize: r.blockSize, read: r.readBlock}
	return &Disk{ReaderAt: br, Size: size, Format: "ebs", Name: id}, nil
}

func (r *ebsReader) readBlock(p []byte, idx, in int64) error {
	for i := idx + 1; i <= idx+ebsReadAhead; i++ {
		r.start(int32(i))
	}
	data, err := r.wait(int32(idx))
	if err != nil {
		return err
	}
	if data == nil {
		clear(p)
		return nil
	}
	copy(p, data[in:])
	return nil
}

// start returns block idx if it's cached, else the fetch that will read
// it; neither for a block that was never written.
func (r *ebsReader) start(idx int32) ([]byte, *ebsFetch) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if data, ok := r.cache[idx]; ok {
		return data, nil
	}
	if f, ok := r.inflight[idx]; ok {
		return nil, f
	}
	token, ok := r.tokens[idx]
	if !ok {
		return nil, nil
	}
	f := &ebsFetch{done: make(chan struct{})}
	r.inflight[idx] = f
	go func() {
		r.sem <- struct{}{}
		f.data, f.err = r.fetch(idx, token)
		<-r.sem
		r.mu.Lock()
		delete(r.inflight, idx)
		if f.err == nil {
			if len(r.order) >= ebsCacheBlocks {
				delete(r.cache, r.order[0])
				r.order = r.order[1:]
			}
			r.cache[idx] = f.data
			r.order = append(r.order, idx)
		}
		r.mu.Unlock()
		close(f.done)
	}()
	return nil, f
}

func (r *ebsReader) wait(idx int32) ([]byte, error) {
	data, f := r.start(idx)
	if f == nil {
		return data, nil
	}
	<-f.done
	return f.data, f.err
}

func (r *ebsReader) fetch(idx int32, token string) ([]byte, error) {
	var lastErr error
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 500 * time.Millisecond)
		}
		out, err := r.client.GetSnapshotBlock(r.ctx, &ebs.GetSnapshotBlockInput{SnapshotId: &r.id, BlockIndex: &idx, BlockToken: &token})
		if err != nil {
			lastErr = err
			continue
		}
		data := make([]byte, r.blockSize)
		n, err := io.ReadFull(out.BlockData, data)
		out.BlockData.Close()
		if err != nil && err != io.ErrUnexpectedEOF {
			lastErr = err
			continue
		}
		clear(data[n:])
		return data, nil
	}
	return nil, fmt.Errorf("reading block %d of %s (needs ebs:GetSnapshotBlock): %w", idx, r.id, lastErr)
}
