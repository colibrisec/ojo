// Package image scans a container image's OS package databases for
// vulnerable packages, producing model.Package values that feed the same
// OSV pipeline used for filesystem dependency scanning.
package image

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// parsePlatform parses a "--platform os/arch" value. "" means the default,
// linux/amd64.
func parsePlatform(s string) (v1.Platform, error) {
	if s == "" {
		return v1.Platform{OS: "linux", Architecture: "amd64"}, nil
	}
	os, arch, ok := strings.Cut(s, "/")
	if !ok || os == "" || arch == "" {
		return v1.Platform{}, fmt.Errorf("invalid --platform %q, expected \"os/arch\" (e.g. linux/arm64)", s)
	}
	return v1.Platform{OS: os, Architecture: arch}, nil
}

// pulled is an image pulled for one platform, with what's needed to look
// up its signatures.
type pulled struct {
	img     v1.Image
	ref     name.Reference
	digests []v1.Hash // the reference's own digest (an index, for a multi-arch image), then the platform manifest's
	opts    []remote.Option
}

func pullImage(ctx context.Context, ref, platform string) (pulled, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return pulled{}, err
	}
	plat, err := parsePlatform(platform)
	if err != nil {
		return pulled{}, err
	}
	opts := []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain)}
	img, err := remote.Image(r, append(opts, remote.WithPlatform(plat))...)
	if err != nil {
		return pulled{}, err
	}
	p := pulled{img: img, ref: r, opts: opts}
	if desc, err := remote.Head(r, opts...); err == nil {
		p.digests = append(p.digests, desc.Digest)
	}
	if d, err := img.Digest(); err == nil && (len(p.digests) == 0 || p.digests[0] != d) {
		p.digests = append(p.digests, d)
	}
	return p, nil
}
