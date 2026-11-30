package image

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sigstore/sigstore-go/pkg/root"
)

type sigFixture struct {
	t      *testing.T
	host   string
	key    *ecdsa.PrivateKey
	pubPEM []byte
	repo   name.Repository
	digest v1.Hash
}

func newSigFixture(t *testing.T) *sigFixture {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	f := &sigFixture{t: t, host: strings.TrimPrefix(srv.URL, "http://"), key: key,
		pubPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
	f.repo, _ = name.NewRepository(f.host + "/test/app")
	img, err := mutate.AppendLayers(empty.Image, layerOf(t, map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.20.0\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(f.repo.Tag("latest"), img); err != nil {
		t.Fatal(err)
	}
	f.digest, _ = img.Digest()
	return f
}

func (f *sigFixture) sign(data []byte) []byte {
	sum := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, sum[:])
	if err != nil {
		f.t.Fatal(err)
	}
	return sig
}

// pushLegacy writes a cosign-style .sig or .att image with one layer.
func (f *sigFixture) pushLegacy(suffix string, blob []byte, mt types.MediaType, ann map[string]string) {
	f.t.Helper()
	l := static.NewLayer(blob, mt)
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: l, Annotations: ann})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := remote.Write(f.repo.Tag("sha256-"+f.digest.Hex+suffix), img); err != nil {
		f.t.Fatal(err)
	}
}

func (f *sigFixture) simpleSigning(digest string) []byte {
	return []byte(fmt.Sprintf(`{"critical":{"identity":{"docker-reference":"%s"},"image":{"docker-manifest-digest":"%s"},"type":"cosign container image signature"},"optional":null}`, f.repo.Name(), digest))
}

func (f *sigFixture) provenanceEnvelope() []byte {
	stmt, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": f.repo.Name(), "digest": map[string]string{"sha256": f.digest.Hex}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate":     map[string]any{"buildDefinition": map[string]any{"buildType": "test"}},
	})
	const pt = "application/vnd.in-toto+json"
	pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(pt), pt, len(stmt), stmt)
	env, _ := json.Marshal(map[string]any{
		"payloadType": pt,
		"payload":     base64.StdEncoding.EncodeToString(stmt),
		"signatures":  []map[string]string{{"keyid": "", "sig": base64.StdEncoding.EncodeToString(f.sign([]byte(pae)))}},
	})
	return env
}

func (f *sigFixture) scan(pol SignaturePolicy) []string {
	f.t.Helper()
	pol.trustedRoot = root.TrustedMaterialCollection{}
	res, err := Scan(context.Background(), f.repo.Tag("latest").String(), Options{Signatures: &pol})
	if err != nil {
		f.t.Fatal(err)
	}
	var got []string
	for _, i := range res.Issues {
		got = append(got, i.RuleID)
	}
	sort.Strings(got)
	return got
}

func TestSignatureLegacyKeySigned(t *testing.T) {
	f := newSigFixture(t)
	if got := f.scan(SignaturePolicy{KeyPEM: f.pubPEM}); strings.Join(got, ",") != "image-unsigned" {
		t.Fatalf("unsigned image: got %v", got)
	}

	payload := f.simpleSigning(f.digest.String())
	f.pushLegacy(".sig", payload, "application/vnd.dev.cosign.simplesigning.v1+json",
		map[string]string{cosignSigAnnotation: base64.StdEncoding.EncodeToString(f.sign(payload))})
	var notes []string
	if got := f.scan(SignaturePolicy{KeyPEM: f.pubPEM, Note: func(s string) { notes = append(notes, s) }}); strings.Join(got, ",") != "image-no-provenance" {
		t.Errorf("signed image: got %v", got)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "signature verified") {
		t.Errorf("notes = %v", notes)
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if got := f.scan(SignaturePolicy{KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}); !contains(got, "image-signature-invalid") {
		t.Errorf("wrong key: got %v", got)
	}

	f.pushLegacy(".att", f.provenanceEnvelope(), "application/vnd.dsse.envelope.v1+json", map[string]string{"predicateType": "https://slsa.dev/provenance/v1"})
	if got := f.scan(SignaturePolicy{KeyPEM: f.pubPEM}); len(got) != 0 {
		t.Errorf("signed image with provenance: got %v", got)
	}
}

func TestSignatureForAnotherDigestIsInvalid(t *testing.T) {
	f := newSigFixture(t)
	payload := f.simpleSigning("sha256:" + strings.Repeat("ab", 32))
	f.pushLegacy(".sig", payload, "application/vnd.dev.cosign.simplesigning.v1+json",
		map[string]string{cosignSigAnnotation: base64.StdEncoding.EncodeToString(f.sign(payload))})
	if got := f.scan(SignaturePolicy{KeyPEM: f.pubPEM}); !contains(got, "image-signature-invalid") {
		t.Errorf("signature over another digest: got %v", got)
	}
}

func TestSignatureReferrerBundle(t *testing.T) {
	f := newSigFixture(t)
	raw := make([]byte, 32)
	fmt.Sscanf(f.digest.Hex, "%x", &raw)
	sig := f.signDigest(raw)
	bundleJSON := fmt.Sprintf(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"publicKey":{"hint":""}},"messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":"%s"},"signature":"%s"}}`,
		base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(sig))

	art, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer([]byte(bundleJSON), "application/vnd.dev.sigstore.bundle.v0.3+json")})
	if err != nil {
		t.Fatal(err)
	}
	art = mutate.ConfigMediaType(art, "application/vnd.dev.sigstore.bundle.v0.3+json")
	desc, err := remote.Head(f.repo.Tag("latest"))
	if err != nil {
		t.Fatal(err)
	}
	withSubject := mutate.Subject(art, *desc).(v1.Image)
	d, _ := withSubject.Digest()
	if err := remote.Write(f.repo.Digest(d.String()), withSubject); err != nil {
		t.Fatal(err)
	}
	if got := f.scan(SignaturePolicy{KeyPEM: f.pubPEM}); strings.Join(got, ",") != "image-no-provenance" {
		t.Errorf("referrer bundle: got %v", got)
	}
}

func (f *sigFixture) signDigest(sum []byte) []byte {
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, sum)
	if err != nil {
		f.t.Fatal(err)
	}
	return sig
}

func TestLegacyBundleConversion(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIUQ2k=\n-----END CERTIFICATE-----\n"
	_, err := legacyBundle([]byte("{}"), map[string]string{cosignSigAnnotation: "", cosignCertAnnotation: cert}, false)
	if err == nil {
		t.Error("a missing signature annotation should be an error")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	sum := sha256.Sum256([]byte("{}"))
	esig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "0.0.1", "kind": "hashedrekord",
		"spec": map[string]any{
			"data":      map[string]any{"hash": map[string]string{"algorithm": "sha256", "value": fmt.Sprintf("%x", sum)}},
			"signature": map[string]any{"content": base64.StdEncoding.EncodeToString(esig), "publicKey": map[string]string{"content": base64.StdEncoding.EncodeToString(pubPEM)}},
		},
	})
	rekor := fmt.Sprintf(`{"SignedEntryTimestamp":"c2V0","Payload":{"body":"%s","integratedTime":1700000000,"logIndex":42,"logID":"c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"}}`, base64.StdEncoding.EncodeToString(body))
	b, err := legacyBundle([]byte("{}"), map[string]string{cosignSigAnnotation: base64.StdEncoding.EncodeToString([]byte("sig")), cosignBundleAnnotation: rekor}, false)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := b.TlogEntries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("tlog entries = %v, %v", entries, err)
	}
	if e := b.Bundle.VerificationMaterial.TlogEntries[0]; e.KindVersion.Kind != "hashedrekord" || e.LogIndex != 42 {
		t.Errorf("tlog entry = %+v", e)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
