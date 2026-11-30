package image

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"

	"github.com/colibrisec/ojo/internal/model"
)

// SignaturePolicy says how to verify an image's cosign signatures and
// attestations. With KeyPEM, signatures must verify against that public key;
// otherwise they're keyless (Sigstore's Fulcio and Rekor), optionally pinned
// to a signer identity and OIDC issuer.
type SignaturePolicy struct {
	KeyPEM                   []byte
	Identity, IdentityRegexp string
	Issuer, IssuerRegexp     string
	// Note receives informational lines (who signed, what was checked).
	Note func(string)
	// trustedRoot overrides the Sigstore public-good root, and noSCT drops
	// the certificate transparency requirement (tests: a virtual Sigstore
	// issues certificates without SCTs).
	trustedRoot root.TrustedMaterial
	noSCT       bool
}

func (p SignaturePolicy) pinned() bool {
	return p.Identity != "" || p.IdentityRegexp != "" || p.Issuer != "" || p.IssuerRegexp != ""
}

func (p SignaturePolicy) note(format string, args ...any) {
	if p.Note != nil {
		p.Note(fmt.Sprintf(format, args...))
	}
}

const (
	cosignSigAnnotation    = "dev.cosignproject.cosign/signature"
	cosignCertAnnotation   = "dev.sigstore.cosign/certificate"
	cosignChainAnnotation  = "dev.sigstore.cosign/chain"
	cosignBundleAnnotation = "dev.sigstore.cosign/bundle"
	sigstoreBundlePrefix   = "application/vnd.dev.sigstore.bundle"
	slsaProvenancePrefix   = "https://slsa.dev/provenance/"
)

// signedThing is one signature or attestation found for an image, as a
// Sigstore bundle, plus what it must be checked against.
type signedThing struct {
	b           *bundle.Bundle
	payload     []byte // simple-signing payload of a legacy cosign signature
	attestation bool
	source      string
}

// checkSignatures verifies the cosign signatures and SLSA provenance of
// the image at each digest (the index and the platform manifest), and
// returns issues for what's missing or doesn't verify.
func checkSignatures(ref name.Reference, digests []v1.Hash, ropts []remote.Option, pol SignaturePolicy) []model.Issue {
	target := ref.Context().Name() + "@" + digests[0].String()
	issue := func(rule, sev, title, msg string) model.Issue {
		return model.Issue{Scanner: "signature", RuleID: rule, Title: title, Severity: sev, File: ref.String(), Message: msg, CWEs: []string{"CWE-347"}}
	}

	var things []signedThing
	var fetchErrs []string
	for _, d := range digests {
		found, err := findSignatures(ref.Context(), d, ropts)
		if err != nil {
			fetchErrs = append(fetchErrs, err.Error())
		}
		for i := range found {
			found[i].source += " for " + d.String()
		}
		things = append(things, found...)
	}

	var sigs, atts []signedThing
	for _, t := range things {
		if t.attestation {
			atts = append(atts, t)
		} else {
			sigs = append(sigs, t)
		}
	}
	if len(sigs) == 0 {
		msg := target + " has no cosign signature (checked the sha256-<digest>.sig tag and OCI referrers for the image and platform digests)"
		if len(fetchErrs) > 0 {
			msg += "; lookup errors: " + strings.Join(fetchErrs, "; ")
		}
		return []model.Issue{issue("image-unsigned", "MEDIUM", "Image is not signed", msg)}
	}

	v, err := newSigVerifier(pol)
	if err != nil {
		return []model.Issue{issue("image-signature-invalid", "HIGH", "Image signature could not be verified", "loading Sigstore trust material: "+err.Error())}
	}

	var issues []model.Issue
	ok, mismatch, failure := v.verifyAny(sigs, digests)
	switch {
	case ok != "":
		pol.note("%s: signature verified (%s)", target, ok)
	case mismatch != "":
		issues = append(issues, issue("image-signer-mismatch", "HIGH", "Image signed by an unexpected identity",
			fmt.Sprintf("%s has a valid signature, but not from the required signer: %s", target, mismatch)))
	default:
		issues = append(issues, issue("image-signature-invalid", "HIGH", "Image signature does not verify",
			fmt.Sprintf("%s has %d signature(s), none of which verify: %s", target, len(sigs), failure)))
	}

	var provenance []signedThing
	for _, a := range atts {
		if a.b.Bundle.GetDsseEnvelope() != nil && strings.HasPrefix(statementPredicateType(a.b), slsaProvenancePrefix) {
			provenance = append(provenance, a)
		}
	}
	if ok, _, _ := v.verifyAny(provenance, digests); ok != "" {
		pol.note("%s: SLSA provenance verified (%s)", target, ok)
	} else {
		msg := target + " has no SLSA provenance attestation that verifies"
		if len(provenance) > 0 {
			msg = fmt.Sprintf("%s has %d SLSA provenance attestation(s), none of which verify", target, len(provenance))
		}
		issues = append(issues, issue("image-no-provenance", "LOW", "No verified build provenance", msg+"; provenance records how and from what source the image was built"))
	}
	return issues
}

type sigVerifier struct {
	pol      SignaturePolicy
	material root.TrustedMaterial
	keyed    bool
}

func newSigVerifier(pol SignaturePolicy) (*sigVerifier, error) {
	v := &sigVerifier{pol: pol}
	var materials root.TrustedMaterialCollection
	tr := pol.trustedRoot
	if tr == nil {
		fetched, err := fetchTrustedRoot()
		if err != nil && len(pol.KeyPEM) == 0 {
			return nil, err
		}
		if fetched != nil {
			tr = fetched
		}
	}
	if tr != nil {
		materials = append(materials, tr)
	}
	if len(pol.KeyPEM) > 0 {
		pub, err := cryptoutils.UnmarshalPEMToPublicKey(pol.KeyPEM)
		if err != nil {
			return nil, fmt.Errorf("reading --signature-key: %w", err)
		}
		sv, err := signature.LoadVerifier(pub, crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("reading --signature-key: %w", err)
		}
		key := root.NewExpiringKey(sv, time.Time{}, time.Time{})
		materials = append(materials, root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) { return key, nil }))
		v.keyed = true
	}
	v.material = materials
	return v, nil
}

func fetchTrustedRoot() (*root.TrustedRoot, error) {
	tr, err := root.FetchTrustedRootWithOptions(tuf.DefaultOptions())
	if err == nil {
		return tr, nil
	}
	return root.FetchTrustedRootWithOptions(tuf.DefaultOptions().WithDisableLocalCache())
}

// verifyAny returns a description of the first thing that verifies under
// the policy; otherwise the signer of one that verifies only without the
// identity pin, or the first verification error.
func (v *sigVerifier) verifyAny(things []signedThing, digests []v1.Hash) (ok, mismatch, failure string) {
	for _, t := range things {
		res, err := v.verify(t, digests, true)
		if err == nil {
			return signerOf(res, t), "", ""
		}
		if failure == "" {
			failure = err.Error()
		}
		if v.pol.pinned() && !v.keyed {
			if res, err := v.verify(t, digests, false); err == nil && mismatch == "" {
				mismatch = signerOf(res, t)
			}
		}
	}
	return "", mismatch, failure
}

func (v *sigVerifier) verify(t signedThing, digests []v1.Hash, pinned bool) (*verify.VerificationResult, error) {
	var vopts []verify.VerifierOption
	entries, _ := t.b.TlogEntries()
	switch {
	case len(entries) > 0:
		vopts = append(vopts, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	case v.keyed:
		vopts = append(vopts, verify.WithNoObserverTimestamps())
	default:
		return nil, errors.New(t.source + ": keyless signature without a transparency log entry")
	}
	if !v.keyed && !v.pol.noSCT {
		vopts = append(vopts, verify.WithSignedCertificateTimestamps(1))
	}
	verifier, err := verify.NewVerifier(v.material, vopts...)
	if err != nil {
		return nil, err
	}

	var popts []verify.PolicyOption
	switch {
	case v.keyed:
		popts = append(popts, verify.WithKey())
	case pinned && v.pol.pinned():
		id, err := verify.NewShortCertificateIdentity(v.pol.Issuer, v.pol.IssuerRegexp, v.pol.Identity, v.pol.IdentityRegexp)
		if err != nil {
			return nil, err
		}
		popts = append(popts, verify.WithCertificateIdentity(id))
	default:
		popts = append(popts, verify.WithoutIdentitiesUnsafe())
	}

	var lastErr error
	for _, d := range digests {
		var artifact verify.ArtifactPolicyOption
		if t.payload != nil {
			if payloadDigest(t.payload) != d.String() {
				lastErr = fmt.Errorf("%s: signed payload names a different image digest", t.source)
				continue
			}
			artifact = verify.WithArtifact(bytes.NewReader(t.payload))
		} else {
			raw, _ := hex.DecodeString(d.Hex)
			artifact = verify.WithArtifactDigest("sha256", raw)
		}
		res, err := verifier.Verify(t.b, verify.NewPolicy(artifact, popts...))
		if err == nil {
			return res, nil
		}
		lastErr = fmt.Errorf("%s: %w", t.source, err)
	}
	return nil, lastErr
}

func signerOf(res *verify.VerificationResult, t signedThing) string {
	if res != nil && res.Signature != nil && res.Signature.Certificate != nil {
		c := res.Signature.Certificate
		return fmt.Sprintf("signed by %s, issuer %s, %s", c.SubjectAlternativeName, c.Issuer, t.source)
	}
	return "signed with the given key, " + t.source
}

func payloadDigest(payload []byte) string {
	var p struct {
		Critical struct {
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	return p.Critical.Image.Digest
}

func statementPredicateType(b *bundle.Bundle) string {
	env := b.Bundle.GetDsseEnvelope()
	if env == nil {
		return ""
	}
	var st struct {
		PredicateType string `json:"predicateType"`
	}
	json.Unmarshal(env.Payload, &st)
	return st.PredicateType
}

// findSignatures collects the cosign signatures and attestations attached
// to digest: the legacy sha256-<hex>.sig/.att tags and Sigstore bundles
// attached as OCI referrers.
func findSignatures(repo name.Repository, digest v1.Hash, ropts []remote.Option) ([]signedThing, error) {
	var out []signedThing
	var errs []string
	for _, suffix := range []string{".sig", ".att"} {
		tag := repo.Tag(digest.Algorithm + "-" + digest.Hex + suffix)
		img, err := remote.Image(tag, ropts...)
		if err != nil {
			if !isNotFound(err) {
				errs = append(errs, fmt.Sprintf("%s: %v", tag, err))
			}
			continue
		}
		found, err := legacySigned(img, suffix == ".att", tag.String())
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", tag, err))
		}
		out = append(out, found...)
	}

	idx, err := remote.Referrers(repo.Digest(digest.String()), ropts...)
	if err == nil {
		im, err := idx.IndexManifest()
		if err == nil {
			for _, desc := range im.Manifests {
				if !strings.HasPrefix(desc.ArtifactType, sigstoreBundlePrefix) {
					continue
				}
				src := "referrer " + desc.Digest.String()
				b, err := referrerBundle(repo, desc.Digest, ropts)
				if err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", src, err))
					continue
				}
				out = append(out, signedThing{b: b, attestation: b.Bundle.GetDsseEnvelope() != nil && !isCosignSignStatement(b), source: src})
			}
		}
	} else if !isNotFound(err) {
		errs = append(errs, fmt.Sprintf("referrers: %v", err))
	}
	if len(errs) > 0 {
		return out, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

// isCosignSignStatement reports whether a DSSE bundle is cosign's own
// signature statement rather than an attestation.
func isCosignSignStatement(b *bundle.Bundle) bool {
	return strings.HasPrefix(statementPredicateType(b), "https://sigstore.dev/cosign/sign/")
}

func isNotFound(err error) bool {
	s := err.Error()
	return strings.Contains(s, "MANIFEST_UNKNOWN") || strings.Contains(s, "NAME_UNKNOWN") || strings.Contains(s, "404") || strings.Contains(s, "not found")
}

func referrerBundle(repo name.Repository, d v1.Hash, ropts []remote.Option) (*bundle.Bundle, error) {
	img, err := remote.Image(repo.Digest(d.String()), ropts...)
	if err != nil {
		return nil, err
	}
	layers, err := img.Layers()
	if err != nil || len(layers) == 0 {
		return nil, fmt.Errorf("no bundle layer")
	}
	rc, err := layers[0].Compressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
	if err != nil {
		return nil, err
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(data); err != nil {
		return nil, err
	}
	return &b, nil
}

// legacySigned converts each layer of a cosign .sig/.att image into a
// Sigstore v0.1 bundle.
func legacySigned(img v1.Image, attestation bool, src string) ([]signedThing, error) {
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	var out []signedThing
	var firstErr error
	for i, desc := range m.Layers {
		l, err := img.LayerByDigest(desc.Digest)
		if err != nil {
			continue
		}
		rc, err := l.Compressed()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		rc.Close()
		if err != nil {
			continue
		}
		b, err := legacyBundle(data, desc.Annotations, attestation)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("layer %d: %w", i+1, err)
			}
			continue
		}
		t := signedThing{b: b, attestation: attestation, source: fmt.Sprintf("%s layer %d", src, i+1)}
		if !attestation {
			t.payload = data
		}
		out = append(out, t)
	}
	return out, firstErr
}

type cosignRekorBundle struct {
	SignedEntryTimestamp string `json:"SignedEntryTimestamp"`
	Payload              struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogIndex       int64  `json:"logIndex"`
		LogID          string `json:"logID"`
	} `json:"Payload"`
}

func legacyBundle(blob []byte, ann map[string]string, attestation bool) (*bundle.Bundle, error) {
	pb := &protobundle.Bundle{MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1", VerificationMaterial: &protobundle.VerificationMaterial{}}

	if certPEM := ann[cosignCertAnnotation]; certPEM != "" {
		var chain [][]byte
		rest := []byte(certPEM + "\n" + ann[cosignChainAnnotation])
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			chain = append(chain, block.Bytes)
		}
		if len(chain) == 0 {
			return nil, errors.New("unreadable certificate annotation")
		}
		certs := make([]*protocommon.X509Certificate, len(chain))
		for i, c := range chain {
			certs[i] = &protocommon.X509Certificate{RawBytes: c}
		}
		pb.VerificationMaterial.Content = &protobundle.VerificationMaterial_X509CertificateChain{
			X509CertificateChain: &protocommon.X509CertificateChain{Certificates: certs},
		}
	} else {
		pb.VerificationMaterial.Content = &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{}}
	}

	if attestation {
		var env struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
			Signatures  []struct {
				KeyID string `json:"keyid"`
				Sig   string `json:"sig"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(blob, &env); err != nil {
			return nil, fmt.Errorf("reading DSSE envelope: %w", err)
		}
		payload, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, fmt.Errorf("reading DSSE payload: %w", err)
		}
		de := &protodsse.Envelope{Payload: payload, PayloadType: env.PayloadType}
		for _, s := range env.Signatures {
			sig, err := base64.StdEncoding.DecodeString(s.Sig)
			if err != nil {
				return nil, fmt.Errorf("reading DSSE signature: %w", err)
			}
			de.Signatures = append(de.Signatures, &protodsse.Signature{Sig: sig, Keyid: s.KeyID})
		}
		pb.Content = &protobundle.Bundle_DsseEnvelope{DsseEnvelope: de}
	} else {
		sig, err := base64.StdEncoding.DecodeString(ann[cosignSigAnnotation])
		if err != nil || len(sig) == 0 {
			return nil, errors.New("missing or unreadable signature annotation")
		}
		sum := sha256.Sum256(blob)
		pb.Content = &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: sum[:]},
			Signature:     sig,
		}}
	}

	if raw := ann[cosignBundleAnnotation]; raw != "" {
		var rb cosignRekorBundle
		if err := json.Unmarshal([]byte(raw), &rb); err != nil {
			return nil, fmt.Errorf("reading Rekor bundle annotation: %w", err)
		}
		body, err := base64.StdEncoding.DecodeString(rb.Payload.Body)
		if err != nil {
			return nil, fmt.Errorf("reading Rekor entry: %w", err)
		}
		set, err := base64.StdEncoding.DecodeString(rb.SignedEntryTimestamp)
		if err != nil {
			return nil, fmt.Errorf("reading Rekor timestamp: %w", err)
		}
		logID, err := hex.DecodeString(rb.Payload.LogID)
		if err != nil {
			return nil, fmt.Errorf("reading Rekor log ID: %w", err)
		}
		var kv struct {
			Kind       string `json:"kind"`
			APIVersion string `json:"apiVersion"`
		}
		json.Unmarshal(body, &kv)
		pb.VerificationMaterial.TlogEntries = []*protorekor.TransparencyLogEntry{{
			LogIndex:          rb.Payload.LogIndex,
			LogId:             &protocommon.LogId{KeyId: logID},
			KindVersion:       &protorekor.KindVersion{Kind: kv.Kind, Version: kv.APIVersion},
			IntegratedTime:    rb.Payload.IntegratedTime,
			InclusionPromise:  &protorekor.InclusionPromise{SignedEntryTimestamp: set},
			CanonicalizedBody: body,
		}}
	}
	return bundle.NewBundle(pb)
}
