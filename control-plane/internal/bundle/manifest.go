package bundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	ErrRollbackRejected  = errors.New("rollback rejected: incoming version must be strictly greater")
	ErrMissingSignature  = errors.New("missing cryptographic signature")
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	ErrChecksumMismatch  = errors.New("content sha256 mismatch")
	ErrInvalidSignature  = errors.New("invalid ed25519 signature")
	ErrInvalidKey        = errors.New("invalid ed25519 key length or hex")
)

// Manifest represents a platform-independent signed policy bundle manifest.
type Manifest struct {
	Version             uint64 `json:"version"`
	ContentSHA256       string `json:"content_sha256"`
	SchemaVersion       uint32 `json:"schema_version"`
	MinDataplaneVersion string `json:"min_dataplane_version"`
	Signature           string `json:"signature"`
}

// SignedBundleEnvelope mirrors hxwaf_bundle::SignedBundleEnvelope across Go Control Plane and Rust Data Plane.
type SignedBundleEnvelope struct {
	Manifest   Manifest `json:"manifest"`
	PayloadB64 string   `json:"payload_b64"`
}

// ComputeSHA256 returns the lowercase hex SHA-256 digest of a serialized policy bundle payload.
func ComputeSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// CanonicalSigningMessage builds the exact byte string signed/verified by both Go and Rust BoringSSL.
func CanonicalSigningMessage(m Manifest) []byte {
	return []byte(fmt.Sprintf(
		"hxwaf-bundle-v1\n%d\n%d\n%s\n%s",
		m.Version, m.SchemaVersion, m.MinDataplaneVersion, m.ContentSHA256,
	))
}

// GenerateEd25519Keypair returns (privateSeedHex32B, publicKeyHex32B).
func GenerateEd25519Keypair() (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(priv.Seed()), hex.EncodeToString(pub), nil
}

// SignEnvelope creates a signed immutable bundle envelope verifiable by Rust hxwaf-bundle / hxwafctl.
func SignEnvelope(version uint64, schemaVersion uint32, minDataplane string, payload []byte, privateSeedHex string) (SignedBundleEnvelope, error) {
	seed, err := hex.DecodeString(privateSeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		return SignedBundleEnvelope{}, ErrInvalidKey
	}
	priv := ed25519.NewKeyFromSeed(seed)
	manifest := Manifest{
		Version:             version,
		ContentSHA256:       ComputeSHA256(payload),
		SchemaVersion:       schemaVersion,
		MinDataplaneVersion: minDataplane,
	}
	sig := ed25519.Sign(priv, CanonicalSigningMessage(manifest))
	manifest.Signature = hex.EncodeToString(sig)

	return SignedBundleEnvelope{
		Manifest:   manifest,
		PayloadB64: base64.StdEncoding.EncodeToString(payload),
	}, nil
}

// VerifyEnvelope validates anti-rollback, SHA-256 integrity, and Ed25519 signature, returning decoded payload bytes.
func VerifyEnvelope(currentVersion uint64, maxSchema uint32, env SignedBundleEnvelope, publicKeyHex string) ([]byte, error) {
	pub, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidKey
	}
	payload, err := base64.StdEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return nil, err
	}
	if err := ValidateTransition(currentVersion, maxSchema, env.Manifest, payload); err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(env.Manifest.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}
	if !ed25519.Verify(pub, CanonicalSigningMessage(env.Manifest), sig) {
		return nil, ErrInvalidSignature
	}
	return payload, nil
}

// ValidateTransition enforces monotonic bundle versioning, signature presence, and digest integrity.
func ValidateTransition(currentVersion uint64, maxSchema uint32, incoming Manifest, payload []byte) error {
	if incoming.Version <= currentVersion {
		return fmt.Errorf("%w: current=%d incoming=%d", ErrRollbackRejected, currentVersion, incoming.Version)
	}
	if incoming.Signature == "" {
		return ErrMissingSignature
	}
	if incoming.SchemaVersion == 0 || incoming.SchemaVersion > maxSchema {
		return fmt.Errorf("%w: %d", ErrUnsupportedSchema, incoming.SchemaVersion)
	}
	if ComputeSHA256(payload) != incoming.ContentSHA256 {
		return ErrChecksumMismatch
	}
	return nil
}
