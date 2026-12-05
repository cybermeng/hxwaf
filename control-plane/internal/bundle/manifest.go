package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	ErrRollbackRejected  = errors.New("rollback rejected: incoming version must be strictly greater")
	ErrMissingSignature  = errors.New("missing cryptographic signature")
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	ErrChecksumMismatch  = errors.New("content sha256 mismatch")
)

// Manifest represents a platform-independent signed policy bundle manifest.
type Manifest struct {
	Version             uint64 `json:"version"`
	ContentSHA256       string `json:"content_sha256"`
	SchemaVersion       uint32 `json:"schema_version"`
	MinDataplaneVersion string `json:"min_dataplane_version"`
	Signature           string `json:"signature"`
}

// ComputeSHA256 returns the lowercase hex SHA-256 digest of a serialized policy bundle payload.
func ComputeSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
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
