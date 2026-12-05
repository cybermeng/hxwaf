package bundle

import (
	"bytes"
	"errors"
	"testing"
)

func TestValidateTransition(t *testing.T) {
	payload := []byte(`{"rules":[]}`)
	valid := Manifest{
		Version:             2,
		ContentSHA256:       ComputeSHA256(payload),
		SchemaVersion:       1,
		MinDataplaneVersion: "0.2.0",
		Signature:           "sig-test",
	}

	if err := ValidateTransition(1, 1, valid, payload); err != nil {
		t.Fatalf("expected valid transition, got %v", err)
	}

	if err := ValidateTransition(2, 1, valid, payload); !errors.Is(err, ErrRollbackRejected) {
		t.Fatalf("expected ErrRollbackRejected, got %v", err)
	}

	badDigest := valid
	badDigest.ContentSHA256 = "0000"
	if err := ValidateTransition(1, 1, badDigest, payload); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
}

func TestSignAndVerifyEnvelope(t *testing.T) {
	privHex, pubHex, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	payload := []byte(`{"rules":[{"id":"r1"}]}`)
	env, err := SignEnvelope(3, 1, "0.2.0", payload, privHex)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	decoded, err := VerifyEnvelope(2, 1, env, pubHex)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("payload mismatch")
	}

	// Tampered version breaks Ed25519 signature verification.
	tampered := env
	tampered.Manifest.Version = 99
	if _, err := VerifyEnvelope(2, 1, tampered, pubHex); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered manifest, got %v", err)
	}
}
