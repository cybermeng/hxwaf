package bundle

import (
	"errors"
	"testing"
)

func TestValidateTransition(t *testing.T) {
	payload := []byte(`{"rules":[]}`)
	valid := Manifest{
		Version:             2,
		ContentSHA256:       ComputeSHA256(payload),
		SchemaVersion:       1,
		MinDataplaneVersion: "0.1.0",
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
