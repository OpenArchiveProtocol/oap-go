package crypto

import (
	"errors"
	"testing"
)

func TestHashAgilityAndDigestFormatting(t *testing.T) {
	payload := []byte("Open Archive Protocol v0.5")
	for _, alg := range []HashAlg{HashBLAKE3, HashSHA256, HashSHA3_256} {
		sum, err := Hash(alg, payload)
		if err != nil {
			t.Fatalf("Hash(%s): %v", alg, err)
		}
		h, err := NewHasher(alg)
		if err != nil {
			t.Fatalf("NewHasher(%s): %v", alg, err)
		}
		_, _ = h.Write(payload)
		var streamed [32]byte
		copy(streamed[:], h.Sum(nil))
		if sum != streamed {
			t.Fatalf("streaming mismatch for %s", alg)
		}

		tagged := FormatDigest(alg, sum)
		gotAlg, gotSum, err := ParseDigest(tagged)
		if err != nil {
			t.Fatalf("ParseDigest(%s): %v", tagged, err)
		}
		if gotAlg != alg || gotSum != sum {
			t.Fatalf("round-trip digest mismatch for %s", alg)
		}
	}

	// Reject uppercase hex digests
	if _, err := ParseLowerHex32("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"); !errors.Is(err, ErrInvalidHexDigest) {
		t.Fatalf("expected uppercase hex rejection, got %v", err)
	}
}

func TestSignAndVerifyAllAlgorithms(t *testing.T) {
	msg := []byte("OAP-MANIFEST-v0.5\x00{\"created_at\":1797500000,\"oap_version\":\"0.5\",\"type\":\"manifest\"}")
	algs := []struct {
		alg     SigAlg
		pubSize int
		sigSize int
	}{
		{SigEd25519, Ed25519PublicKeySize, Ed25519SignatureSize},
		{SigMLDSA65, MLDSA65PublicKeySize, MLDSA65SignatureSize},
		{SigSLHDSASHA2_128s, SLHDSA128sPublicKeySize, SLHDSA128sSignatureSize},
		{SigSecp256k1Schnorr, BIP340PublicKeySize, BIP340SignatureSize},
	}

	for _, tc := range algs {
		pub, priv, err := GenerateKeyPair(tc.alg, nil)
		if err != nil {
			t.Fatalf("GenerateKeyPair(%s): %v", tc.alg, err)
		}
		if len(pub) != tc.pubSize {
			t.Fatalf("%s pubkey size = %d, want %d", tc.alg, len(pub), tc.pubSize)
		}
		sig, err := Sign(tc.alg, priv, msg)
		if err != nil {
			t.Fatalf("Sign(%s): %v", tc.alg, err)
		}
		if len(sig) != tc.sigSize {
			t.Fatalf("%s sig size = %d, want %d", tc.alg, len(sig), tc.sigSize)
		}
		if err := Verify(tc.alg, pub, msg, sig); err != nil {
			t.Fatalf("Verify(%s) valid signature failed: %v", tc.alg, err)
		}

		// Tamper with message
		tampered := append([]byte(nil), msg...)
		tampered[len(tampered)-2] ^= 0x01
		if err := Verify(tc.alg, pub, tampered, sig); !errors.Is(err, ErrVerificationFailed) {
			t.Fatalf("Verify(%s) tampered message expected ErrVerificationFailed, got %v", tc.alg, err)
		}
	}
}

func TestReservedFalconForbiddenInV05(t *testing.T) {
	if _, _, err := GenerateKeyPair(SigFNDSA512, nil); !errors.Is(err, ErrAlgorithmReservedInV05) {
		t.Fatalf("expected ErrAlgorithmReservedInV05, got %v", err)
	}
}

func TestColdRecoveryCommitmentsAndNoDowngrade(t *testing.T) {
	pub, _, err := GenerateKeyPair(SigSLHDSASHA2_128s, nil)
	if err != nil {
		t.Fatalf("GenerateKeyPair(slh-dsa): %v", err)
	}
	b3, s3, err := ComputeRecoveryCommitments(pub)
	if err != nil {
		t.Fatalf("ComputeRecoveryCommitments: %v", err)
	}
	if err := VerifyRecoveryCommitments(pub, b3, s3); err != nil {
		t.Fatalf("VerifyRecoveryCommitments valid failed: %v", err)
	}

	otherPub, _, _ := GenerateKeyPair(SigSLHDSASHA2_128s, nil)
	if err := VerifyRecoveryCommitments(otherPub, b3, s3); !errors.Is(err, ErrRecoveryMismatch) {
		t.Fatalf("expected ErrRecoveryMismatch, got %v", err)
	}

	// Strict No-Downgrade Rule
	if err := ValidatePolicyRotation(PolicyHybridRequired, PolicyClassicalWitness); !errors.Is(err, ErrPolicyDowngrade) {
		t.Fatalf("expected ErrPolicyDowngrade on hybrid_required -> classical_witness, got %v", err)
	}
	if err := ValidatePolicyRotation(PolicyClassicalWitness, PolicyHybridRequired); err != nil {
		t.Fatalf("upgrade classical_witness -> hybrid_required should succeed, got %v", err)
	}
}
