package keyset

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
)

func TestHybridGenesisKeysetAndManifestVerification(t *testing.T) {
	edPub, edPriv, err := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	pqPub, pqPriv, err := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	if err != nil {
		t.Fatal(err)
	}
	recPub, _, err := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	if err != nil {
		t.Fatal(err)
	}
	recB3, recS3, err := crypto.ComputeRecoveryCommitments(recPub)
	if err != nil {
		t.Fatal(err)
	}

	desc := Descriptor{
		OAPVersion: "0.5",
		Type:       "keyset",
		Sequence:   0,
		Policy:     crypto.PolicyHybridRequired,
		CreatedAt:  1797500000,
		Keys: []KeyEntry{
			{
				KeyID:  "k-ed-0",
				Alg:    crypto.SigEd25519,
				Usage:  []string{"sign_keyset", "sign_manifest", "sign_event"},
				PubKey: hex.EncodeToString(edPub),
			},
			{
				KeyID:  "k-pq-0",
				Alg:    crypto.SigMLDSA65,
				Usage:  []string{"sign_keyset", "sign_manifest", "sign_event"},
				PubKey: hex.EncodeToString(pqPub),
			},
		},
		NextRecoveryCommitments: &RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  recB3,
			SHA3256: recS3,
		},
	}

	unsignedBytes, _ := json.Marshal(desc)
	pubID, err := ComputeGenesisPublisherID(unsignedBytes)
	if err != nil {
		t.Fatalf("ComputeGenesisPublisherID: %v", err)
	}
	desc.PublisherID = pubID

	withIDBytes, _ := json.Marshal(desc)
	signingInput, err := jcs.SigningInput("keyset", withIDBytes)
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	edSig, err := crypto.Sign(crypto.SigEd25519, edPriv, signingInput)
	if err != nil {
		t.Fatal(err)
	}
	pqSig, err := crypto.Sign(crypto.SigMLDSA65, pqPriv, signingInput)
	if err != nil {
		t.Fatal(err)
	}

	desc.Signatures = []Signature{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(edSig)},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(pqSig)},
	}
	signedJSON, _ := json.Marshal(desc)

	verified, err := VerifyGenesis(signedJSON)
	if err != nil {
		t.Fatalf("VerifyGenesis valid hybrid keyset failed: %v", err)
	}
	if verified.PublisherID != pubID {
		t.Fatalf("publisher_id mismatch")
	}

	// Missing PQ signature must fail hybrid_required policy
	descOnlyEd := desc
	descOnlyEd.Signatures = desc.Signatures[:1]
	onlyEdJSON, _ := json.Marshal(descOnlyEd)
	if _, err := VerifyGenesis(onlyEdJSON); err == nil {
		t.Fatalf("expected hybrid_required failure when ML-DSA-65 signature is omitted")
	}
}
