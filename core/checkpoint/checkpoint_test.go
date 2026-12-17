package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/manifest"
)

func TestFullAndIncrementalCheckpointToBitcoinOpReturn(t *testing.T) {
	edPub, edPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub, pqPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)

	ks := keyset.Descriptor{
		OAPVersion: "0.5",
		Type:       "keyset",
		Sequence:   0,
		Policy:     crypto.PolicyHybridRequired,
		CreatedAt:  1797500000,
		Keys: []keyset.KeyEntry{
			{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_checkpoint"}, PubKey: hex.EncodeToString(edPub)},
			{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_checkpoint"}, PubKey: hex.EncodeToString(pqPub)},
		},
	}
	raw, _ := json.Marshal(ks)
	pubID, _ := keyset.ComputeGenesisPublisherID(raw)
	ks.PublisherID = pubID
	withID, _ := json.Marshal(ks)
	sigIn, _ := jcs.SigningInput("keyset", withID)
	s1, _ := crypto.Sign(crypto.SigEd25519, edPriv, sigIn)
	s2, _ := crypto.Sign(crypto.SigMLDSA65, pqPriv, sigIn)
	ks.Signatures = []keyset.Signature{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(s1)},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(s2)},
	}
	ksRaw, _ := json.Marshal(ks)
	ksJCS, _ := jcs.Canonicalize(ksRaw)
	verifiedKS, err := keyset.VerifyGenesis(ksJCS)
	if err != nil {
		t.Fatal(err)
	}
	signers := []manifest.Signer{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	}

	active0 := []CatalogObject{{ObjectID: pubID, JCSBytes: ksJCS}}
	hdr0, hdr0JCS, bundle0, err := BuildAndSign(BuildInput{
		AuthorityID:      pubID,
		KeysetSequence:   0,
		CatalogNamespace: "oap-ns:nostrface.co",
		Mode:             "full",
		Sequence:         0,
		AllActiveObjects: active0,
		BundleRecordsJCS: [][]byte{ksJCS},
		CreatedAt:        1797501000,
	}, signers...)
	if err != nil {
		t.Fatalf("BuildAndSign seq 0: %v", err)
	}
	if _, err := Verify(hdr0JCS, bundle0, verifiedKS); err != nil {
		t.Fatalf("Verify seq 0: %v", err)
	}

	opRet0, err := hdr0.ToBitcoinOpReturn(bitcoin.DomainAIModels, "nostrface.co", true, false)
	if err != nil {
		t.Fatalf("ToBitcoinOpReturn: %v", err)
	}
	dec0, err := bitcoin.DecodeOpReturn(opRet0)
	if err != nil || dec0.CommitmentDigestHex() != hdr0.CommitmentDigestBLAKE3 {
		t.Fatalf("OP_RETURN commitment mismatch: %v", err)
	}

	// Seq #1 weekly incremental delta
	rec2, _ := jcs.Canonicalize([]byte(`{"created_at":1797501500,"oap_version":"0.5","type":"tree"}`))
	active1 := append(active0, CatalogObject{
		ObjectID: "oap-treeobj:blake3:2222222222222222222222222222222222222222222222222222222222222222",
		JCSBytes: rec2,
	})
	d0Bytes, _ := crypto.ParseLowerHex32(hdr0.CommitmentDigestBLAKE3)
	tx0 := "1111111111111111111111111111111111111111111111111111111111111111"

	hdr1, hdr1JCS, bundle1, err := BuildAndSign(BuildInput{
		AuthorityID:          pubID,
		KeysetSequence:       0,
		CatalogNamespace:     "oap-ns:nostrface.co",
		Mode:                 "incremental",
		Sequence:             1,
		PrevCheckpointID:     &hdr0.CheckpointID,
		PrevCommitmentDigest: d0Bytes,
		PrevChainTxIDHex:     tx0,
		AllActiveObjects:     active1,
		BundleRecordsJCS:     [][]byte{rec2},
		CreatedAt:            1797600000,
	}, signers...)
	if err != nil {
		t.Fatalf("BuildAndSign seq 1: %v", err)
	}
	if _, err := Verify(hdr1JCS, bundle1, verifiedKS); err != nil {
		t.Fatalf("Verify seq 1: %v", err)
	}
	if hdr1.ItemCount != 1 {
		t.Fatalf("incremental ItemCount = %d, want 1 delta record", hdr1.ItemCount)
	}
}
