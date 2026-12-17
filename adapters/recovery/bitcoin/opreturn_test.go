package bitcoin

import (
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
)

func TestEncodeDecodeAndBatonVerificationChain(t *testing.T) {
	ns := NamespaceTag("oap-ns:nostrface.co")
	var zero32 [32]byte
	superRoot0, _ := crypto.Hash(crypto.HashBLAKE3, []byte("super-root-0"))
	bundleHash0, _ := crypto.Hash(crypto.HashBLAKE3, []byte("full-cbor-0"))

	d0, err := ComputeCommitmentDigest(crypto.HashBLAKE3, ns, 0, zero32, zero32, superRoot0, bundleHash0)
	if err != nil {
		t.Fatalf("ComputeCommitmentDigest seq 0: %v", err)
	}

	genesisAnchor := Anchor{
		Mode:             ModeFullCheckpoint,
		Domain:           DomainAIModels,
		NamespaceTag:     ns,
		Sequence:         0,
		ItemCount:        2540,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		CommitmentDigest: d0,
		SlugHint:         "nostrface.co",
	}

	wire0, err := EncodeOpReturn(genesisAnchor)
	if err != nil {
		t.Fatalf("EncodeOpReturn seq 0: %v", err)
	}
	if len(wire0) != 68 { // 56 header + 12 "nostrface.co"
		t.Fatalf("expected 68 bytes, got %d", len(wire0))
	}

	dec0, err := DecodeOpReturn(wire0)
	if err != nil {
		t.Fatalf("DecodeOpReturn seq 0: %v", err)
	}
	if dec0.SlugHint != "nostrface.co" || !dec0.PQSigned || dec0.ItemCount != 2540 || dec0.CommitmentDigest != d0 {
		t.Fatalf("decoded genesis mismatch: %+v", dec0)
	}

	tx0ID := "1111111111111111111111111111111111111111111111111111111111111111"
	status0 := VerifyBatonLink(dec0, TxChainContext{
		TxID:                  tx0ID,
		OpReturnVout:          0,
		HasSpendableBatonVout: true,
	}, nil)
	if status0 != BatonGenesis {
		t.Fatalf("expected BatonGenesis, got %s", status0)
	}

	// Sequence #1: valid weekly incremental spending Tx[0].vout[1] at vin[0]
	prevTxBytes, _ := crypto.ParseLowerHex32(tx0ID)
	superRoot1, _ := crypto.Hash(crypto.HashBLAKE3, []byte("super-root-1"))
	deltaHash1, _ := crypto.Hash(crypto.HashBLAKE3, []byte("delta-cbor-1"))
	d1, err := ComputeCommitmentDigest(crypto.HashBLAKE3, ns, 1, d0, prevTxBytes, superRoot1, deltaHash1)
	if err != nil {
		t.Fatalf("ComputeCommitmentDigest seq 1: %v", err)
	}

	wire1, err := EncodeOpReturn(Anchor{
		Mode:             ModeIncrementalCheckpoint,
		Domain:           DomainAIModels,
		NamespaceTag:     ns,
		Sequence:         1,
		ItemCount:        47,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		CommitmentDigest: d1,
		SlugHint:         "nostrface.co",
	})
	if err != nil {
		t.Fatalf("EncodeOpReturn seq 1: %v", err)
	}
	dec1, err := DecodeOpReturn(wire1)
	if err != nil {
		t.Fatalf("DecodeOpReturn seq 1: %v", err)
	}

	tip0 := &VerifiedTip{TxID: tx0ID, Sequence: 0}
	tx1ID := "2222222222222222222222222222222222222222222222222222222222222222"
	status1 := VerifyBatonLink(dec1, TxChainContext{
		TxID:                  tx1ID,
		OpReturnVout:          0,
		HasSpendableBatonVout: true,
		HasVin0:               true,
		Vin0PrevTxID:          tx0ID,
		Vin0PrevVout:          1,
	}, tip0)
	if status1 != BatonVerified {
		t.Fatalf("expected BatonVerified, got %s", status1)
	}

	// Third-party spoof attempting to claim Seq #1 without spending Tx[0].vout[1]
	spoofStatus := VerifyBatonLink(dec1, TxChainContext{
		TxID:         "9999999999999999999999999999999999999999999999999999999999999999",
		OpReturnVout: 0,
		HasVin0:      true,
		Vin0PrevTxID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Vin0PrevVout: 0,
	}, tip0)
	if spoofStatus != BatonUnverifiedSpoof {
		t.Fatalf("expected BatonUnverifiedSpoof, got %s", spoofStatus)
	}

	// Legitimate wallet-loss Baton Reset on Seq #2 (Flags Bit 3 = 0x08)
	wire2Reset, err := EncodeOpReturn(Anchor{
		Mode:             ModeIncrementalCheckpoint,
		Domain:           DomainAIModels,
		NamespaceTag:     ns,
		Sequence:         2,
		ItemCount:        12,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		BatonReset:       true,
		CommitmentDigest: d1,
	})
	if err != nil {
		t.Fatalf("EncodeOpReturn seq 2 reset: %v", err)
	}
	if len(wire2Reset) != 56 {
		t.Fatalf("expected 56-byte header without slug, got %d", len(wire2Reset))
	}
	dec2, err := DecodeOpReturn(wire2Reset)
	if err != nil {
		t.Fatalf("DecodeOpReturn seq 2 reset: %v", err)
	}
	tip1 := &VerifiedTip{TxID: tx1ID, Sequence: 1}
	resetStatus := VerifyBatonLink(dec2, TxChainContext{
		TxID:         "3333333333333333333333333333333333333333333333333333333333333333",
		OpReturnVout: 0,
		HasVin0:      true,
		Vin0PrevTxID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Vin0PrevVout: 0,
	}, tip1)
	if resetStatus != BatonResetClaim {
		t.Fatalf("expected BatonResetClaim, got %s", resetStatus)
	}
}
