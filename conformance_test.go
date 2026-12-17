package oap_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"openarchiveprotocol.org/oap/adapters/bridges/nostrface"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/cbor"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
)

func specRoot(t *testing.T) string {
	t.Helper()
	candidate := filepath.Join("..", "spec")
	if st, err := os.Stat(candidate); err != nil || !st.IsDir() {
		t.Skipf("sibling ../spec repository not present at %s", candidate)
	}
	return candidate
}

func TestSpecJSONSchemasParseValid(t *testing.T) {
	sr := specRoot(t)
	schemas := []string{
		"keyset.schema.json",
		"tree.schema.json",
		"manifest.schema.json",
		"event.schema.json",
		"location.schema.json",
		"checkpoint.schema.json",
	}
	for _, name := range schemas {
		raw, err := os.ReadFile(filepath.Join(sr, "schemas", "v0.5", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("invalid JSON in %s: %v", name, err)
		}
		if parsed["$id"] == "" || parsed["type"] != "object" {
			t.Fatalf("schema %s missing $id or object type", name)
		}
	}
}

func TestConformance01JCSAndCBOR(t *testing.T) {
	sr := specRoot(t)
	raw, err := os.ReadFile(filepath.Join(sr, "vectors", "v0.5", "01-jcs-cbor", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Positive []struct {
			Name               string `json:"name"`
			InputJSON          string `json:"input_json"`
			ExpectedJCS        string `json:"expected_jcs"`
			ExpectedSigningHex string `json:"expected_signing_hex"`
			ExpectedDetCBORHex string `json:"expected_det_cbor_hex"`
			SigningRecordType  string `json:"signing_record_type"`
		} `json:"positive"`
		Negative []struct {
			Name      string `json:"name"`
			InputJSON string `json:"input_json"`
		} `json:"negative"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}

	for _, p := range suite.Positive {
		gotJCS, err := jcs.Canonicalize([]byte(p.InputJSON))
		if err != nil {
			t.Fatalf("%s: Canonicalize failed: %v", p.Name, err)
		}
		if string(gotJCS) != p.ExpectedJCS {
			t.Fatalf("%s: JCS mismatch:\n got: %s\nwant: %s", p.Name, gotJCS, p.ExpectedJCS)
		}
		if p.SigningRecordType != "" {
			sigIn, err := jcs.SigningInput(p.SigningRecordType, []byte(p.InputJSON))
			if err != nil {
				t.Fatalf("%s: SigningInput: %v", p.Name, err)
			}
			if hex.EncodeToString(sigIn) != p.ExpectedSigningHex {
				t.Fatalf("%s: SigningInput hex mismatch", p.Name)
			}
		}
		if p.ExpectedDetCBORHex != "" {
			cb, err := cbor.FromJSON([]byte(p.InputJSON))
			if err != nil {
				t.Fatalf("%s: cbor.FromJSON: %v", p.Name, err)
			}
			if hex.EncodeToString(cb) != p.ExpectedDetCBORHex {
				t.Fatalf("%s: CBOR hex mismatch", p.Name)
			}
			restored, err := cbor.ToCanonicalJCS(cb)
			if err != nil || string(restored) != p.ExpectedJCS {
				t.Fatalf("%s: CBOR -> JCS roundtrip failed", p.Name)
			}
		}
	}

	for _, n := range suite.Negative {
		if _, err := jcs.Canonicalize([]byte(n.InputJSON)); err == nil {
			t.Fatalf("%s: expected error for %s", n.Name, n.InputJSON)
		}
	}
}

func TestConformance02PackingV11(t *testing.T) {
	sr := specRoot(t)
	raw, err := os.ReadFile(filepath.Join(sr, "vectors", "v0.5", "02-packing-v1.1", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Vectors []struct {
			Name                string           `json:"name"`
			ExpectedOAPBlake3ID string           `json:"expected_oap_blake3_id"`
			ExpectedOAPSHA256ID string           `json:"expected_oap_sha256_id"`
			Entries             []filetree.Entry `json:"entries"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}

	for _, v := range suite.Vectors {
		if len(v.Entries) == 0 {
			continue
		}
		rebuilt, err := filetree.BuildTree(crypto.HashBLAKE3, v.Entries)
		if err != nil {
			t.Fatalf("%s: BuildTree: %v", v.Name, err)
		}
		if rebuilt.ContentID != v.ExpectedOAPBlake3ID {
			t.Fatalf("%s: ContentID = %s, want %s", v.Name, rebuilt.ContentID, v.ExpectedOAPBlake3ID)
		}
		if v.ExpectedOAPSHA256ID != "" {
			shaEntries := make([]filetree.Entry, len(v.Entries))
			for i, e := range v.Entries {
				shaEntries[i] = filetree.Entry{
					Path:           e.Path,
					Size:           e.Size,
					Hash:           "sha256:" + e.SHA256,
					BTMHPiecesRoot: e.BTMHPiecesRoot,
				}
			}
			shaTree, err := filetree.BuildTree(crypto.HashSHA256, shaEntries)
			if err != nil {
				t.Fatalf("%s: BuildTree(sha256): %v", v.Name, err)
			}
			if shaTree.ContentID != v.ExpectedOAPSHA256ID {
				t.Fatalf("%s: SHA256 ContentID = %s, want %s", v.Name, shaTree.ContentID, v.ExpectedOAPSHA256ID)
			}
		}
	}
}

func TestConformance03CryptoKeysets(t *testing.T) {
	sr := specRoot(t)
	raw, err := os.ReadFile(filepath.Join(sr, "vectors", "v0.5", "03-crypto-keysets", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		ExpectedPublisherID    string `json:"expected_publisher_id"`
		SignedGenesisKeysetJCS string `json:"signed_genesis_keyset_jcs"`
		ColdRecovery           struct {
			RevealedPubKeyHex     string `json:"revealed_pubkey_hex"`
			ExpectedBlake3Hex     string `json:"expected_blake3_hex"`
			ExpectedSha3256Hex    string `json:"expected_sha3_256_hex"`
			RotateEventSigningHex string `json:"rotate_event_signing_hex"`
			SLHDSASignatureHex    string `json:"slh_dsa_signature_hex"`
		} `json:"cold_recovery_verification"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}

	desc, err := keyset.VerifyGenesis([]byte(suite.SignedGenesisKeysetJCS))
	if err != nil {
		t.Fatalf("VerifyGenesis failed on golden hybrid keyset: %v", err)
	}
	if desc.PublisherID != suite.ExpectedPublisherID {
		t.Fatalf("PublisherID = %s, want %s", desc.PublisherID, suite.ExpectedPublisherID)
	}

	recPub, _ := hex.DecodeString(suite.ColdRecovery.RevealedPubKeyHex)
	if err := crypto.VerifyRecoveryCommitments(recPub, suite.ColdRecovery.ExpectedBlake3Hex, suite.ColdRecovery.ExpectedSha3256Hex); err != nil {
		t.Fatalf("VerifyRecoveryCommitments failed: %v", err)
	}
	rotMsg, _ := hex.DecodeString(suite.ColdRecovery.RotateEventSigningHex)
	slhSig, _ := hex.DecodeString(suite.ColdRecovery.SLHDSASignatureHex)
	if err := crypto.Verify(crypto.SigSLHDSASHA2_128s, recPub, rotMsg, slhSig); err != nil {
		t.Fatalf("SLH-DSA-SHA2-128s cold recovery signature verification failed: %v", err)
	}
}

func TestConformance04BitcoinOpReturnBaton(t *testing.T) {
	sr := specRoot(t)
	raw, err := os.ReadFile(filepath.Join(sr, "vectors", "v0.5", "04-bitcoin-opreturn-baton", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		NamespaceTagHex string `json:"namespace_tag_hex"`
		Cases           []struct {
			Name                string `json:"name"`
			PayloadHex          string `json:"payload_hex"`
			PayloadByteLength   int    `json:"payload_byte_length"`
			TxID                string `json:"txid"`
			PrevTip             *struct {
				TxID     string `json:"txid"`
				Sequence uint32 `json:"sequence"`
			} `json:"prev_tip"`
			Vin0PrevTxID        *string `json:"vin0_prev_txid"`
			Vin0PrevVout        *uint32 `json:"vin0_prev_vout"`
			ExpectedCommitment  string  `json:"expected_commitment"`
			ExpectedBatonStatus string  `json:"expected_baton_status"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}

	for _, tc := range suite.Cases {
		payload, err := hex.DecodeString(tc.PayloadHex)
		if err != nil {
			t.Fatal(err)
		}
		if len(payload) != tc.PayloadByteLength {
			t.Fatalf("%s: byte length = %d, want %d", tc.Name, len(payload), tc.PayloadByteLength)
		}
		dec, err := bitcoin.DecodeOpReturn(payload)
		if err != nil {
			t.Fatalf("%s: DecodeOpReturn: %v", tc.Name, err)
		}
		if dec.NamespaceHex() != suite.NamespaceTagHex {
			t.Fatalf("%s: NamespaceHex mismatch", tc.Name)
		}
		if dec.CommitmentDigestHex() != tc.ExpectedCommitment {
			t.Fatalf("%s: CommitmentDigest mismatch", tc.Name)
		}
		reencoded, err := bitcoin.EncodeOpReturn(*dec)
		if err != nil || !bytes.Equal(reencoded, payload) {
			t.Fatalf("%s: EncodeOpReturn round-trip mismatch", tc.Name)
		}

		var tip *bitcoin.VerifiedTip
		if tc.PrevTip != nil {
			tip = &bitcoin.VerifiedTip{TxID: tc.PrevTip.TxID, Sequence: tc.PrevTip.Sequence}
		}
		ctx := bitcoin.TxChainContext{TxID: tc.TxID}
		if tc.Vin0PrevTxID != nil && tc.Vin0PrevVout != nil {
			ctx.HasVin0 = true
			ctx.Vin0PrevTxID = *tc.Vin0PrevTxID
			ctx.Vin0PrevVout = *tc.Vin0PrevVout
		}
		status := bitcoin.VerifyBatonLink(dec, ctx, tip)
		if string(status) != tc.ExpectedBatonStatus {
			t.Fatalf("%s: BatonStatus = %s, want %s", tc.Name, status, tc.ExpectedBatonStatus)
		}
	}
}

func TestConformance05LiveNostrFaceKind2003Bridge(t *testing.T) {
	sr := specRoot(t)
	raw, err := os.ReadFile(filepath.Join(sr, "vectors", "v0.5", "05-nostr-kind2003-bridge", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Cases []struct {
			Event                 nostrface.NostrEvent `json:"event"`
			ExpectedPublisherID   string               `json:"expected_publisher_id"`
			ExpectedLogicalItemID string               `json:"expected_logical_item_id"`
			ExpectedBTIH          string               `json:"expected_btih"`
			ExpectedOAPContentID  string               `json:"expected_oap_content_id"`
			ExpectedMissingSHA256 []string             `json:"expected_missing_sha256"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	if len(suite.Cases) != 3 {
		t.Fatalf("expected 3 live NostrFace kind:2003 fixtures, got %d", len(suite.Cases))
	}

	for _, tc := range suite.Cases {
		res, err := nostrface.BridgeKind2003(&tc.Event, nil)
		if err != nil {
			t.Fatalf("BridgeKind2003(%s): %v", tc.Event.ID, err)
		}
		if res.PublisherID != tc.ExpectedPublisherID {
			t.Fatalf("PublisherID = %s, want %s", res.PublisherID, tc.ExpectedPublisherID)
		}
		if res.LogicalItemID != tc.ExpectedLogicalItemID || res.InfoHashV1 != tc.ExpectedBTIH {
			t.Fatalf("metadata mismatch on %s", tc.Event.ID)
		}
		if tc.ExpectedOAPContentID != "" {
			if res.Tree == nil || res.Tree.ContentID != tc.ExpectedOAPContentID {
				t.Fatalf("ContentID mismatch on %s: got %+v, want %s", tc.Event.ID, res.Tree, tc.ExpectedOAPContentID)
			}
		} else if len(res.MissingFileHashes) != len(tc.ExpectedMissingSHA256) {
			t.Fatalf("MissingFileHashes = %v, want %v", res.MissingFileHashes, tc.ExpectedMissingSHA256)
		}
	}
}
