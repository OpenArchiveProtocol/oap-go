package oap_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"openarchiveprotocol.org/oap/adapters/bridges/nostrface"
	"openarchiveprotocol.org/oap/adapters/discovery/httpsync"
	"openarchiveprotocol.org/oap/adapters/distribution/btcanonical"
	"openarchiveprotocol.org/oap/adapters/distribution/httpsdist"
	"openarchiveprotocol.org/oap/adapters/distribution/ipfsdist"
	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/cbor"
	"openarchiveprotocol.org/oap/core/checkpoint"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/lifecycle"
	"openarchiveprotocol.org/oap/core/manifest"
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
		CBORNegative []struct {
			Name    string `json:"name"`
			CBORHex string `json:"cbor_hex"`
		} `json:"cbor_negative"`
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
				t.Fatalf("%s: CBOR hex mismatch:\n got: %x\nwant: %s", p.Name, cb, p.ExpectedDetCBORHex)
			}
			restored, err := cbor.ToCanonicalJCS(cb)
			if err != nil || string(restored) != p.ExpectedJCS {
				t.Fatalf("%s: CBOR -> JCS roundtrip failed (err=%v, restored=%s)", p.Name, err, restored)
			}
		}
	}

	for _, n := range suite.Negative {
		if _, err := jcs.Canonicalize([]byte(n.InputJSON)); err == nil {
			t.Fatalf("%s: expected JCS error for %s", n.Name, n.InputJSON)
		}
		if _, err := cbor.FromJSON([]byte(n.InputJSON)); err == nil {
			t.Fatalf("%s: expected cbor.FromJSON error for %s", n.Name, n.InputJSON)
		}
	}

	for _, cn := range suite.CBORNegative {
		rawCBOR, err := hex.DecodeString(cn.CBORHex)
		if err != nil {
			t.Fatalf("%s: bad fixture hex: %v", cn.Name, err)
		}
		if _, err := cbor.ToCanonicalJCS(rawCBOR); err == nil {
			t.Fatalf("%s: expected cbor.ToCanonicalJCS rejection for %s", cn.Name, cn.CBORHex)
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
		NegativePaths []string `json:"negative_paths"`
		Vectors       []struct {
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

	for _, badPath := range suite.NegativePaths {
		if err := filetree.ValidateRelativePath(badPath); err == nil {
			t.Fatalf("expected ValidateRelativePath rejection for %q", badPath)
		}
	}

	// Verify root-escaping symlink rejection in WalkDirectory.
	outer := t.TempDir()
	outsideFile := filepath.Join(outer, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Join(outer, "pkg")
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ok.txt"), []byte("ok"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(rootDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := filetree.WalkDirectory(rootDir, crypto.HashBLAKE3); !errors.Is(err, filetree.ErrSymlinkEscapes) {
		t.Fatalf("expected ErrSymlinkEscapes on root-escaping symlink, got %v", err)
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
		NegativeCases []struct {
			Name         string `json:"name"`
			Kind         string `json:"kind"`
			ErrorClass   string `json:"error_class"`
			RawKeysetJCS string `json:"raw_keyset_jcs"`
		} `json:"negative_cases"`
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

	for _, nc := range suite.NegativeCases {
		switch nc.Kind {
		case "genesis":
			if _, err := keyset.VerifyGenesis([]byte(nc.RawKeysetJCS)); err == nil {
				t.Fatalf("%s: expected VerifyGenesis failure", nc.Name)
			}
		case "rotation_from_golden_genesis":
			if _, err := keyset.VerifyRotation([]byte(suite.SignedGenesisKeysetJCS), []byte(nc.RawKeysetJCS)); err == nil {
				t.Fatalf("%s: expected VerifyRotation failure", nc.Name)
			}
		default:
			t.Fatalf("unknown negative case kind %q", nc.Kind)
		}
	}

	// Also verify unsigned classical_witness synthesis rejects reserved fn-dsa-512.
	_, synthBytes, err := keyset.SynthesizeClassicalWitnessID(crypto.SigFNDSA512, bytes.Repeat([]byte{0xaa}, 32))
	if err == nil {
		if _, verr := keyset.VerifyGenesis(synthBytes); !errors.Is(verr, crypto.ErrAlgorithmReservedInV05) {
			t.Fatalf("expected ErrAlgorithmReservedInV05 on classical_witness fn-dsa-512 genesis, got %v", verr)
		}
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

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type coldPrecedenceFixtureRotation struct {
	ID                      string `json:"id"`
	BaseSequence            uint64 `json:"base_sequence"`
	NewSequence             uint64 `json:"new_sequence"`
	ParentID                string `json:"parent_id"`
	IsColdReveal            bool   `json:"is_cold_reveal"`
	FinalizedCheckpointSeq  uint64 `json:"finalized_checkpoint_seq"`
	ReplacementKeysetDigest string `json:"replacement_keyset_digest"`
}

func TestConformanceV06Draft4(t *testing.T) {
	sr := specRoot(t)
	raw, err := os.ReadFile(filepath.Join(sr, "drafts", "v0.6", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}

	var suite struct {
		Target  string `json:"target"`
		Mirrors []struct {
			Transport string `json:"transport"`
			BytesHex  string `json:"bytes_hex"`
			Match     bool   `json:"match"`
			URL       string `json:"url"`
			CID       string `json:"cid"`
		} `json:"mirrors"`
		CheckpointPack struct {
			RootName       string `json:"root_name"`
			FilePath       string `json:"file_path"`
			PieceLength    int    `json:"piece_length"`
			CBORHex        string `json:"cbor_hex"`
			BTMHPiecesRoot string `json:"btmh_pieces_root"`
			InfoByteLength int    `json:"info_byte_length"`
			ExpectedBTIH   string `json:"expected_btih"`
			ExpectedBTMH   string `json:"expected_btmh"`
			EnvelopeHex    string `json:"envelope_hex"`
		} `json:"checkpoint_pack"`
		CommitmentChain struct {
			HashAlg      string `json:"hash_alg"`
			HashCode     uint8  `json:"hash_code"`
			NamespaceHex string `json:"namespace_hex"`
			Steps        []struct {
				Sequence      uint32            `json:"sequence"`
				Mode          string            `json:"mode"`
				ModeCode      uint8             `json:"mode_code"`
				TxID          string            `json:"txid"`
				ItemCount     uint32            `json:"item_count"`
				Records       []json.RawMessage `json:"records"`
				Keyset        json.RawMessage   `json:"keyset"`
				SuperRoot     string            `json:"super_root"`
				PayloadDigest string            `json:"payload_digest"`
				Commitment    string            `json:"commitment"`
				EnvelopeHex   string            `json:"envelope_hex"`
			} `json:"steps"`
		} `json:"commitment_chain"`
		Envelopes []struct {
			Name     string `json:"name"`
			Hex      string `json:"hex"`
			Expected string `json:"expected"`
		} `json:"envelopes"`
		BatonResetTiebreak []struct {
			Name               string                        `json:"name"`
			MinConfirmations   int                           `json:"min_confirmations"`
			Candidates         []bitcoin.BatonResetCandidate `json:"candidates"`
			ExpectedWinnerTxID *string                       `json:"expected_winner_txid"`
		} `json:"baton_reset_tiebreak"`
		ColdRecoveryPrecedence []struct {
			Name                 string                          `json:"name"`
			Rotations            []coldPrecedenceFixtureRotation `json:"rotations"`
			ExpectedActiveChain  []string                        `json:"expected_active_chain"`
			ExpectedEquivocation bool                            `json:"expected_equivocation"`
		} `json:"cold_recovery_precedence"`
		PieceLengths []struct {
			SizeBytes  uint64 `json:"size_bytes"`
			PieceBytes int    `json:"piece_bytes"`
		} `json:"piece_lengths"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}

	// 1. Unified 22-step exact integer piece-length ladder
	for _, pc := range suite.PieceLengths {
		got := btcanonical.PirateFacePieceLength(pc.SizeBytes)
		if got != pc.PieceBytes {
			t.Fatalf("PirateFacePieceLength(%d) = %d, want %d", pc.SizeBytes, got, pc.PieceBytes)
		}
	}

	// 2. HTTPS & IPFS mirror identity vectors
	for i, m := range suite.Mirrors {
		body, err := hex.DecodeString(m.BytesHex)
		if err != nil {
			t.Fatal(err)
		}
		switch m.Transport {
		case "https":
			client := &httpsdist.Client{
				Transfer: rtFunc(func(req *http.Request) (*http.Response, error) {
					rec := httptest.NewRecorder()
					rec.WriteHeader(http.StatusOK)
					_, _ = rec.Write(body)
					return rec.Result(), nil
				}),
			}
			_, ferr := client.FetchVerifiedBlob(context.Background(), m.URL, suite.Target, 0, nil)
			if (ferr == nil) != m.Match {
				t.Fatalf("mirror[%d] https match=%v, got err=%v", i, m.Match, ferr)
			}
		case "ipfs":
			cid := ipfsdist.RawCIDv1(body)
			if cid.Canonical != m.CID {
				t.Fatalf("mirror[%d] CIDv1 = %s, want %s", i, cid.Canonical, m.CID)
			}
			sum, _ := crypto.Hash(crypto.HashSHA256, body)
			gotID := "oap:blob:" + crypto.FormatDigest(crypto.HashSHA256, sum)
			if (gotID == suite.Target) != m.Match {
				t.Fatalf("mirror[%d] ipfs match mismatch", i)
			}
		}
	}

	// 3. Single-file oap-checkpoint packing & BTIH locator vector
	cpCBOR, err := hex.DecodeString(suite.CheckpointPack.CBORHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cbor.ToCanonicalJCS(cpCBOR); err != nil {
		t.Fatalf("checkpoint_pack CBOR is not strict Core Deterministic CBOR: %v", err)
	}
	pack, err := btcanonical.PackCheckpointCBOR(cpCBOR)
	if err != nil {
		t.Fatalf("PackCheckpointCBOR: %v", err)
	}
	if pack.PieceLength != suite.CheckpointPack.PieceLength ||
		len(pack.InfoBytes) != suite.CheckpointPack.InfoByteLength ||
		pack.InfoHashV1 != suite.CheckpointPack.ExpectedBTIH ||
		pack.InfoHashV2 != suite.CheckpointPack.ExpectedBTMH {
		t.Fatalf("checkpoint_pack mismatch: len=%d btih=%s btmh=%s",
			len(pack.InfoBytes), pack.InfoHashV1, pack.InfoHashV2)
	}
	cpEnvBytes, _ := hex.DecodeString(suite.CheckpointPack.EnvelopeHex)
	cpDec, err := bitcoin.DecodeOpReturnV06(cpEnvBytes)
	if err != nil || cpDec.BTIHLocatorHex() != suite.CheckpointPack.ExpectedBTIH {
		t.Fatalf("checkpoint_pack envelope decode failed: dec=%+v err=%v", cpDec, err)
	}

	// 4. 4-mode commitment chain (full -> batch -> key_lifecycle -> incremental)
	alg := crypto.HashAlg(suite.CommitmentChain.HashAlg)
	nsSlice, _ := hex.DecodeString(suite.CommitmentChain.NamespaceHex)
	var nsTag [8]byte
	copy(nsTag[:], nsSlice)

	activeMap := map[string][]byte{}
	var prevD [32]byte
	var prevTx [32]byte

	for _, step := range suite.CommitmentChain.Steps {
		var rN, bN [32]byte
		switch step.Mode {
		case "full", "incremental", "batch":
			recList := make([][]byte, len(step.Records))
			for i, r := range step.Records {
				canonR, err := jcs.Canonicalize(r)
				if err != nil {
					t.Fatal(err)
				}
				recList[i] = canonR
				var peek struct {
					ManifestID string `json:"manifest_id"`
				}
				_ = json.Unmarshal(canonR, &peek)
				activeMap[peek.ManifestID] = canonR
			}
			objs := make([]checkpoint.CatalogObject, 0, len(activeMap))
			for id, rawObj := range activeMap {
				objs = append(objs, checkpoint.CatalogObject{ObjectID: id, JCSBytes: rawObj})
			}
			rN, err = checkpoint.ComputeSuperRootForAlg(alg, objs)
			if err != nil {
				t.Fatalf("seq %d ComputeSuperRootForAlg: %v", step.Sequence, err)
			}
			bN, _, err = checkpoint.ComputeModePayloadDigest(alg, step.Mode, step.Sequence, recList)
			if err != nil {
				t.Fatalf("seq %d ComputeModePayloadDigest: %v", step.Sequence, err)
			}
		case "key_lifecycle":
			objs := make([]checkpoint.CatalogObject, 0, len(activeMap))
			for id, rawObj := range activeMap {
				objs = append(objs, checkpoint.CatalogObject{ObjectID: id, JCSBytes: rawObj})
			}
			rN, err = checkpoint.ComputeSuperRootForAlg(alg, objs)
			if err != nil {
				t.Fatalf("seq %d ComputeSuperRootForAlg: %v", step.Sequence, err)
			}
			bN, err = keyset.ComputeKeysetAnchorDigest(alg, step.Keyset)
			if err != nil {
				t.Fatalf("seq %d ComputeKeysetAnchorDigest: %v", step.Sequence, err)
			}
		default:
			t.Fatalf("unexpected mode %s", step.Mode)
		}

		if hex.EncodeToString(rN[:]) != step.SuperRoot {
			t.Fatalf("seq %d super_root = %x, want %s", step.Sequence, rN, step.SuperRoot)
		}
		if hex.EncodeToString(bN[:]) != step.PayloadDigest {
			t.Fatalf("seq %d payload_digest = %x, want %s", step.Sequence, bN, step.PayloadDigest)
		}

		dN, err := bitcoin.ComputeCommitmentDigest(alg, nsTag, step.Sequence, prevD, prevTx, rN, bN)
		if err != nil {
			t.Fatalf("seq %d ComputeCommitmentDigest: %v", step.Sequence, err)
		}
		if hex.EncodeToString(dN[:]) != step.Commitment {
			t.Fatalf("seq %d commitment = %x, want %s", step.Sequence, dN, step.Commitment)
		}

		envRaw, _ := hex.DecodeString(step.EnvelopeHex)
		envDec, err := bitcoin.DecodeOpReturnV06(envRaw)
		if err != nil {
			t.Fatalf("seq %d DecodeOpReturnV06: %v", step.Sequence, err)
		}
		if uint8(envDec.Mode) != step.ModeCode || envDec.ItemCount != step.ItemCount || envDec.CommitmentDigest != dN {
			t.Fatalf("seq %d envelope field mismatch: got mode=%d count=%d", step.Sequence, envDec.Mode, envDec.ItemCount)
		}
		if step.Mode == "key_lifecycle" {
			var ksMeta struct {
				Sequence uint64 `json:"sequence"`
			}
			if err := json.Unmarshal(step.Keyset, &ksMeta); err != nil {
				t.Fatalf("seq %d unmarshal keyset: %v", step.Sequence, err)
			}
			wantCount := uint32(0xffffffff)
			if ksMeta.Sequence < 0xffffffff {
				wantCount = uint32(ksMeta.Sequence)
			}
			if step.ItemCount != wantCount {
				t.Fatalf("seq %d key_lifecycle item_count = %d, want %d", step.Sequence, step.ItemCount, wantCount)
			}
		}
		reenc, err := bitcoin.EncodeOpReturnV06(*envDec)
		if err != nil || !bytes.Equal(reenc, envRaw) {
			t.Fatalf("seq %d EncodeOpReturnV06 roundtrip mismatch", step.Sequence)
		}

		prevD = dN
		prevTx, _ = crypto.ParseLowerHex32(step.TxID)
	}

	// 5. Strict OAP\x06 envelope framing vectors
	for _, ev := range suite.Envelopes {
		rawEnv, err := hex.DecodeString(ev.Hex)
		if err != nil {
			t.Fatal(err)
		}
		dec, derr := bitcoin.DecodeOpReturnV06(rawEnv)
		switch ev.Expected {
		case "reject":
			if derr == nil {
				t.Fatalf("envelope %q: expected rejection, got %+v", ev.Name, dec)
			}
		case "no_locator":
			if derr != nil || dec.HasBTIHLocator {
				t.Fatalf("envelope %q: expected no_locator, got dec=%+v err=%v", ev.Name, dec, derr)
			}
		default:
			if derr != nil || dec.BTIHLocatorHex() != ev.Expected {
				t.Fatalf("envelope %q: got btih=%v err=%v, want %s", ev.Name, dec, derr, ev.Expected)
			}
		}
	}

	// 6. Deterministic baton_reset collision tie-breaking vectors
	for _, tb := range suite.BatonResetTiebreak {
		winner, ok := bitcoin.SelectWinningBatonReset(tb.Candidates, tb.MinConfirmations)
		if tb.ExpectedWinnerTxID == nil {
			if ok {
				t.Fatalf("baton_reset_tiebreak %q: expected no winner, got %s", tb.Name, winner)
			}
		} else if !ok || winner != *tb.ExpectedWinnerTxID {
			t.Fatalf("baton_reset_tiebreak %q: got (%s, %v), want %s", tb.Name, winner, ok, *tb.ExpectedWinnerTxID)
		}
	}

	// 7. Mechanical cold-recovery precedence vectors against real cryptographic lifecycle.Engine
	for _, cr := range suite.ColdRecoveryPrecedence {
		verifyColdRecoveryPrecedenceVector(t, cr.Name, cr.Rotations, cr.ExpectedActiveChain, cr.ExpectedEquivocation)
	}
}

func verifyColdRecoveryPrecedenceVector(
	t *testing.T,
	name string,
	rotations []coldPrecedenceFixtureRotation,
	expectedChain []string,
	expectedEquiv bool,
) {
	t.Helper()
	type ksNode struct {
		seq        uint64
		ksJCS      []byte
		ksDigest   string
		pubHex     string
		recPub     []byte
		recPriv    []byte
		rotEvJCS   []byte
		isCold     bool
		chkSeq     uint64
		parentID   string
	}

	genEdPub, genEdPriv, err := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	genRecPub, genRecPriv, err := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	if err != nil {
		t.Fatal(err)
	}
	b3Hex, s3Hex, err := crypto.ComputeRecoveryCommitments(genRecPub)
	if err != nil {
		t.Fatal(err)
	}
	genJCS, err := keyset.SignGenesis(&keyset.Descriptor{
		Policy:    crypto.PolicyClassicalWitness,
		CreatedAt: 1797600000,
		Keys: []keyset.KeyEntry{
			{KeyID: "k0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(genEdPub)},
		},
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  b3Hex,
			SHA3256: s3Hex,
		},
	}, keyset.KeySigner{KeyID: "k0", Alg: crypto.SigEd25519, PrivKey: genEdPriv})
	if err != nil {
		t.Fatal(err)
	}
	genDesc, err := keyset.VerifyGenesis(genJCS)
	if err != nil {
		t.Fatal(err)
	}
	genDigest, _ := keyset.ComputeKeysetDigest(genJCS)

	nodes := map[string]*ksNode{
		"genesis": {
			seq:      0,
			ksJCS:    genJCS,
			ksDigest: genDigest,
			pubHex:   hex.EncodeToString(genEdPub),
			recPub:   genRecPub,
			recPriv:  genRecPriv,
		},
	}
	pubKeyToID := map[string]string{
		hex.EncodeToString(genEdPub): "genesis",
	}

	// Group sibling rotations sharing ParentID in topological parent-first order so
	// real replacement keyset digests preserve exact fixture digest ordering.
	remaining := append([]coldPrecedenceFixtureRotation(nil), rotations...)
	createdCounter := int64(1)
	for len(remaining) > 0 {
		var readyParent string
		for _, r := range remaining {
			if nodes[r.ParentID] != nil {
				readyParent = r.ParentID
				break
			}
		}
		if readyParent == "" {
			t.Fatalf("%s: unresolvable parent_id in fixture rotations", name)
		}
		var group, rest []coldPrecedenceFixtureRotation
		for _, r := range remaining {
			if r.ParentID == readyParent {
				group = append(group, r)
			} else {
				rest = append(rest, r)
			}
		}
		remaining = rest
		parent := nodes[readyParent]

		cands := make([]*ksNode, len(group))
		for i := range group {
			edPub, edPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
			recPub, recPriv, _ := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
			rb3, rs3, _ := crypto.ComputeRecoveryCommitments(recPub)
			prevD := parent.ksDigest
			ksJCS, err := keyset.SignRotation(parent.ksJCS, &keyset.Descriptor{
				PrevKeysetDigest: &prevD,
				Policy:           crypto.PolicyClassicalWitness,
				CreatedAt:        1797600100 + createdCounter,
				Keys: []keyset.KeyEntry{
					{KeyID: "k0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(edPub)},
				},
				NextRecoveryCommitments: &keyset.RecoveryCommitments{
					Alg:     crypto.SigSLHDSASHA2_128s,
					BLAKE3:  rb3,
					SHA3256: rs3,
				},
			}, keyset.KeySigner{KeyID: "k0", Alg: crypto.SigEd25519, PrivKey: edPriv})
			if err != nil {
				t.Fatal(err)
			}
			digest, _ := keyset.ComputeKeysetDigest(ksJCS)
			cands[i] = &ksNode{
				seq:      parent.seq + 1,
				ksJCS:    ksJCS,
				ksDigest: digest,
				pubHex:   hex.EncodeToString(edPub),
				recPub:   recPub,
				recPriv:  recPriv,
				parentID: readyParent,
			}
			createdCounter++
		}
		sort.Slice(cands, func(i, j int) bool { return cands[i].ksDigest < cands[j].ksDigest })
		sort.Slice(group, func(i, j int) bool { return group[i].ReplacementKeysetDigest < group[j].ReplacementKeysetDigest })
		for i, rot := range group {
			if rot.NewSequence != rot.BaseSequence+1 || rot.BaseSequence != parent.seq {
				t.Fatalf("%s: invalid sequence numbers on %s", name, rot.ID)
			}
			n := cands[i]
			n.isCold = rot.IsColdReveal
			n.chkSeq = rot.FinalizedCheckpointSeq
			if rot.IsColdReveal {
				rotEv, err := lifecycle.SignEvent(&lifecycle.Event{
					PublisherID:            genDesc.PublisherID,
					KeysetSequence:         parent.seq,
					Sequence:               0,
					EventKind:              lifecycle.EventRotateKeys,
					NewKeysetSequence:      n.seq,
					RevealedRecoveryPubKey: hex.EncodeToString(parent.recPub),
					CreatedAt:              1797600500 + createdCounter,
				}, manifest.Signer{KeyID: "cold-slh", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: parent.recPriv})
				if err != nil {
					t.Fatal(err)
				}
				n.rotEvJCS = rotEv
				createdCounter++
			}
			nodes[rot.ID] = n
			pubKeyToID[n.pubHex] = rot.ID
		}
	}

	reversed := make([]coldPrecedenceFixtureRotation, len(rotations))
	for i := range rotations {
		reversed[i] = rotations[len(rotations)-1-i]
	}

	for orderIdx, order := range [][]coldPrecedenceFixtureRotation{rotations, reversed} {
		eng := lifecycle.NewEngine(64)
		if _, err := eng.IngestKeyset(genJCS); err != nil {
			t.Fatal(err)
		}
		pending := append([]coldPrecedenceFixtureRotation(nil), order...)
		for len(pending) > 0 {
			progressed := false
			var nextPending []coldPrecedenceFixtureRotation
			for _, r := range pending {
				n := nodes[r.ID]
				activeParent, ok := eng.ActiveKeyset(genDesc.PublisherID, r.BaseSequence)
				if !ok {
					nextPending = append(nextPending, r)
					continue
				}
				if pubKeyToID[activeParent.Keys[0].PubKey] != r.ParentID {
					// Parent branch was evicted by a lower-base-sequence cold reveal.
					continue
				}
				if n.isCold {
					if _, err := eng.IngestColdRecoveryAtCheckpoint(n.rotEvJCS, n.ksJCS, n.chkSeq); err != nil {
						t.Fatalf("%s (order %d) IngestColdRecoveryAtCheckpoint(%s): %v", name, orderIdx, r.ID, err)
					}
				} else {
					if _, err := eng.IngestKeyset(n.ksJCS); err != nil {
						t.Fatalf("%s (order %d) IngestKeyset(%s): %v", name, orderIdx, r.ID, err)
					}
				}
				progressed = true
			}
			pending = nextPending
			if !progressed {
				break
			}
		}

		var gotChain []string
		for seq := uint64(0); ; seq++ {
			ks, ok := eng.ActiveKeyset(genDesc.PublisherID, seq)
			if !ok {
				break
			}
			gotChain = append(gotChain, pubKeyToID[ks.Keys[0].PubKey])
		}
		if len(gotChain) != len(expectedChain) {
			t.Fatalf("%s (order %d): chain = %v, want %v", name, orderIdx, gotChain, expectedChain)
		}
		for i := range expectedChain {
			if gotChain[i] != expectedChain[i] {
				t.Fatalf("%s (order %d): chain[%d] = %s, want %s", name, orderIdx, i, gotChain[i], expectedChain[i])
			}
		}
		if eng.IsPublisherEquivocated(genDesc.PublisherID) != expectedEquiv {
			t.Fatalf("%s (order %d): equivocated = %v, want %v", name, orderIdx, eng.IsPublisherEquivocated(genDesc.PublisherID), expectedEquiv)
		}
	}
}

func TestCatalogFederationSelectiveSyncAndProvenance(t *testing.T) {
	ctx := context.Background()
	leaderStore, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer leaderStore.Close()

	// Create two distinct publishers (one library domain, one ai-models domain).
	mkPublisher := func(domainKey, itemSlug string) (pubID string, manifestID string) {
		edPub, edPriv, err := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
		if err != nil {
			t.Fatal(err)
		}
		ksJCS, err := keyset.SignGenesis(&keyset.Descriptor{
			Policy:    crypto.PolicyClassicalWitness,
			CreatedAt: 1797500000,
			Keys: []keyset.KeyEntry{
				{KeyID: "k0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest"}, PubKey: hex.EncodeToString(edPub)},
			},
		}, keyset.KeySigner{KeyID: "k0", Alg: crypto.SigEd25519, PrivKey: edPriv})
		if err != nil {
			t.Fatal(err)
		}
		pid, _, err := leaderStore.IngestVerifiedRecord(ctx, ksJCS)
		if err != nil {
			t.Fatal(err)
		}
		blobSum, _ := crypto.Hash(crypto.HashBLAKE3, []byte(itemSlug))
		mJCS, err := manifest.SignManifest(&manifest.Manifest{
			PublisherID:    pid,
			KeysetSequence: 0,
			LogicalItemID:  "oap-item:" + domainKey + ":" + itemSlug,
			CreatedAt:      1797500010,
			Content: manifest.ContentSection{
				ID:        "oap:blob:blake3:" + hex.EncodeToString(blobSum[:]),
				Kind:      "blob",
				HashAlg:   crypto.HashBLAKE3,
				TotalSize: uint64(len(itemSlug)),
				FileCount: 1,
			},
			Metadata: manifest.MetadataSection{
				Title:      itemSlug,
				Extensions: map[string]any{"oap." + domainKey: map[string]any{"tag": itemSlug}},
			},
		}, manifest.Signer{KeyID: "k0", Alg: crypto.SigEd25519, PrivKey: edPriv})
		if err != nil {
			t.Fatal(err)
		}
		mid, _, err := leaderStore.IngestVerifiedRecord(ctx, mJCS)
		if err != nil {
			t.Fatal(err)
		}
		return pid, mid
	}

	pubLib, manifestLib := mkPublisher("library", "principia-1687")
	_, _ = mkPublisher("ai-models", "qwen4-35b-gguf")

	handler := httpsync.NewServer(httpsync.ServerConfig{
		NodeID:           pubLib,
		CatalogNamespace: "oap-ns:alexandria.lib",
	}, leaderStore)
	peerOrigin := "http://federation-peer.local"

	follower, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()

	client := &httpsync.Client{
		HTTPClient: &http.Client{
			Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Result(), nil
			}),
		},
		Filter: sqlite.SyncFilter{
			Domain:          "library",
			PublisherPrefix: pubLib[:24],
		},
	}
	synced, _, err := client.SyncAll(ctx, peerOrigin, follower)
	if err != nil {
		t.Fatalf("selective SyncAll failed: %v", err)
	}
	if synced != 2 { // keyset + manifest for library publisher only
		t.Fatalf("expected 2 selectively synced records, got %d", synced)
	}
	prov, err := follower.ListPeerProvenance(ctx, manifestLib)
	if err != nil || len(prov) != 1 || prov[0].SourcePeerOrigin != peerOrigin || prov[0].SourceNodeID != pubLib {
		t.Fatalf("unexpected local peer provenance: %+v (err=%v)", prov, err)
	}

	// Verify /sync selective filter caps return HTTP 400 Bad Request.
	badQueries := []string{
		"types=t1,t2,t3,t4,t5,t6,t7,t8,t9,t10,t11,t12,t13,t14,t15,t16,t17",
		"domain=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"publisher_prefix=oap-pub:blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01",
	}
	for _, q := range badQueries {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/open-archive/v0.5/sync?"+q, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("query %q: got HTTP %d, want 400", q, rec.Code)
		}
	}
}
