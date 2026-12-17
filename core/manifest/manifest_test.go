package manifest

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
)

func makeTestHybridKeyset(t *testing.T) (*keyset.Descriptor, []Signer) {
	t.Helper()
	edPub, edPriv, err := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	pqPub, pqPriv, err := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	if err != nil {
		t.Fatal(err)
	}
	ks := keyset.Descriptor{
		OAPVersion: "0.5",
		Type:       "keyset",
		Sequence:   0,
		Policy:     crypto.PolicyHybridRequired,
		CreatedAt:  1797500000,
		Keys: []keyset.KeyEntry{
			{
				KeyID:  "k-ed-0",
				Alg:    crypto.SigEd25519,
				Usage:  []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location"},
				PubKey: hex.EncodeToString(edPub),
			},
			{
				KeyID:  "k-pq-0",
				Alg:    crypto.SigMLDSA65,
				Usage:  []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location"},
				PubKey: hex.EncodeToString(pqPub),
			},
		},
	}
	raw, _ := json.Marshal(ks)
	pubID, err := keyset.ComputeGenesisPublisherID(raw)
	if err != nil {
		t.Fatal(err)
	}
	ks.PublisherID = pubID
	withID, _ := json.Marshal(ks)
	sigIn, _ := jcs.SigningInput("keyset", withID)
	edSig, _ := crypto.Sign(crypto.SigEd25519, edPriv, sigIn)
	pqSig, _ := crypto.Sign(crypto.SigMLDSA65, pqPriv, sigIn)
	ks.Signatures = []keyset.Signature{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(edSig)},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(pqSig)},
	}
	signedRaw, _ := json.Marshal(ks)
	verified, err := keyset.VerifyGenesis(signedRaw)
	if err != nil {
		t.Fatal(err)
	}
	return verified, []Signer{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	}
}

func TestManifestSlicesDetachedTreeAndLocation(t *testing.T) {
	ks, signers := makeTestHybridKeyset(t)

	hCfg, _ := crypto.Hash(crypto.HashBLAKE3, []byte(`{"arch":"llama"}`))
	hQuant, _ := crypto.Hash(crypto.HashBLAKE3, []byte("quantized-weights-bytes"))
	treeRes, err := filetree.BuildTree(crypto.HashBLAKE3, []filetree.Entry{
		{Path: "Q4_K_M/model.gguf", Size: 23, Hash: crypto.FormatDigest(crypto.HashBLAKE3, hQuant)},
		{Path: "config.json", Size: 16, Hash: crypto.FormatDigest(crypto.HashBLAKE3, hCfg)},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Detached tree round-trip
	dt, dtJCS, err := NewDetachedTree(treeRes)
	if err != nil {
		t.Fatalf("NewDetachedTree: %v", err)
	}
	if _, err := VerifyDetachedTree(dtJCS); err != nil {
		t.Fatalf("VerifyDetachedTree: %v", err)
	}
	_ = dt

	// Inline manifest with validated slice + blurhash preview
	m := &Manifest{
		PublisherID:    ks.PublisherID,
		KeysetSequence: 0,
		LogicalItemID:  "oap-item:ai:acme/llama-q4",
		CreatedAt:      1797500100,
		Content: ContentSection{
			ID:        treeRes.ContentID,
			Kind:      "tree",
			HashAlg:   crypto.HashBLAKE3,
			TotalSize: treeRes.TotalSize,
			FileCount: treeRes.FileCount,
			TreeMode:  "inline",
			Entries:   treeRes.Entries,
			Slices: []Slice{
				{
					SliceID:      "Q4_K_M",
					IncludePaths: []string{"config.json", "Q4_K_M/"},
					FileCount:    2,
					SliceSize:    39,
				},
			},
		},
		Metadata: MetadataSection{
			Title:   "Acme Llama Q4",
			License: "Apache-2.0",
			Previews: []Preview{
				{
					Role:           "cover",
					MimeType:       "image/webp",
					InlineBlurhash: "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
				},
			},
		},
	}

	signedManifest, err := SignManifest(m, signers...)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	verifiedM, err := VerifyManifest(signedManifest, ks)
	if err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}

	// Reject wrong slice byte sum
	badSliceM := *m
	badSliceM.Content.Slices = []Slice{{SliceID: "Q4_K_M", IncludePaths: []string{"Q4_K_M/"}, FileCount: 1, SliceSize: 999}}
	if _, err := SignManifest(&badSliceM, signers...); !errors.Is(err, ErrInvalidSlice) {
		t.Fatalf("expected ErrInvalidSlice, got %v", err)
	}

	// Reject Base64 data URI in preview
	badPrevM := *m
	badPrevM.Metadata.Previews = []Preview{{Role: "cover", MimeType: "image/png", InlineBlurhash: "data:image/png;base64,aaaa"}}
	if _, err := SignManifest(&badPrevM, signers...); !errors.Is(err, ErrInvalidPreview) {
		t.Fatalf("expected ErrInvalidPreview, got %v", err)
	}

	// Location announcement
	locJCS, err := SignLocation(&Location{
		ContentID:       treeRes.ContentID,
		ManifestID:      verifiedM.ManifestID,
		AnnouncerID:     ks.PublisherID,
		KeysetSequence:  0,
		AvailableSlices: []string{"Q4_K_M"},
		CreatedAt:       1797500200,
		Endpoints: []map[string]any{
			{"transport": "bittorrent", "packing_profile": "canonical-v1.1"},
		},
	}, signers...)
	if err != nil {
		t.Fatalf("SignLocation: %v", err)
	}
	if _, err := VerifyLocation(locJCS, ks); err != nil {
		t.Fatalf("VerifyLocation: %v", err)
	}
}

func TestBatchWitnessAggregationThreeBooksStandaloneProof(t *testing.T) {
	ks, signers := makeTestHybridKeyset(t)

	var batchInputs []BatchMemberInput
	for i := 0; i < 3; i++ {
		blobSum, _ := crypto.Hash(crypto.HashSHA256, []byte{byte('A' + i)})
		m := Manifest{
			LogicalItemID: "oap-item:lib:press/book-" + string(rune('a'+i)),
			CreatedAt:     1797500500 + int64(i),
			Content: ContentSection{
				ID:        "oap:blob:sha256:" + hex.EncodeToString(blobSum[:]),
				Kind:      "blob",
				HashAlg:   crypto.HashSHA256,
				TotalSize: 1,
				FileCount: 1,
			},
			Metadata: MetadataSection{
				Title: "Book Volume " + string(rune('A'+i)),
			},
		}
		raw, _ := json.Marshal(m)
		batchInputs = append(batchInputs, BatchMemberInput{RecordType: "manifest", RawJSON: raw})
	}

	_, membersJCS, err := BuildWitnessAggregatedBatch(ks.PublisherID, 0, 1797500600, batchInputs, signers...)
	if err != nil {
		t.Fatalf("BuildWitnessAggregatedBatch: %v", err)
	}
	if len(membersJCS) != 3 {
		t.Fatalf("expected 3 aggregated manifests, got %d", len(membersJCS))
	}

	// Every single extracted record (including the odd-promoted 3rd leaf!)
	// must verify completely standalone offline via VerifyManifest.
	for i, rec := range membersJCS {
		vm, err := VerifyManifest(rec, ks)
		if err != nil {
			t.Fatalf("standalone VerifyManifest failed on batch member %d: %v", i, err)
		}
		if vm.SigMode != "batch_aggregated" || len(vm.Signatures) != 0 {
			t.Fatalf("expected sig_mode=batch_aggregated with 0 per-item signatures on member %d", i)
		}
	}
}
