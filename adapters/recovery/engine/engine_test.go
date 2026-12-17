package engine_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"openarchiveprotocol.org/oap/adapters/bridges/nostrface"
	"openarchiveprotocol.org/oap/adapters/distribution/httpsdist"
	"openarchiveprotocol.org/oap/adapters/distribution/ipfsdist"
	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/adapters/recovery/engine"
	"openarchiveprotocol.org/oap/core/checkpoint"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/manifest"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAutonomousCatalogRecoveryAllFourModesKeyRotationSpoofsCorruptMirrorsAndReorg
// executes the complete Phase 3 proof:
//
//  1. Import live signed NostrFace kind:2003 catalog records (oap.nostrface@0.1)
//  2. Create hybrid PQ authority keyset (ed25519 + ml-dsa-65) with cold slh-dsa-sha2-128s commitment
//  3. Anchor Seq 0 (Mode 0x01 Full Checkpoint -> BitTorrent mirror)
//  4. Anchor Seq 1 (Mode 0x03 Payload Batch -> new native OAP model record)
//  5. Anchor Seq 2 (Mode 0x04 Key Lifecycle -> emergency cold SLH-DSA authority key rotation!)
//  6. Inject third-party copycat spoof tx with identical Namespace Tag
//  7. Anchor Seq 3 (Mode 0x02 Incremental Checkpoint -> IPFS CARv1 + HTTPS mirrors)
//  8. Destroy/close original SQLite store, inject a corrupted mirror first in list,
//     recover into an independent blank node using ONLY (regtest chain, genesis txid)
//     and BitTorrent + IPFS CARv1 mirrors, and verify bit-for-bit identical Catalog Super-Roots
//  9. Simulate a chain reorganization (fork rollback at height 3 + replacement Seq 3' branch)
//     and verify autonomous recovery converges cleanly on the replacement branch
// 10. Verify fail-closed rejection on missing checkpoint bundles (zero partial writes).
func TestAutonomousCatalogRecoveryAllFourModesKeyRotationSpoofsCorruptMirrorsAndReorg(t *testing.T) {
	ctx := context.Background()

	vecPath := filepath.Join("..", "..", "..", "..", "spec", "vectors", "v0.5", "05-nostr-kind2003-bridge", "vectors.json")
	rawVec, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read nostrface fixtures: %v", err)
	}
	var nfSuite struct {
		Cases []struct {
			Event nostrface.NostrEvent `json:"event"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(rawVec, &nfSuite); err != nil {
		t.Fatal(err)
	}
	events := make([]nostrface.NostrEvent, len(nfSuite.Cases))
	for i, c := range nfSuite.Cases {
		events[i] = c.Event
	}

	// 1. Origin Node: Import NostrFace catalog
	originStore, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}

	batch := nostrface.MigrateEvents(events)
	if batch.ImportedCount != 1 || batch.UnresolvedCount != 2 || batch.QuarantinedCount != 0 {
		t.Fatalf("unexpected migration counts: imported=%d unresolved=%d quarantined=%d",
			batch.ImportedCount, batch.UnresolvedCount, batch.QuarantinedCount)
	}
	for _, rec := range batch.Records {
		if _, _, err := originStore.IngestVerifiedRecord(ctx, rec); err != nil {
			t.Fatalf("origin ingest bridged record: %v", err)
		}
	}

	// 2. Create Hybrid PQ Authority Genesis Keyset (seq 0) with Cold SLH-DSA Recovery Commitment
	edPub0, edPriv0, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub0, pqPriv0, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	coldPub, coldPriv, _ := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	coldB3, coldS3, _ := crypto.ComputeRecoveryCommitments(coldPub)

	authKS0JCS, err := keyset.SignGenesis(&keyset.Descriptor{
		Policy:    crypto.PolicyHybridRequired,
		CreatedAt: 1797600000,
		Keys: []keyset.KeyEntry{
			{KeyID: "auth-ed-0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(edPub0)},
			{KeyID: "auth-pq-0", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(pqPub0)},
		},
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  coldB3,
			SHA3256: coldS3,
		},
	},
		keyset.KeySigner{KeyID: "auth-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv0},
		keyset.KeySigner{KeyID: "auth-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv0},
	)
	if err != nil {
		t.Fatalf("SignGenesis: %v", err)
	}
	authID, _, err := originStore.IngestVerifiedRecord(ctx, authKS0JCS)
	if err != nil {
		t.Fatalf("ingest authority genesis keyset: %v", err)
	}

	signers0 := []manifest.Signer{
		{KeyID: "auth-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv0},
		{KeyID: "auth-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv0},
	}

	// 3. Build & Anchor Seq 0 (Mode 0x01 Full Checkpoint) on Bitcoin regtest
	const namespace = "oap-ns:nostrface.co"
	nsTag := bitcoin.NamespaceTag(namespace)
	chain := bitcoin.NewRegtestChain("regtest")

	objs0, jcs0, err := originStore.ListAllCatalogObjects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bundle0, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:         authID,
		KeysetSequence:      0,
		AuthorityKeysetsJCS: [][]byte{authKS0JCS},
		CatalogNamespace:    namespace,
		Mode:                "full",
		Sequence:            0,
		AllActiveObjects:    objs0,
		BundleRecordsJCS:    jcs0,
		CreatedAt:           1797600100,
	}, signers0...)
	if err != nil {
		t.Fatalf("BuildBundleV06(seq 0): %v", err)
	}
	op0, err := bundle0.ToBitcoinOpReturnV06(bitcoin.DomainAIModels, crypto.HashBLAKE3, true, false)
	if err != nil {
		t.Fatal(err)
	}
	genesisTxID, _ := chain.MineAnchorTx(op0, "", 0, 1000)
	d0, _ := crypto.ParseLowerHex32(bundle0.Header.CommitmentDigestBLAKE3)

	btDir := t.TempDir()
	seq0Path := filepath.Join(btDir, bundle0.Pack.InfoHashV1, "oap-checkpoint")
	if err := os.MkdirAll(seq0Path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seq0Path, "checkpoint.oap.cbor"), bundle0.OuterCBOR, 0644); err != nil {
		t.Fatal(err)
	}

	// 4. Seq 1: Mode 0x03 (Payload Batch) — publish a native hybrid-PQ OAP model manifest
	wSum, _ := crypto.Hash(crypto.HashBLAKE3, []byte("native-oap-v0.6-safetensors"))
	tree1, _ := filetree.BuildTree(crypto.HashBLAKE3, []filetree.Entry{
		{Path: "model.safetensors", Size: 27, Hash: crypto.FormatDigest(crypto.HashBLAKE3, wSum)},
	})
	dt1, dt1JCS, _ := manifest.NewDetachedTree(tree1)
	man1JCS, err := manifest.SignManifest(&manifest.Manifest{
		PublisherID:    authID,
		KeysetSequence: 0,
		LogicalItemID:  "oap-item:ai:openarchive/qwen-native-v0.6",
		CreatedAt:      1797600200,
		Content: manifest.ContentSection{
			ID:           tree1.ContentID,
			Kind:         "tree",
			HashAlg:      crypto.HashBLAKE3,
			TotalSize:    tree1.TotalSize,
			FileCount:    tree1.FileCount,
			TreeMode:     "detached",
			TreeObjectID: dt1.TreeObjectID,
		},
		Metadata: manifest.MetadataSection{
			Title:   "Qwen Native OAP v0.6 Archive",
			License: "Apache-2.0",
		},
	}, signers0...)
	if err != nil {
		t.Fatal(err)
	}

	batchRecs1 := [][]byte{dt1JCS, man1JCS}
	for _, r := range batchRecs1 {
		if _, _, err := originStore.IngestVerifiedRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	objs1, _, _ := originStore.ListAllCatalogObjects(ctx)
	r1, err := checkpoint.ComputeSuperRootForAlg(crypto.HashBLAKE3, objs1)
	if err != nil {
		t.Fatal(err)
	}
	b1, _, err := checkpoint.ComputeModePayloadDigest(crypto.HashBLAKE3, "batch", 1, batchRecs1)
	if err != nil {
		t.Fatal(err)
	}
	tx0Bytes, _ := crypto.ParseLowerHex32(genesisTxID)
	d1, err := bitcoin.ComputeCommitmentDigest(crypto.HashBLAKE3, nsTag, 1, d0, tx0Bytes, r1, b1)
	if err != nil {
		t.Fatal(err)
	}
	op1, err := bitcoin.EncodeOpReturnV06(bitcoin.Anchor{
		Mode:             bitcoin.ModePayloadBatch,
		Domain:           bitcoin.DomainAIModels,
		NamespaceTag:     nsTag,
		Sequence:         1,
		ItemCount:        uint32(len(batchRecs1)),
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		CommitmentDigest: d1,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx1ID, _ := chain.MineAnchorTx(op1, genesisTxID, 1, 1000)

	// 5. Seq 2: Mode 0x04 (Key Lifecycle) — Emergency Cold SLH-DSA-SHA2-128s Authority Key Rotation
	edPub1, edPriv1, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub1, pqPriv1, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	authKS1JCS, err := keyset.SignRotation(authKS0JCS, &keyset.Descriptor{
		Policy:    crypto.PolicyHybridRequired,
		CreatedAt: 1797600300,
		Keys: []keyset.KeyEntry{
			{KeyID: "cold-slh-0", Alg: crypto.SigSLHDSASHA2_128s, Usage: []string{"sign_keyset"}, PubKey: hex.EncodeToString(coldPub)},
			{KeyID: "auth-ed-1", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(edPub1)},
			{KeyID: "auth-pq-1", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(pqPub1)},
		},
	}, keyset.KeySigner{KeyID: "cold-slh-0", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: coldPriv})
	if err != nil {
		t.Fatalf("SignRotation via cold SLH-DSA: %v", err)
	}

	b2, err := keyset.ComputeKeysetAnchorDigest(crypto.HashBLAKE3, authKS1JCS)
	if err != nil {
		t.Fatal(err)
	}
	tx1Bytes, _ := crypto.ParseLowerHex32(tx1ID)
	d2, err := bitcoin.ComputeCommitmentDigest(crypto.HashBLAKE3, nsTag, 2, d1, tx1Bytes, r1, b2)
	if err != nil {
		t.Fatal(err)
	}
	op2, err := bitcoin.EncodeOpReturnV06(bitcoin.Anchor{
		Mode:             bitcoin.ModeKeyLifecycle,
		Domain:           bitcoin.DomainAIModels,
		NamespaceTag:     nsTag,
		Sequence:         2,
		ItemCount:        1,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		CommitmentDigest: d2,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx2ID, _ := chain.MineAnchorTx(op2, tx1ID, 1, 1000)

	if _, _, err := originStore.IngestVerifiedRecord(ctx, authKS1JCS); err != nil {
		t.Fatalf("originStore ingest cold-rotated keyset: %v", err)
	}

	// 6. Inject a third-party copycat spoof transaction with the exact same Namespace Tag
	spoofOp, _ := bitcoin.EncodeOpReturnV06(bitcoin.Anchor{
		Mode:             bitcoin.ModeIncrementalCheckpoint,
		Domain:           bitcoin.DomainAIModels,
		NamespaceTag:     nsTag,
		Sequence:         3,
		ItemCount:        1,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		CommitmentDigest: d2,
		HasBTIHLocator:   true,
	})
	_, preSeq3WithSpoofHeight := chain.MineAnchorTx(spoofOp, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 0, 1000)

	// 7. Seq 3: Mode 0x02 (Incremental Checkpoint) signed by ROTATED keys
	signers1 := []manifest.Signer{
		{KeyID: "auth-ed-1", Alg: crypto.SigEd25519, PrivKey: edPriv1},
		{KeyID: "auth-pq-1", Alg: crypto.SigMLDSA65, PrivKey: pqPriv1},
	}
	man1ID, _ := manifest.ComputeManifestID(man1JCS)
	cid1 := ipfsdist.RawCIDv1([]byte("native-oap-v0.6-safetensors")).Canonical
	loc3JCS, err := manifest.SignLocation(&manifest.Location{
		ContentID:      tree1.ContentID,
		ManifestID:     man1ID,
		AnnouncerID:    authID,
		KeysetSequence: 1,
		CreatedAt:      1797600400,
		ExpiresAt:      1897600400,
		Endpoints: []map[string]any{
			{"transport": "ipfs", "cid": cid1, "pinned": true},
			{"transport": "https", "url": "https://mirror.example/archive.txt"},
		},
	}, signers1...)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := originStore.IngestVerifiedRecord(ctx, loc3JCS); err != nil {
		t.Fatal(err)
	}

	objs3, _, _ := originStore.ListAllCatalogObjects(ctx)
	transitions := []checkpoint.InterveningTransition{
		{
			Mode:     "batch",
			Sequence: 1,
			TxID:     tx1ID,
			Records:  []json.RawMessage{json.RawMessage(dt1JCS), json.RawMessage(man1JCS)},
		},
		{
			Mode:     "key_lifecycle",
			Sequence: 2,
			TxID:     tx2ID,
			Keyset:   json.RawMessage(authKS1JCS),
		},
	}
	prevChk0 := bundle0.Header.CheckpointID
	bundle3, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:          authID,
		KeysetSequence:       1,
		AuthorityKeysetsJCS:  [][]byte{authKS0JCS, authKS1JCS},
		CatalogNamespace:     namespace,
		Mode:                 "incremental",
		Sequence:             3,
		PrevCheckpointID:     &prevChk0,
		PrevCommitmentDigest: d2,
		PrevChainTxIDHex:     tx2ID,
		AllActiveObjects:     objs3,
		BundleRecordsJCS:     [][]byte{loc3JCS},
		Transitions:          transitions,
		CreatedAt:            1797600500,
	}, signers1...)
	if err != nil {
		t.Fatalf("BuildBundleV06(seq 3): %v", err)
	}
	op3, err := bundle3.ToBitcoinOpReturnV06(bitcoin.DomainAIModels, crypto.HashBLAKE3, true, false)
	if err != nil {
		t.Fatal(err)
	}
	tx3ID, _ := chain.MineAnchorTx(op3, tx2ID, 1, 1000)

	car3Bytes, car3RootCID, err := ipfsdist.EncodeCheckpointCARv1(bundle3.OuterCBOR)
	if err != nil {
		t.Fatal(err)
	}

	originCount, originB3, originS3, err := originStore.ReverifyAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = originStore.Close()

	// 8. Independent Recovery Node (corrupt mirror 0 -> fallback to BitTorrent + IPFS CARv1)
	corruptMirror := &engine.MemoryMirror{
		Label: "corrupt-mirror-0",
		ByBTIH: map[string][]byte{
			bundle0.Pack.InfoHashV1: []byte("corrupted-cbor-bytes-from-malicious-peer"),
			bundle3.Pack.InfoHashV1: append([]byte{0xff}, bundle3.OuterCBOR[1:]...),
		},
	}
	btMirror := &engine.BitTorrentDirMirror{Dir: btDir}
	ipfsMirror := &engine.IPFSCARMirror{
		InMemoryCARs: map[string]engine.CAREntry{
			bundle3.Pack.InfoHashV1: {RootCID: car3RootCID, CARBytes: car3Bytes},
		},
	}

	recoveredStore, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer recoveredStore.Close()

	rep, err := engine.Recover(ctx, engine.Config{
		Network:     "regtest",
		GenesisTxID: genesisTxID,
		Chain:       chain,
		Mirrors:     []engine.BundleMirror{corruptMirror, btMirror, ipfsMirror},
	}, recoveredStore)
	if err != nil {
		t.Fatalf("autonomous recovery failed: %v", err)
	}

	if rep.TipTxID != tx3ID || rep.TipSequence != 3 {
		t.Fatalf("expected tip seq 3 (%s), got seq %d (%s)", tx3ID, rep.TipSequence, rep.TipTxID)
	}
	if rep.AuthorityID != authID || rep.AuthorityKeysetSeq != 1 {
		t.Fatalf("authority mismatch: got (%s, seq %d), want (%s, seq 1)", rep.AuthorityID, rep.AuthorityKeysetSeq, authID)
	}
	if rep.RecoveredObjectCount != originCount ||
		rep.CatalogSuperRootBLAKE3 != originB3 ||
		rep.CatalogSuperRootSHA3 != originS3 {
		t.Fatalf("Catalog Super-Root mismatch after autonomous recovery!\n got: count=%d b3=%s s3=%s\nwant: count=%d b3=%s s3=%s",
			rep.RecoveredObjectCount, rep.CatalogSuperRootBLAKE3, rep.CatalogSuperRootSHA3,
			originCount, originB3, originS3)
	}
	if len(rep.DiscardedMirrors) != 2 {
		t.Fatalf("expected 2 corrupt mirror discards, got %v", rep.DiscardedMirrors)
	}
	if len(rep.RejectedSpoofs) != 1 {
		t.Fatalf("expected 1 rejected spoof tx, got %v", rep.RejectedSpoofs)
	}

	// 9. Chain Reorganization Test
	if err := chain.ReorgToHeight(preSeq3WithSpoofHeight); err != nil {
		t.Fatal(err)
	}

	loc3PrimeJCS, err := manifest.SignLocation(&manifest.Location{
		ContentID:      tree1.ContentID,
		ManifestID:     man1ID,
		AnnouncerID:    authID,
		KeysetSequence: 1,
		CreatedAt:      1797600600,
		Endpoints: []map[string]any{
			{"transport": "https", "url": "https://mirror.example/archive.txt"},
		},
	}, signers1...)
	if err != nil {
		t.Fatal(err)
	}

	forkOrigin, _ := sqlite.Open(ctx, ":memory:")
	defer forkOrigin.Close()
	for _, r := range batch.Records {
		_, _, _ = forkOrigin.IngestVerifiedRecord(ctx, r)
	}
	_, _, _ = forkOrigin.IngestVerifiedRecord(ctx, authKS0JCS)
	for _, r := range batchRecs1 {
		_, _, _ = forkOrigin.IngestVerifiedRecord(ctx, r)
	}
	_, _, _ = forkOrigin.IngestVerifiedRecord(ctx, authKS1JCS)
	_, _, _ = forkOrigin.IngestVerifiedRecord(ctx, loc3PrimeJCS)

	forkObjs3, _, _ := forkOrigin.ListAllCatalogObjects(ctx)
	bundle3Prime, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:          authID,
		KeysetSequence:       1,
		AuthorityKeysetsJCS:  [][]byte{authKS0JCS, authKS1JCS},
		CatalogNamespace:     namespace,
		Mode:                 "incremental",
		Sequence:             3,
		PrevCheckpointID:     &prevChk0,
		PrevCommitmentDigest: d2,
		PrevChainTxIDHex:     tx2ID,
		AllActiveObjects:     forkObjs3,
		BundleRecordsJCS:     [][]byte{loc3PrimeJCS},
		Transitions:          transitions,
		CreatedAt:            1797600650,
	}, signers1...)
	if err != nil {
		t.Fatal(err)
	}
	op3Prime, _ := bundle3Prime.ToBitcoinOpReturnV06(bitcoin.DomainAIModels, crypto.HashBLAKE3, true, false)
	tx3PrimeID, _ := chain.MineAnchorTx(op3Prime, tx2ID, 1, 1000)

	httpsMirror := &engine.HTTPSBundleMirror{
		BaseURL: "http://mirror.example/bundles/",
		Client: &httpsdist.Client{
			AllowInsecureHTTP: true,
			Transfer: rtFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				wantPath := "/bundles/" + bundle3Prime.Pack.InfoHashV1 + ".oap.cbor"
				if req.URL.Path == wantPath {
					rec.WriteHeader(http.StatusOK)
					_, _ = rec.Write(bundle3Prime.OuterCBOR)
					return rec.Result(), nil
				}
				rec.WriteHeader(http.StatusNotFound)
				return rec.Result(), nil
			}),
		},
	}

	reorgRecovered, _ := sqlite.Open(ctx, ":memory:")
	defer reorgRecovered.Close()
	repReorg, err := engine.Recover(ctx, engine.Config{
		Network:     "regtest",
		GenesisTxID: genesisTxID,
		Chain:       chain,
		Mirrors:     []engine.BundleMirror{btMirror, ipfsMirror, httpsMirror},
	}, reorgRecovered)
	if err != nil {
		t.Fatalf("post-reorg recovery failed: %v", err)
	}
	_, wantForkB3, wantForkS3, _ := forkOrigin.ReverifyAll(ctx)
	if repReorg.TipTxID != tx3PrimeID || repReorg.CatalogSuperRootBLAKE3 != wantForkB3 || repReorg.CatalogSuperRootSHA3 != wantForkS3 {
		t.Fatalf("post-reorg Super-Root mismatch: got %s, want %s", repReorg.CatalogSuperRootBLAKE3, wantForkB3)
	}

	// 10. Missing Checkpoint Fail-Closed Test
	emptyDest, _ := sqlite.Open(ctx, ":memory:")
	defer emptyDest.Close()
	_, err = engine.Recover(ctx, engine.Config{
		Network:     "regtest",
		GenesisTxID: genesisTxID,
		Chain:       chain,
		Mirrors:     []engine.BundleMirror{btMirror, ipfsMirror},
	}, emptyDest)
	if !errors.Is(err, engine.ErrMissingCheckpointBundle) {
		t.Fatalf("expected ErrMissingCheckpointBundle, got %v", err)
	}
	cnt, _, _, _ := emptyDest.ReverifyAll(ctx)
	if cnt != 0 {
		t.Fatalf("expected 0 committed objects on failed recovery, got %d", cnt)
	}
}

func TestIncrementalWindowLimitSelectorAgilityAndVerifiedBatonReset(t *testing.T) {
	ctx := context.Background()
	edPub, edPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub, pqPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)

	authKS0, err := keyset.SignGenesis(&keyset.Descriptor{
		Policy:    crypto.PolicyHybridRequired,
		CreatedAt: 1797700000,
		Keys: []keyset.KeyEntry{
			{KeyID: "k-ed", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(edPub)},
			{KeyID: "k-pq", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(pqPub)},
		},
	},
		keyset.KeySigner{KeyID: "k-ed", Alg: crypto.SigEd25519, PrivKey: edPriv},
		keyset.KeySigner{KeyID: "k-pq", Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	)
	if err != nil {
		t.Fatal(err)
	}

	origin, _ := sqlite.Open(ctx, ":memory:")
	defer origin.Close()
	authID, _, err := origin.IngestVerifiedRecord(ctx, authKS0)
	if err != nil {
		t.Fatal(err)
	}
	signers := []manifest.Signer{
		{KeyID: "k-ed", Alg: crypto.SigEd25519, PrivKey: edPriv},
		{KeyID: "k-pq", Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	}

	const ns = "oap-ns:agility.test"
	chain := bitcoin.NewRegtestChain("regtest")
	memMirror := &engine.MemoryMirror{Label: "mem", ByBTIH: map[string][]byte{}}

	// Seq 0 Full Checkpoint anchored with SHA-256 selector (0x02)
	objs0, jcs0, _ := origin.ListAllCatalogObjects(ctx)
	b0, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:         authID,
		KeysetSequence:      0,
		AuthorityKeysetsJCS: [][]byte{authKS0},
		CatalogNamespace:    ns,
		Mode:                "full",
		Sequence:            0,
		HashSelector:        crypto.HashSHA256,
		AllActiveObjects:    objs0,
		BundleRecordsJCS:    jcs0,
		CreatedAt:           1797700100,
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	memMirror.ByBTIH[b0.Pack.InfoHashV1] = b0.OuterCBOR
	op0, err := b0.ToBitcoinOpReturnV06(bitcoin.DomainLibrary, crypto.HashSHA256, true, false)
	if err != nil {
		t.Fatal(err)
	}
	genTxID, _ := chain.MineAnchorTx(op0, "", 0, 1000)
	d0, _ := crypto.ParseLowerHex32(b0.Header.CommitmentDigestBLAKE3)

	// 1. Rogue BatonResetClaim signed by a DIFFERENT authority must be rejected!
	rogueEdPub, rogueEdPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	rogueKS, _ := keyset.SignGenesis(&keyset.Descriptor{
		Policy:    crypto.PolicyClassicalWitness,
		CreatedAt: 1797700150,
		Keys: []keyset.KeyEntry{
			{KeyID: "r0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_checkpoint"}, PubKey: hex.EncodeToString(rogueEdPub)},
		},
	}, keyset.KeySigner{KeyID: "r0", Alg: crypto.SigEd25519, PrivKey: rogueEdPriv})
	rogueDesc, _ := keyset.VerifyGenesis(rogueKS)
	rogueBundle, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:          rogueDesc.PublisherID,
		KeysetSequence:       0,
		AuthorityKeysetsJCS:  [][]byte{rogueKS},
		CatalogNamespace:     ns,
		Mode:                 "incremental",
		Sequence:             1,
		PrevCommitmentDigest: d0,
		PrevChainTxIDHex:     genTxID,
		HashSelector:         crypto.HashSHA256,
		AllActiveObjects:     []checkpoint.CatalogObject{{ObjectID: rogueDesc.PublisherID, JCSBytes: rogueKS}},
		BundleRecordsJCS:     [][]byte{rogueKS},
		CreatedAt:            1797700160,
	}, manifest.Signer{KeyID: "r0", Alg: crypto.SigEd25519, PrivKey: rogueEdPriv})
	if err != nil {
		t.Fatal(err)
	}
	memMirror.ByBTIH[rogueBundle.Pack.InfoHashV1] = rogueBundle.OuterCBOR
	rogueOp, _ := rogueBundle.ToBitcoinOpReturnV06(bitcoin.DomainLibrary, crypto.HashSHA256, false, true)
	_, _ = chain.MineAnchorTx(rogueOp, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0, 1000)

	// 2. Legitimate BatonResetClaim signed by the unbroken genesis authority (SHA3-256 selector 0x03)
	fSum, _ := crypto.Hash(crypto.HashSHA256, []byte("paper.pdf"))
	loc1, err := manifest.SignLocation(&manifest.Location{
		ContentID:      "oap:blob:" + crypto.FormatDigest(crypto.HashSHA256, fSum),
		AnnouncerID:    authID,
		KeysetSequence: 0,
		CreatedAt:      1797700200,
		Endpoints:      []map[string]any{{"transport": "https", "url": "https://mirror.example/archive.txt"}},
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = origin.IngestVerifiedRecord(ctx, loc1)
	objs1, _, _ := origin.ListAllCatalogObjects(ctx)
	prev0 := b0.Header.CheckpointID
	b1, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:          authID,
		KeysetSequence:       0,
		AuthorityKeysetsJCS:  [][]byte{authKS0},
		CatalogNamespace:     ns,
		Mode:                 "incremental",
		Sequence:             1,
		PrevCheckpointID:     &prev0,
		PrevCommitmentDigest: d0,
		PrevChainTxIDHex:     genTxID,
		HashSelector:         crypto.HashSHA3_256,
		AllActiveObjects:     objs1,
		BundleRecordsJCS:     [][]byte{loc1},
		CreatedAt:            1797700250,
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	memMirror.ByBTIH[b1.Pack.InfoHashV1] = b1.OuterCBOR
	legitResetOp, _ := b1.ToBitcoinOpReturnV06(bitcoin.DomainLibrary, crypto.HashSHA3_256, true, true)
	legitResetTxID, _ := chain.MineAnchorTx(legitResetOp, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, 1000)

	dest, _ := sqlite.Open(ctx, ":memory:")
	defer dest.Close()
	rep, err := engine.Recover(ctx, engine.Config{
		Network:                  "regtest",
		GenesisTxID:              genTxID,
		Chain:                    chain,
		Mirrors:                  []engine.BundleMirror{memMirror},
		AllowVerifiedBatonResets: true,
	}, dest)
	if err != nil {
		t.Fatalf("Recover with verified baton reset failed: %v", err)
	}
	if rep.TipTxID != legitResetTxID || rep.TipSequence != 1 {
		t.Fatalf("expected legit reset tip seq 1 (%s), got seq %d (%s)", legitResetTxID, rep.TipSequence, rep.TipTxID)
	}

	// 3. Enforce MaxIncrementalSpan bound (fail closed if incrementals > MaxIncrementalSpan)
	loc2, _ := manifest.SignLocation(&manifest.Location{
		ContentID:      "oap:blob:" + crypto.FormatDigest(crypto.HashSHA256, fSum),
		AnnouncerID:    authID,
		KeysetSequence: 0,
		CreatedAt:      1797700300,
		Endpoints:      []map[string]any{{"transport": "https", "url": "https://mirror.example/archive.txt"}},
	}, signers...)
	_, _, _ = origin.IngestVerifiedRecord(ctx, loc2)
	objs2, _, _ := origin.ListAllCatalogObjects(ctx)
	d1, _ := crypto.ParseLowerHex32(b1.Header.CommitmentDigestBLAKE3)
	prev1 := b1.Header.CheckpointID
	b2, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:          authID,
		KeysetSequence:       0,
		AuthorityKeysetsJCS:  [][]byte{authKS0},
		CatalogNamespace:     ns,
		Mode:                 "incremental",
		Sequence:             2,
		PrevCheckpointID:     &prev1,
		PrevCommitmentDigest: d1,
		PrevChainTxIDHex:     legitResetTxID,
		AllActiveObjects:     objs2,
		BundleRecordsJCS:     [][]byte{loc2},
		CreatedAt:            1797700350,
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	memMirror.ByBTIH[b2.Pack.InfoHashV1] = b2.OuterCBOR
	op2, _ := b2.ToBitcoinOpReturnV06(bitcoin.DomainLibrary, crypto.HashBLAKE3, true, false)
	_, _ = chain.MineAnchorTx(op2, legitResetTxID, 1, 1000)

	_, err = engine.Recover(ctx, engine.Config{
		Network:                  "regtest",
		GenesisTxID:              genTxID,
		Chain:                    chain,
		Mirrors:                  []engine.BundleMirror{memMirror},
		MaxIncrementalSpan:       1,
		AllowVerifiedBatonResets: true,
	}, nil)
	if !errors.Is(err, engine.ErrIncrementalWindowExceeded) {
		t.Fatalf("expected ErrIncrementalWindowExceeded, got %v", err)
	}
}
