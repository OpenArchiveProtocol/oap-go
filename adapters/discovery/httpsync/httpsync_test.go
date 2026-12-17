package httpsync

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/core/checkpoint"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/lifecycle"
	"openarchiveprotocol.org/oap/core/manifest"
)

// inMemoryTransport routes *http.Client requests directly through an
// http.Handler via httptest.NewRecorder so end-to-end HTTP sync tests pass
// even inside network-disabled Seatbelt/CI sandboxes.
type inMemoryTransport struct {
	handler http.Handler
}

func (t inMemoryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestTwoNodeEndToEndHTTPSyncCBORObjectsAndCheckpoints(t *testing.T) {
	ctx := context.Background()
	storeA, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer storeA.Close()

	storeB, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer storeB.Close()

	// 1. Create a hybrid PQ publisher keyset (ed25519 + ml-dsa-65)
	edPub, edPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub, pqPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	ks := keyset.Descriptor{
		OAPVersion: "0.5",
		Type:       "keyset",
		Sequence:   0,
		Policy:     crypto.PolicyHybridRequired,
		CreatedAt:  1797500000,
		Keys: []keyset.KeyEntry{
			{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(edPub)},
			{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(pqPub)},
		},
	}
	ksRaw, _ := json.Marshal(ks)
	pubID, _ := keyset.ComputeGenesisPublisherID(ksRaw)
	ks.PublisherID = pubID
	ksWithID, _ := json.Marshal(ks)
	ksSigIn, _ := jcs.SigningInput("keyset", ksWithID)
	s1, _ := crypto.Sign(crypto.SigEd25519, edPriv, ksSigIn)
	s2, _ := crypto.Sign(crypto.SigMLDSA65, pqPriv, ksSigIn)
	ks.Signatures = []keyset.Signature{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(s1)},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(s2)},
	}
	ksSignedRaw, _ := json.Marshal(ks)
	ksJCS, _ := jcs.Canonicalize(ksSignedRaw)

	signers := []manifest.Signer{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	}

	// 2. Build detached FileTree + Manifest + Publish Event + Location Announcement
	fSum, _ := crypto.Hash(crypto.HashBLAKE3, []byte("epub-book-bytes"))
	treeRes, _ := filetree.BuildTree(crypto.HashBLAKE3, []filetree.Entry{
		{Path: "book.epub", Size: 15, Hash: crypto.FormatDigest(crypto.HashBLAKE3, fSum)},
	})
	dt, dtJCS, err := manifest.NewDetachedTree(treeRes)
	if err != nil {
		t.Fatal(err)
	}

	manJCS, err := manifest.SignManifest(&manifest.Manifest{
		PublisherID:    pubID,
		KeysetSequence: 0,
		LogicalItemID:  "oap-item:lib:alexandria/distributed-systems",
		CreatedAt:      1797500100,
		Content: manifest.ContentSection{
			ID:           treeRes.ContentID,
			Kind:         "tree",
			HashAlg:      crypto.HashBLAKE3,
			TotalSize:    treeRes.TotalSize,
			FileCount:    treeRes.FileCount,
			TreeMode:     "detached",
			TreeObjectID: dt.TreeObjectID,
		},
		Metadata: manifest.MetadataSection{
			Title:   "Distributed Systems (2nd Ed.)",
			License: "CC-BY-4.0",
		},
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	manID, _ := manifest.ComputeManifestID(manJCS)

	evJCS, err := lifecycle.SignEvent(&lifecycle.Event{
		PublisherID:    pubID,
		KeysetSequence: 0,
		Sequence:       0,
		LogicalItemID:  "oap-item:lib:alexandria/distributed-systems",
		EventKind:      lifecycle.EventPublish,
		ManifestID:     manID,
		CreatedAt:      1797500200,
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}

	locJCS, err := manifest.SignLocation(&manifest.Location{
		ContentID:      treeRes.ContentID,
		ManifestID:     manID,
		AnnouncerID:    pubID,
		KeysetSequence: 0,
		CreatedAt:      1797500300,
		Endpoints: []map[string]any{
			{"transport": "blossom", "bud_version": "BUD-01"},
		},
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}

	// Ingest all 5 records into Node A in topological order
	for _, rec := range [][]byte{ksJCS, dtJCS, manJCS, evJCS, locJCS} {
		if _, _, err := storeA.IngestVerifiedRecord(ctx, rec); err != nil {
			t.Fatalf("storeA.IngestVerifiedRecord: %v", err)
		}
	}

	// Also build & store a Seq #0 Full Checkpoint on Node A
	chkHdr, chkHdrJCS, chkBundle, err := checkpoint.BuildAndSign(checkpoint.BuildInput{
		AuthorityID:      pubID,
		KeysetSequence:   0,
		CatalogNamespace: "oap-ns:alexandria.lib",
		Mode:             "full",
		Sequence:         0,
		AllActiveObjects: []checkpoint.CatalogObject{
			{ObjectID: pubID, JCSBytes: ksJCS},
			{ObjectID: dt.TreeObjectID, JCSBytes: dtJCS},
			{ObjectID: manID, JCSBytes: manJCS},
		},
		BundleRecordsJCS: [][]byte{ksJCS, dtJCS, manJCS},
		CreatedAt:        1797500400,
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.PutCheckpoint(ctx, sqlite.CheckpointRow{
		Sequence:     0,
		CheckpointID: chkHdr.CheckpointID,
		Mode:         "full",
		HeaderJCS:    chkHdrJCS,
		BundleCBOR:   chkBundle,
		AnchorTxID:   "1111111111111111111111111111111111111111111111111111111111111111",
		CreatedAt:    chkHdr.CreatedAt,
	}); err != nil {
		t.Fatal(err)
	}

	handlerA := NewServer(ServerConfig{
		NodeID:           pubID,
		CatalogNamespace: "oap-ns:alexandria.lib",
		Profiles:         []string{"oap.core@0.5", "oap.http-sync@0.5", "oap.library@0.5"},
	}, storeA)
	hc := &http.Client{Transport: inMemoryTransport{handler: handlerA}}
	peerOrigin := "http://node-a.local"

	// 3. Check GET /.well-known/open-archive/v0.5/node
	nodeResp, err := hc.Get(peerOrigin + WellKnownPrefix + "node")
	if err != nil || nodeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /node failed: %v", err)
	}
	var nodeDoc map[string]any
	_ = json.NewDecoder(nodeResp.Body).Decode(&nodeDoc)
	_ = nodeResp.Body.Close()
	if nodeDoc["catalog_namespace"] != "oap-ns:alexandria.lib" {
		t.Fatalf("unexpected nodeDoc: %+v", nodeDoc)
	}

	// 4. Node B syncs from Node A with small page size (BatchLimit=2) to exercise cursor pagination
	syncClient := &Client{HTTPClient: hc, BatchLimit: 2}
	synced, finalCur, err := syncClient.SyncAll(ctx, peerOrigin, storeB)
	if err != nil {
		t.Fatalf("SyncAll failed: %v", err)
	}
	if synced != 6 || finalCur != 6 {
		t.Fatalf("expected 6 synced records at cursor 6, got synced=%d cursor=%d", synced, finalCur)
	}

	syncedAgain, _, err := syncClient.SyncAll(ctx, peerOrigin, storeB)
	if err != nil || syncedAgain != 0 {
		t.Fatalf("expected 0 delta records on caught-up re-sync, got %d (err=%v)", syncedAgain, err)
	}

	// 5. Verify CBOR content negotiation
	fetchedJCS, err := syncClient.FetchObjectAsJCS(ctx, peerOrigin, manID)
	if err != nil {
		t.Fatalf("FetchObjectAsJCS via CBOR failed: %v", err)
	}
	if !bytes.Equal(fetchedJCS, manJCS) {
		t.Fatalf("CBOR-negotiated manifest did not restore byte-identical JCS")
	}

	// 6. Verify GET /.well-known/open-archive/v0.5/checkpoints/latest & binary CBOR bundle fetch
	chkResp, err := hc.Get(peerOrigin + WellKnownPrefix + "checkpoints/latest")
	if err != nil || chkResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /checkpoints/latest failed: %v", err)
	}
	var latestDoc map[string]any
	_ = json.NewDecoder(chkResp.Body).Decode(&latestDoc)
	_ = chkResp.Body.Close()
	if latestDoc["baseline_full_checkpoint"] == nil {
		t.Fatalf("expected baseline_full_checkpoint in /checkpoints/latest")
	}

	bundleResp, err := hc.Get(peerOrigin + WellKnownPrefix + "checkpoints/0.oap.cbor")
	if err != nil || bundleResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /checkpoints/0.oap.cbor failed: %v", err)
	}
	_ = bundleResp.Body.Close()

	// 7. Verify v0.6 capability discovery and Zstd-compressed checkpoint bundle transfer
	caps06, err := syncClient.DiscoverNode(ctx, peerOrigin)
	if err != nil {
		t.Fatalf("DiscoverNode(v0.6) failed: %v", err)
	}
	if caps06.SpecVersion != "0.6" || caps06.NegotiatedPrefix != WellKnownPrefixV06 {
		t.Fatalf("expected v0.6 negotiation, got %+v", caps06)
	}
	zstdClient := &Client{HTTPClient: hc, RequestZstd: true}
	b3Sum, _ := crypto.Hash(crypto.HashBLAKE3, chkBundle)
	fetchedZstdBundle, err := zstdClient.FetchCheckpointBundle(
		ctx,
		peerOrigin,
		WellKnownPrefixV06+"checkpoints/0.oap.cbor",
		hex.EncodeToString(b3Sum[:]),
		"",
	)
	if err != nil {
		t.Fatalf("FetchCheckpointBundle with Accept-Encoding: zstd failed: %v", err)
	}
	if !bytes.Equal(fetchedZstdBundle, chkBundle) {
		t.Fatal("Zstd-transferred checkpoint bundle did not restore exact uncompressed CBOR bytes")
	}
}

func TestVersionNegotiationFallback404AndRefuseDowngradeOn500(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	legacySrv := NewServer(ServerConfig{
		CatalogNamespace: "oap-ns:legacy.node",
		DisableV06:       true,
	}, store)
	legacyClient := &Client{HTTPClient: &http.Client{Transport: inMemoryTransport{handler: legacySrv}}}
	caps, err := legacyClient.DiscoverNode(ctx, "http://legacy.local")
	if err != nil {
		t.Fatalf("expected 404 fallback to v0.5, got %v", err)
	}
	if caps.SpecVersion != "0.5" || caps.NegotiatedPrefix != WellKnownPrefixV05 {
		t.Fatalf("unexpected fallback caps: %+v", caps)
	}

	err500Mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPrefixV06+"node" {
			http.Error(w, "upstream gateway failure", http.StatusInternalServerError)
			return
		}
		legacySrv.ServeHTTP(w, r)
	})
	strictClient := &Client{HTTPClient: &http.Client{Transport: inMemoryTransport{handler: err500Mux}}}
	if _, err := strictClient.DiscoverNode(ctx, "http://broken-v06.local"); err == nil {
		t.Fatal("expected downgrade refusal on HTTP 500 from v0.6/node")
	}
}
