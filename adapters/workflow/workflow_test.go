package workflow_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openarchiveprotocol.org/oap/adapters/discovery/httpsync"
	"openarchiveprotocol.org/oap/adapters/distribution/httpsdist"
	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/workflow"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/lifecycle"
)

// handlerRoundTripper routes HTTP client calls directly to an http.Handler in
// memory without opening loopback TCP sockets in restricted sandboxes.
type handlerRoundTripper struct {
	handler http.Handler
}

func (rt *handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestKeygenPoliciesAndBackwardCompatibility(t *testing.T) {
	tmp := t.TempDir()
	now := time.Unix(1766000000, 0)

	for _, pol := range []crypto.Policy{
		crypto.PolicyHybridRequired,
		crypto.PolicyPQOnly,
		crypto.PolicyClassicalWitness,
	} {
		kp := filepath.Join(tmp, string(pol)+".key.json")
		kf, signers, err := workflow.GenerateKeyFile(pol, now)
		if err != nil {
			t.Fatalf("GenerateKeyFile(%s): %v", pol, err)
		}
		if len(signers) == 0 {
			t.Fatalf("expected signers for %s", pol)
		}
		if err := workflow.SaveKeyFile(kp, kf, false); err != nil {
			t.Fatalf("SaveKeyFile(%s): %v", pol, err)
		}
		st, err := os.Stat(kp)
		if err != nil {
			t.Fatalf("Stat(%s): %v", kp, err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 permissions, got %o", st.Mode().Perm())
		}
		// Saving again without force=true must fail closed.
		if err := workflow.SaveKeyFile(kp, kf, false); err == nil {
			t.Fatalf("expected SaveKeyFile overwrite without force to fail")
		}
		if err := workflow.SaveKeyFile(kp, kf, true); err != nil {
			t.Fatalf("expected SaveKeyFile with force=true to succeed: %v", err)
		}

		loaded, loadedSigners, err := workflow.LoadKeyFile(kp)
		if err != nil {
			t.Fatalf("LoadKeyFile(%s): %v", pol, err)
		}
		if loaded.PublisherID != kf.PublisherID || loaded.AuthorityID != kf.PublisherID || loaded.Policy != pol {
			t.Fatalf("loaded keyfile mismatch: %+v", loaded)
		}
		if len(loadedSigners) != len(signers) {
			t.Fatalf("signer count %d != %d", len(loadedSigners), len(signers))
		}
		desc, err := keyset.VerifyGenesis([]byte(loaded.KeysetJCS))
		if err != nil {
			t.Fatalf("VerifyGenesis(%s): %v", pol, err)
		}
		if desc.NextRecoveryCommitments == nil || desc.NextRecoveryCommitments.Alg != crypto.SigSLHDSASHA2_128s {
			t.Fatalf("missing cold SLH-DSA recovery commitment on %s", pol)
		}
	}

	// Verify legacy `oap checkpoint create` authorityKeyFile JSON loads cleanly.
	legacyKF, _, err := workflow.GenerateKeyFile(crypto.PolicyHybridRequired, now)
	if err != nil {
		t.Fatal(err)
	}
	legacyMap := map[string]any{
		"authority_id":          legacyKF.PublisherID,
		"keyset_sequence":       0,
		"keyset_jcs":            legacyKF.KeysetJCS,
		"ed_key_id":             legacyKF.EdKeyID,
		"ed_priv_hex":           legacyKF.EdPrivHex,
		"pq_key_id":             legacyKF.PQKeyID,
		"pq_priv_hex":           legacyKF.PQPrivHex,
		"cold_slh_dsa_pub_hex":  legacyKF.ColdPubHex,
		"cold_slh_dsa_priv_hex": legacyKF.ColdPrivHex,
	}
	rawLegacy, _ := json.Marshal(legacyMap)
	legacyPath := filepath.Join(tmp, "legacy-authority.key.json")
	if err := os.WriteFile(legacyPath, rawLegacy, 0600); err != nil {
		t.Fatal(err)
	}
	backCompat, signers, err := workflow.LoadKeyFile(legacyPath)
	if err != nil {
		t.Fatalf("LoadKeyFile legacy authority key: %v", err)
	}
	if backCompat.PublisherID != legacyKF.PublisherID || backCompat.Policy != crypto.PolicyHybridRequired || len(signers) != 2 {
		t.Fatalf("unexpected legacy load result: %+v (signers=%d)", backCompat, len(signers))
	}
}

func TestEndToEndPublishServeFetchTreeAndNewVersionLifecycle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	pubStore, err := sqlite.Open(ctx, filepath.Join(tmp, "publisher.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer pubStore.Close()

	srcDir := filepath.Join(tmp, "research-corpus")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	filesV1 := map[string][]byte{
		"README.md":       []byte("# Open Research Corpus v1\n"),
		".gitattributes":  []byte("*.bin filter=lfs diff=lfs merge=lfs -text\n"),
		"sub/weights.bin": bytes.Repeat([]byte{0x42, 0x99, 0x10, 0xfe}, 4096),
		"sub/empty.txt":   {},
		// Excluded files that must NEVER be hashed into FileTree or served over /files/:
		".env":        []byte("SECRET_TOKEN=must-not-leak\n"),
		".DS_Store":   []byte("macos-junk"),
		".git/config": []byte("[core]\nrepositoryformatversion = 0\n"),
	}
	for rel, content := range filesV1 {
		if err := os.WriteFile(filepath.Join(srcDir, filepath.FromSlash(rel)), content, 0644); err != nil {
			t.Fatal(err)
		}
	}

	keyPath := filepath.Join(tmp, "publisher.key.json")
	pubV1, err := workflow.Publish(ctx, pubStore, workflow.PublishOptions{
		SourcePath: srcDir,
		KeyPath:    keyPath,
		Origin:     "http://127.0.0.1:8420",
		Summary:    "Release v1",
		License:    "CC-BY-4.0",
		Tags:       []string{"corpus", "v1"},
		Now:        time.Unix(1766000100, 0),
	})
	if err != nil {
		t.Fatalf("Publish v1: %v", err)
	}
	if !pubV1.KeyFileCreated {
		t.Fatalf("expected auto-created publisher keyfile on first publish")
	}
	if pubV1.Kind != "tree" || pubV1.TreeMode != "inline" || pubV1.FileCount != 4 || pubV1.EventKind != "publish" || pubV1.EventSequence != 0 {
		t.Fatalf("unexpected Publish v1 result: %+v", pubV1)
	}
	if pubV1.LogicalItemID != "oap-item:archive:research-corpus" {
		t.Fatalf("unexpected default logical_item_id: %s", pubV1.LogicalItemID)
	}

	srv := httpsync.NewServer(httpsync.ServerConfig{CatalogNamespace: "oap-ns:test"}, pubStore)
	rt := &handlerRoundTripper{handler: srv}

	// Verify /files/<content_id>/.env and path traversal are strictly blocked on the server!
	for _, blockedPath := range []string{
		"/files/" + pubV1.ContentID + "/.env",
		"/files/" + pubV1.ContentID + "/.git/config",
		"/files/" + pubV1.ContentID + "/../publisher.key.json",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8420"+blockedPath, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatalf("expected %s to be blocked, got 200 OK", blockedPath)
		}
	}

	// Fetch v1 by logical_item_id with zero local SQLite DB file (:memory:).
	destV1 := filepath.Join(tmp, "fetched-v1")
	fetchV1, err := workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pubV1.LogicalItemID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: destV1,
		Transport:  rt,
		Now:        time.Unix(1766000200, 0),
	})
	if err != nil {
		t.Fatalf("Fetch v1 by logical_item_id: %v", err)
	}
	if !fetchV1.Verified || fetchV1.ContentID != pubV1.ContentID || fetchV1.FileCount != 4 {
		t.Fatalf("unexpected Fetch v1 summary: %+v", fetchV1)
	}
	for _, kept := range []string{"README.md", ".gitattributes", "sub/weights.bin", "sub/empty.txt"} {
		got, err := os.ReadFile(filepath.Join(destV1, filepath.FromSlash(kept)))
		if err != nil {
			t.Fatalf("missing fetched file %s: %v", kept, err)
		}
		if !bytes.Equal(got, filesV1[kept]) {
			t.Fatalf("fetched bytes mismatch for %s", kept)
		}
	}
	if _, err := os.Stat(filepath.Join(destV1, ".env")); !os.IsNotExist(err) {
		t.Fatalf(".env must not exist in fetched tree")
	}

	// Now update README.md and publish v2 onto the same logical_item_id: must emit `new_version` at sequence 1!
	v2Dir := filepath.Join(tmp, "research-corpus-v2")
	if err := os.MkdirAll(filepath.Join(v2Dir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2Dir, "README.md"), []byte("# Open Research Corpus v2 (expanded)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2Dir, "sub", "weights.bin"), filesV1["sub/weights.bin"], 0644); err != nil {
		t.Fatal(err)
	}

	pubV2, err := workflow.Publish(ctx, pubStore, workflow.PublishOptions{
		SourcePath:    v2Dir,
		KeyPath:       keyPath,
		Origin:        "http://127.0.0.1:8420",
		LogicalItemID: pubV1.LogicalItemID,
		Title:         "Research Corpus v2",
		Now:           time.Unix(1766000300, 0),
	})
	if err != nil {
		t.Fatalf("Publish v2: %v", err)
	}
	if pubV2.KeyFileCreated || pubV2.EventKind != "new_version" || pubV2.EventSequence != 1 {
		t.Fatalf("expected chained new_version at seq 1, got: %+v", pubV2)
	}

	// Fetching by logical_item_id resolves to v2, while fetching by v1's immutable manifest_id still returns v1!
	destLatest := filepath.Join(tmp, "fetched-latest")
	fetchLatest, err := workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pubV1.LogicalItemID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: destLatest,
		Transport:  rt,
		Now:        time.Unix(1766000400, 0),
	})
	if err != nil {
		t.Fatalf("Fetch latest v2: %v", err)
	}
	if fetchLatest.ManifestID != pubV2.ManifestID || fetchLatest.FileCount != 2 {
		t.Fatalf("expected active manifest %s, got %+v", pubV2.ManifestID, fetchLatest)
	}

	destPinnedV1 := filepath.Join(tmp, "fetched-pinned-v1")
	fetchPinned, err := workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pubV1.ManifestID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: destPinnedV1,
		Transport:  rt,
		Now:        time.Unix(1766000400, 0),
	})
	if err != nil {
		t.Fatalf("Fetch pinned v1 manifest: %v", err)
	}
	if fetchPinned.ContentID != pubV1.ContentID || fetchPinned.FileCount != 4 {
		t.Fatalf("expected pinned v1 content, got %+v", fetchPinned)
	}

	// Emit a signed `revoke` event at sequence 2 and verify Fetch by logical_item_id rejects it!
	kf, signers, err := workflow.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	prevEv := pubV2.EventID
	revokeJCS, err := lifecycle.SignEvent(&lifecycle.Event{
		PublisherID:    kf.PublisherID,
		KeysetSequence: kf.KeysetSeq,
		Sequence:       2,
		PrevEventID:    &prevEv,
		LogicalItemID:  pubV1.LogicalItemID,
		EventKind:      lifecycle.EventRevoke,
		Reason:         "superseded due to calibration bug",
		CreatedAt:      1766000500,
	}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pubStore.IngestVerifiedRecord(ctx, revokeJCS); err != nil {
		t.Fatal(err)
	}
	_, err = workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pubV1.LogicalItemID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: filepath.Join(tmp, "should-not-exist"),
		Transport:  rt,
		Now:        time.Unix(1766000600, 0),
	})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked item fetch to fail closed, got: %v", err)
	}
}

func TestDetachedTreeThresholdBlobTorrentAndResume(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	pubStore, err := sqlite.Open(ctx, filepath.Join(tmp, "pub.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer pubStore.Close()

	keyPath := filepath.Join(tmp, "pub.key.json")

	// 1. Detached tree (threshold = 1 with 3 files) + Canonical Packing v1.1 .torrent output
	treeDir := filepath.Join(tmp, "model-pack")
	if err := os.MkdirAll(treeDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "tokenizer.json", "layer0.safetensors"} {
		if err := os.WriteFile(filepath.Join(treeDir, name), []byte("payload-"+name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	torrentFile := filepath.Join(tmp, "model-pack.torrent")
	pubDetached, err := workflow.Publish(ctx, pubStore, workflow.PublishOptions{
		SourcePath:           treeDir,
		KeyPath:              keyPath,
		DetachedThreshold:    1,
		DetachedThresholdSet: true,
		TorrentOut:           torrentFile,
		Now:                  time.Unix(1766001000, 0),
	})
	if err != nil {
		t.Fatalf("Publish detached tree: %v", err)
	}
	if pubDetached.TreeMode != "detached" || !strings.HasPrefix(pubDetached.TreeObjectID, "oap-treeobj:blake3:") {
		t.Fatalf("expected detached tree object, got: %+v", pubDetached)
	}
	if len(pubDetached.BTIH) != 40 || len(pubDetached.BTMH) != 64 || !strings.HasPrefix(pubDetached.MagnetURI, "magnet:?xt=urn:btih:") {
		t.Fatalf("expected hybrid v1+v2 torrent hashes, got: %+v", pubDetached)
	}
	rawTorrent, err := os.ReadFile(torrentFile)
	if err != nil || !bytes.HasPrefix(rawTorrent, []byte("d4:info")) || rawTorrent[len(rawTorrent)-1] != 'e' {
		t.Fatalf("invalid bencoded .torrent output")
	}

	// 2. Single-file blob with SHA3-256 hash agility + RFC 9110 206 Partial Content If-Range resume
	blobSrc := filepath.Join(tmp, "paper.pdf")
	blobBytes := bytes.Repeat([]byte("OAP-v0.6-RESUMABLE-BLOB-PAYLOAD!"), 1024) // 32 KiB
	if err := os.WriteFile(blobSrc, blobBytes, 0644); err != nil {
		t.Fatal(err)
	}
	pubBlob, err := workflow.Publish(ctx, pubStore, workflow.PublishOptions{
		SourcePath: blobSrc,
		KeyPath:    keyPath,
		HashAlg:    crypto.HashSHA3_256,
		Now:        time.Unix(1766001100, 0),
	})
	if err != nil {
		t.Fatalf("Publish blob: %v", err)
	}
	if pubBlob.Kind != "blob" || !strings.HasPrefix(pubBlob.ContentID, "oap:blob:sha3-256:") {
		t.Fatalf("unexpected blob publish output: %+v", pubBlob)
	}

	srv := httpsync.NewServer(httpsync.ServerConfig{CatalogNamespace: "oap-ns:test"}, pubStore)
	rt := &handlerRoundTripper{handler: srv}

	// Verify detached tree fetches and reconstructs cleanly by content_id!
	detachedOut := filepath.Join(tmp, "restored-detached")
	resTree, err := workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pubDetached.ContentID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: detachedOut,
		Transport:  rt,
		Now:        time.Unix(1766001200, 0),
	})
	if err != nil {
		t.Fatalf("Fetch detached tree: %v", err)
	}
	if resTree.TreeObjectID != pubDetached.TreeObjectID || resTree.FileCount != 3 {
		t.Fatalf("unexpected detached fetch summary: %+v", resTree)
	}

	// Probe HEAD on /files/<blob_content_id> to get the strong ETag, then resume from byte 10,000!
	headReq := httptest.NewRequest(http.MethodHead, pubBlob.HTTPSURL, nil)
	headRec := httptest.NewRecorder()
	srv.ServeHTTP(headRec, headReq)
	etag := headRec.Header().Get("ETag")
	if !httpsdist.IsStrongETag(etag) {
		t.Fatalf("expected strong ETag on /files/, got %q", etag)
	}

	blobOut := filepath.Join(tmp, "restored-paper.pdf")
	resBlob, err := workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pubBlob.ContentID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: blobOut,
		Transport:  rt,
		Partial: &httpsdist.PartialState{
			FinalURL:      pubBlob.HTTPSURL,
			StrongETag:    etag,
			ExpectedOAPID: pubBlob.ContentID,
			PartialBytes:  blobBytes[:10000],
		},
		Now: time.Unix(1766001200, 0),
	})
	if err != nil {
		t.Fatalf("Fetch resumable blob: %v", err)
	}
	gotBlob, err := os.ReadFile(resBlob.OutputPath)
	if err != nil || !bytes.Equal(gotBlob, blobBytes) {
		t.Fatalf("resumed blob bytes do not match original")
	}
}

func TestFailClosedOnCorruptMirrorBytesAndInsecureRemoteHTTP(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	pubStore, err := sqlite.Open(ctx, filepath.Join(tmp, "pub.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer pubStore.Close()

	keyPath := filepath.Join(tmp, "pub.key.json")
	blobSrc := filepath.Join(tmp, "artifact.bin")
	if err := os.WriteFile(blobSrc, []byte("authentic-verified-bytes"), 0644); err != nil {
		t.Fatal(err)
	}
	pub, err := workflow.Publish(ctx, pubStore, workflow.PublishOptions{
		SourcePath: blobSrc,
		KeyPath:    keyPath,
		Now:        time.Unix(1766002000, 0),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the backing file on the mirror AFTER signing the manifest.
	if err := os.WriteFile(blobSrc, []byte("corrupted-tampered-bytes"), 0644); err != nil {
		t.Fatal(err)
	}

	srv := httpsync.NewServer(httpsync.ServerConfig{CatalogNamespace: "oap-ns:test"}, pubStore)
	rt := &handlerRoundTripper{handler: srv}

	tamperedDest := filepath.Join(tmp, "must-not-materialize.bin")
	_, err = workflow.Fetch(ctx, workflow.FetchOptions{
		Target:     pub.ManifestID,
		PeerOrigin: "http://127.0.0.1:8420",
		OutputPath: tamperedDest,
		Transport:  rt,
		Now:        time.Unix(1766002100, 0),
	})
	if err == nil {
		t.Fatalf("expected Fetch to fail closed on tampered mirror bytes")
	}
	if _, statErr := os.Stat(tamperedDest); !os.IsNotExist(statErr) {
		t.Fatalf("unverified bytes must never be written to destination path")
	}

	// Verify non-loopback plain HTTP mirror URLs are rejected unless AllowInsecureHTTP is true.
	plainSrc := filepath.Join(tmp, "remote.bin")
	if err := os.WriteFile(plainSrc, []byte("hello-remote"), 0644); err != nil {
		t.Fatal(err)
	}
	pubRemoteHTTP, err := workflow.Publish(ctx, pubStore, workflow.PublishOptions{
		SourcePath: plainSrc,
		KeyPath:    keyPath,
		HTTPSURL:   "http://mirror.example/archive.txt",
		Now:        time.Unix(1766002200, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = workflow.Fetch(ctx, workflow.FetchOptions{
		Target:            pubRemoteHTTP.ManifestID,
		Store:             pubStore,
		OutputPath:        filepath.Join(tmp, "remote-out.bin"),
		AllowInsecureHTTP: false,
		Transport:         rt,
		Now:               time.Unix(1766002300, 0),
	})
	if err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("expected plain HTTP remote mirror to be rejected when AllowInsecureHTTP=false, got: %v", err)
	}
}
