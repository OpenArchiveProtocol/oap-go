// Command oap is the reference CLI for Open Archive Protocol (v0.6 / oap.core@0.5).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"openarchiveprotocol.org/oap/adapters/bridges/nostrface"
	"openarchiveprotocol.org/oap/adapters/discovery/httpsync"
	"openarchiveprotocol.org/oap/adapters/distribution/btcanonical"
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

const version = "0.6.0-draft.4"

// authorityKeyFile persists a local hybrid post-quantum checkpoint authority's
// signing keys and cold SLH-DSA recovery key for CLI workflows.
type authorityKeyFile struct {
	AuthorityID  string `json:"authority_id"`
	KeysetSeq    uint64 `json:"keyset_sequence"`
	KeysetJCS    string `json:"keyset_jcs"`
	EdKeyID      string `json:"ed_key_id"`
	EdPrivHex    string `json:"ed_priv_hex"`
	PQKeyID      string `json:"pq_key_id"`
	PQPrivHex    string `json:"pq_priv_hex"`
	ColdPubHex   string `json:"cold_slh_dsa_pub_hex"`
	ColdPrivHex  string `json:"cold_slh_dsa_priv_hex"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("oap %s (spec v0.6-draft.4 / oap.core@0.5)\n", version)

	case "keygen":
		cmdKeygen()

	case "publish":
		cmdPublish()

	case "fetch":
		cmdFetch()

	case "blob":
		cmdBlob()

	case "tree":
		cmdTree()

	case "decode-opreturn":
		cmdDecodeOpReturn()

	case "bridge-kind2003":
		cmdBridgeKind2003()

	case "import":
		cmdImport()

	case "checkpoint":
		cmdCheckpoint()

	case "anchor":
		cmdAnchor()

	case "recover":
		cmdRecover()

	case "verify":
		cmdVerify()

	case "ingest":
		cmdIngest()

	case "serve":
		cmdServe()

	case "sync":
		cmdSync()

	default:
		usage()
		os.Exit(1)
	}
}

func cmdBlob() {
	if len(os.Args) < 3 {
		fatalf("usage: oap blob <file> [blake3|sha256|sha3-256]")
	}
	alg := crypto.HashBLAKE3
	if len(os.Args) >= 4 {
		alg = crypto.HashAlg(os.Args[3])
	}
	f, err := os.Open(os.Args[2])
	if err != nil {
		fatalf("open: %v", err)
	}
	defer f.Close()
	h, err := crypto.NewHasher(alg)
	if err != nil {
		fatalf("hasher: %v", err)
	}
	if _, err := io.Copy(h, f); err != nil {
		fatalf("read: %v", err)
	}
	fmt.Printf("oap:blob:%s:%s\n", alg, hex.EncodeToString(h.Sum(nil)))
}

func cmdTree() {
	if len(os.Args) < 3 {
		fatalf("usage: oap tree <directory> [blake3|sha256|sha3-256]")
	}
	alg := crypto.HashBLAKE3
	if len(os.Args) >= 4 {
		alg = crypto.HashAlg(os.Args[3])
	}
	res, err := filetree.WalkDirectory(os.Args[2], alg)
	if err != nil {
		fatalf("walk tree: %v", err)
	}
	writeJSON(map[string]any{
		"content_id": res.ContentID,
		"hash_alg":   res.HashAlg,
		"total_size": res.TotalSize,
		"file_count": res.FileCount,
		"entries":    res.Entries,
	})
}

func cmdDecodeOpReturn() {
	if len(os.Args) < 3 {
		fatalf("usage: oap decode-opreturn <56..80-byte-hex>")
	}
	raw, err := hex.DecodeString(os.Args[2])
	if err != nil {
		fatalf("invalid hex: %v", err)
	}
	anchor, err := bitcoin.DecodeOpReturn(raw)
	if err != nil {
		fatalf("decode: %v", err)
	}
	out := map[string]any{
		"version":           anchor.Version,
		"mode":              anchor.Mode.String(),
		"domain":            anchor.Domain.String(),
		"namespace_hex":     anchor.NamespaceHex(),
		"sequence":          anchor.Sequence,
		"item_count":        anchor.ItemCount,
		"hash_alg":          anchor.HashAlg,
		"pq_signed":         anchor.PQSigned,
		"sharded_super":     anchor.ShardedSuperRoot,
		"baton_reset":       anchor.BatonReset,
		"commitment_digest": anchor.CommitmentDigestHex(),
	}
	if anchor.Version == bitcoin.ProtocolVer06 {
		out["has_btih_locator"] = anchor.HasBTIHLocator
		out["btih_locator"] = anchor.BTIHLocatorHex()
	} else {
		out["slug_hint"] = anchor.SlugHint
	}
	writeJSON(out)
}

func cmdBridgeKind2003() {
	if len(os.Args) < 3 {
		fatalf("usage: oap bridge-kind2003 <event.json>")
	}
	raw, err := os.ReadFile(os.Args[2])
	if err != nil {
		fatalf("read: %v", err)
	}
	var ev nostrface.NostrEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		fatalf("unmarshal event: %v", err)
	}
	res, err := nostrface.BridgeKind2003(&ev, nil)
	if err != nil {
		fatalf("bridge: %v", err)
	}
	var contentID string
	if res.Tree != nil {
		contentID = res.Tree.ContentID
	}
	writeJSON(map[string]any{
		"publisher_id":        res.PublisherID,
		"logical_item_id":     res.LogicalItemID,
		"title":               res.Title,
		"canonical_root_name": res.CanonicalRootName,
		"btih":                res.InfoHashV1,
		"btmh":                res.InfoHashV2,
		"oap_content_id":      contentID,
		"missing_file_hashes": res.MissingFileHashes,
	})
}

func cmdImport() {
	if len(os.Args) < 3 || os.Args[2] != "nostrface" {
		fatalf("usage: oap import nostrface [--db oap.sqlite] <events.json|events.ndjson>")
	}
	fs := flag.NewFlagSet("import nostrface", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "SQLite catalog database path")
	_ = fs.Parse(os.Args[3:])
	if fs.NArg() < 1 {
		fatalf("usage: oap import nostrface [--db oap.sqlite] <events.json|events.ndjson>")
	}

	events, err := loadNostrEventsFile(fs.Arg(0))
	if err != nil {
		fatalf("load nostrface events: %v", err)
	}

	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	batch := nostrface.MigrateEvents(events)
	for _, rec := range batch.Records {
		if _, _, err := store.IngestVerifiedRecord(ctx, rec); err != nil {
			fatalf("ingest bridged record: %v", err)
		}
	}
	writeJSON(map[string]any{
		"db":                *dbPath,
		"total_events":      len(events),
		"imported_count":    batch.ImportedCount,
		"unresolved_count":  batch.UnresolvedCount,
		"quarantined_count": batch.QuarantinedCount,
		"ingested_records":  len(batch.Records),
		"outcomes":          batch.Outcomes,
	})
}

func cmdCheckpoint() {
	if len(os.Args) < 3 || os.Args[2] != "create" {
		fatalf("usage: oap checkpoint create [--db oap.sqlite] [--key oap-authority.key.json] [--namespace oap-ns:nostrface.co] [--mode auto|full|incremental] [--out-dir ./oap-bundles]")
	}
	fs := flag.NewFlagSet("checkpoint create", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "SQLite catalog database path")
	keyPath := fs.String("key", "oap-authority.key.json", "Authority hybrid PQ keyfile (created if absent)")
	namespace := fs.String("namespace", "oap-ns:nostrface.co", "Catalog namespace URI")
	modeFlag := fs.String("mode", "auto", "Checkpoint mode: auto, full, or incremental")
	outDir := fs.String("out-dir", "oap-bundles", "Output directory for .oap.cbor, BitTorrent layout, and CARv1 bundles")
	_ = fs.Parse(os.Args[3:])

	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	ak, signers, err := loadOrCreateAuthorityKey(*keyPath)
	if err != nil {
		fatalf("authority key: %v", err)
	}
	if _, _, err := store.IngestVerifiedRecord(ctx, []byte(ak.KeysetJCS)); err != nil {
		fatalf("ingest authority keyset: %v", err)
	}

	baseFull, incs, latestSeqPtr, err := store.LatestCheckpoints(ctx)
	if err != nil {
		fatalf("query checkpoints: %v", err)
	}

	var seq uint32
	mode := *modeFlag
	var prevChkID *string
	var prevTxID string
	var prevCommit [32]byte

	if latestSeqPtr == nil {
		seq = 0
		if mode == "incremental" {
			fatalf("genesis checkpoint (sequence 0) must use --mode full")
		}
		mode = "full"
	} else {
		prevRow, err := store.GetCheckpoint(ctx, *latestSeqPtr)
		if err != nil {
			fatalf("load previous checkpoint %d: %v", *latestSeqPtr, err)
		}
		if prevRow.AnchorTxID == "" {
			fatalf("previous checkpoint %d has not been anchored yet; run `oap anchor` before creating sequence %d",
				prevRow.Sequence, prevRow.Sequence+1)
		}
		var prevHdr checkpoint.Header
		if err := json.Unmarshal(prevRow.HeaderJCS, &prevHdr); err != nil {
			fatalf("parse previous checkpoint header: %v", err)
		}
		prevCommit, err = crypto.ParseLowerHex32(prevHdr.CommitmentDigestBLAKE3)
		if err != nil {
			fatalf("parse previous commitment: %v", err)
		}
		seq = prevRow.Sequence + 1
		cidCopy := prevRow.CheckpointID
		prevChkID = &cidCopy
		prevTxID = prevRow.AnchorTxID
		if mode == "auto" {
			if baseFull != nil && len(incs) < engine.DefaultMaxIncrementalSpan {
				mode = "incremental"
			} else {
				mode = "full"
			}
		}
	}

	allObjs, allJCS, err := store.ListAllCatalogObjects(ctx)
	if err != nil {
		fatalf("list catalog objects: %v", err)
	}
	if len(allObjs) == 0 {
		fatalf("catalog database %s is empty; import or ingest records first", *dbPath)
	}

	bundleRecs := allJCS
	if mode == "incremental" && seq > 0 {
		bundleRecs, err = computeDeltaRecordsSincePrev(ctx, store, seq-1, allObjs, allJCS)
		if err != nil {
			fatalf("compute incremental delta: %v", err)
		}
	}

	authKeysets, err := store.ListAuthorityKeysetsJCS(ctx, ak.AuthorityID, ak.KeysetSeq)
	if err != nil {
		fatalf("list authority keysets: %v", err)
	}

	built, err := checkpoint.BuildBundleV06(checkpoint.BuildInput{
		AuthorityID:          ak.AuthorityID,
		KeysetSequence:       ak.KeysetSeq,
		AuthorityKeysetsJCS:  authKeysets,
		CatalogNamespace:     *namespace,
		Mode:                 mode,
		Sequence:             seq,
		PrevCheckpointID:     prevChkID,
		PrevCommitmentDigest: prevCommit,
		PrevChainTxIDHex:     prevTxID,
		AllActiveObjects:     allObjs,
		BundleRecordsJCS:     bundleRecs,
		CreatedAt:            time.Now().Unix(),
	}, signers...)
	if err != nil {
		fatalf("build v0.6 checkpoint bundle: %v", err)
	}

	btih := built.Pack.InfoHashV1
	btPayloadDir := filepath.Join(*outDir, btih, "oap-checkpoint")
	if err := os.MkdirAll(btPayloadDir, 0755); err != nil {
		fatalf("mkdir %s: %v", btPayloadDir, err)
	}
	cborFilePath := filepath.Join(btPayloadDir, "checkpoint.oap.cbor")
	if err := os.WriteFile(cborFilePath, built.OuterCBOR, 0644); err != nil {
		fatalf("write %s: %v", cborFilePath, err)
	}
	infoPath := filepath.Join(*outDir, btih+".info.bencode")
	if err := os.WriteFile(infoPath, built.Pack.InfoBytes, 0644); err != nil {
		fatalf("write %s: %v", infoPath, err)
	}

	carBytes, carRootCID, err := ipfsdist.EncodeCheckpointCARv1(built.OuterCBOR)
	if err != nil {
		fatalf("encode CARv1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, btih+".car"), carBytes, 0644); err != nil {
		fatalf("write CARv1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, btih+".cid"), []byte(carRootCID+"\n"), 0644); err != nil {
		fatalf("write CID: %v", err)
	}

	if err := store.PutCheckpoint(ctx, sqlite.CheckpointRow{
		Sequence:     seq,
		CheckpointID: built.Header.CheckpointID,
		Mode:         mode,
		HeaderJCS:    built.HeaderJCS,
		BundleCBOR:   built.OuterCBOR,
		BTIH:         btih,
		CreatedAt:    built.Header.CreatedAt,
	}); err != nil {
		fatalf("persist checkpoint: %v", err)
	}

	writeJSON(map[string]any{
		"sequence":                    seq,
		"mode":                        mode,
		"checkpoint_id":               built.Header.CheckpointID,
		"authority_id":                ak.AuthorityID,
		"catalog_namespace":           *namespace,
		"item_count":                  built.Header.ItemCount,
		"btih":                        btih,
		"btmh":                        built.Pack.InfoHashV2,
		"magnet_uri":                  built.Pack.MagnetURI,
		"ipfs_car_root_cid":           carRootCID,
		"cbor_bytes":                  len(built.OuterCBOR),
		"catalog_super_root_blake3":   built.Header.CatalogSuperRootBLAKE3,
		"catalog_super_root_sha3_256": built.Header.CatalogSuperRootSHA3,
		"commitment_digest_blake3":    built.Header.CommitmentDigestBLAKE3,
		"bundle_path":                 cborFilePath,
	})
}

func cmdAnchor() {
	fs := flag.NewFlagSet("anchor", flag.ExitOnError)
	network := fs.String("network", "regtest", "Target Bitcoin network (only regtest supported pre-genesis)")
	dbPath := fs.String("db", "oap.sqlite", "SQLite catalog database path")
	chainPath := fs.String("chain", "oap-regtest-chain.json", "Regtest ledger JSON file path")
	seqFlag := fs.Int("seq", -1, "Checkpoint sequence to anchor (defaults to latest)")
	_ = fs.Parse(os.Args[2:])

	if *network != "regtest" {
		fatalf("only --network regtest is enabled prior to Phase 5 genesis (got %q)", *network)
	}

	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	var targetSeq uint32
	if *seqFlag >= 0 {
		targetSeq = uint32(*seqFlag)
	} else {
		_, _, latestSeqPtr, err := store.LatestCheckpoints(ctx)
		if err != nil {
			fatalf("query latest checkpoint: %v", err)
		}
		if latestSeqPtr == nil {
			fatalf("no checkpoints found in %s; run `oap checkpoint create` first", *dbPath)
		}
		targetSeq = *latestSeqPtr
	}

	row, err := store.GetCheckpoint(ctx, targetSeq)
	if err != nil {
		fatalf("load checkpoint %d: %v", targetSeq, err)
	}
	if row.AnchorTxID != "" {
		fatalf("checkpoint %d is already anchored at txid %s", targetSeq, row.AnchorTxID)
	}

	var hdr checkpoint.Header
	if err := json.Unmarshal(row.HeaderJCS, &hdr); err != nil {
		fatalf("parse checkpoint header: %v", err)
	}
	btih := row.BTIH
	if btih == "" {
		pack, err := btcanonical.PackCheckpointCBOR(row.BundleCBOR)
		if err != nil {
			fatalf("pack checkpoint CBOR: %v", err)
		}
		btih = pack.InfoHashV1
	}
	btih20, err := bitcoin.ParseBTIH20(btih)
	if err != nil {
		fatalf("invalid BTIH %q: %v", btih, err)
	}

	nsBytes, err := hex.DecodeString(hdr.NamespaceTagHex)
	if err != nil || len(nsBytes) != 8 {
		fatalf("invalid namespace_tag_hex %q", hdr.NamespaceTagHex)
	}
	var nsTag [8]byte
	copy(nsTag[:], nsBytes)

	commitDigest, err := crypto.ParseLowerHex32(hdr.CommitmentDigestBLAKE3)
	if err != nil {
		fatalf("invalid commitment_digest_blake3: %v", err)
	}

	mode := bitcoin.ModeFullCheckpoint
	if hdr.Mode == "incremental" {
		mode = bitcoin.ModeIncrementalCheckpoint
	}
	opReturn, err := bitcoin.EncodeOpReturnV06(bitcoin.Anchor{
		Mode:             mode,
		Domain:           bitcoin.DomainAIModels,
		NamespaceTag:     nsTag,
		Sequence:         hdr.Sequence,
		ItemCount:        hdr.ItemCount,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         true,
		CommitmentDigest: commitDigest,
		HasBTIHLocator:   true,
		BTIHLocator:      btih20,
	})
	if err != nil {
		fatalf("encode OAP\\x06 OP_RETURN: %v", err)
	}

	var prevTxID string
	if targetSeq > 0 {
		prevRow, err := store.GetCheckpoint(ctx, targetSeq-1)
		if err != nil || prevRow.AnchorTxID == "" {
			fatalf("predecessor checkpoint %d lacks an anchor_txid for baton spend", targetSeq-1)
		}
		prevTxID = prevRow.AnchorTxID
	}

	chain, err := bitcoin.LoadRegtestChain(*chainPath, *network)
	if err != nil {
		fatalf("load regtest chain: %v", err)
	}
	txid, height := chain.MineAnchorTx(opReturn, prevTxID, 1, 1000)
	if err := chain.Save(*chainPath); err != nil {
		fatalf("save regtest chain: %v", err)
	}

	row.AnchorTxID = txid
	row.BTIH = btih
	if err := store.PutCheckpoint(ctx, *row); err != nil {
		fatalf("update checkpoint anchor_txid: %v", err)
	}

	writeJSON(map[string]any{
		"network":       *network,
		"chain_file":    *chainPath,
		"txid":          txid,
		"block_height":  height,
		"is_genesis":    targetSeq == 0,
		"sequence":      targetSeq,
		"mode":          hdr.Mode,
		"btih":          btih,
		"op_return_hex": hex.EncodeToString(opReturn),
		"op_return_len": len(opReturn),
	})
}

func cmdRecover() {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	genesisTx := fs.String("genesis", "", "Trusted 64-hex genesis anchor txid")
	network := fs.String("network", "regtest", "Bitcoin network")
	chainPath := fs.String("chain", "oap-regtest-chain.json", "Regtest ledger JSON file path")
	bundlesDir := fs.String("bundles", "oap-bundles", "Directory containing BitTorrent / CARv1 checkpoint bundles")
	httpsBase := fs.String("https-mirror", "", "Optional HTTPS bundle mirror base URL ending in '/'")
	authorityID := fs.String("authority", "", "Optional pinned authority oap-pub:blake3:... ID")
	dbPath := fs.String("db", "oap-recovered.sqlite", "Destination SQLite catalog database path")
	_ = fs.Parse(os.Args[2:])

	if strings.TrimSpace(*genesisTx) == "" {
		fatalf("usage: oap recover --genesis <txid> [--network regtest] [--chain oap-regtest-chain.json] [--bundles oap-bundles] [--db oap-recovered.sqlite]")
	}

	chain, err := bitcoin.LoadRegtestChain(*chainPath, *network)
	if err != nil {
		fatalf("load chain %s: %v", *chainPath, err)
	}
	var mirrors []engine.BundleMirror
	if *bundlesDir != "" {
		mirrors = append(mirrors,
			&engine.BitTorrentDirMirror{Dir: *bundlesDir},
			&engine.IPFSCARMirror{Dir: *bundlesDir},
		)
	}
	if *httpsBase != "" {
		mirrors = append(mirrors, &engine.HTTPSBundleMirror{
			BaseURL: *httpsBase,
			Client:  &httpsdist.Client{},
		})
	}

	ctx := context.Background()
	destStore, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open destination sqlite %s: %v", *dbPath, err)
	}
	defer destStore.Close()

	rep, err := engine.Recover(ctx, engine.Config{
		Network:             *network,
		GenesisTxID:         strings.TrimSpace(*genesisTx),
		ExpectedAuthorityID: strings.TrimSpace(*authorityID),
		Chain:               chain,
		Mirrors:             mirrors,
	}, destStore)
	if err != nil {
		fatalf("recovery failed: %v", err)
	}
	writeJSON(rep)
}

func cmdVerify() {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "SQLite catalog database path to verify")
	_ = fs.Parse(os.Args[2:])

	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite %s: %v", *dbPath, err)
	}
	defer store.Close()

	count, b3Hex, s3Hex, err := store.ReverifyAll(ctx)
	if err != nil {
		fatalf("catalog signature/merkle verification failed: %v", err)
	}
	if count == 0 {
		fatalf("catalog %s contains 0 objects", *dbPath)
	}

	out := map[string]any{
		"verified":                    true,
		"db":                          *dbPath,
		"object_count":                count,
		"catalog_super_root_blake3":   b3Hex,
		"catalog_super_root_sha3_256": s3Hex,
	}

	_, _, latestSeqPtr, err := store.LatestCheckpoints(ctx)
	if err != nil {
		fatalf("query checkpoints: %v", err)
	}
	if latestSeqPtr != nil {
		cpRow, err := store.GetCheckpoint(ctx, *latestSeqPtr)
		if err != nil {
			fatalf("load latest checkpoint %d: %v", *latestSeqPtr, err)
		}
		var hdr checkpoint.Header
		if err := json.Unmarshal(cpRow.HeaderJCS, &hdr); err != nil {
			fatalf("parse checkpoint header: %v", err)
		}
		if hdr.CatalogSuperRootBLAKE3 != b3Hex || hdr.CatalogSuperRootSHA3 != s3Hex {
			fatalf("catalog Super-Roots (%s / %s) do not match latest checkpoint #%d (%s / %s)",
				b3Hex, s3Hex, cpRow.Sequence, hdr.CatalogSuperRootBLAKE3, hdr.CatalogSuperRootSHA3)
		}
		out["latest_checkpoint_sequence"] = cpRow.Sequence
		out["latest_checkpoint_id"] = cpRow.CheckpointID
		out["latest_checkpoint_btih"] = cpRow.BTIH
		out["latest_anchor_txid"] = cpRow.AnchorTxID
	}

	writeJSON(out)
}

func cmdIngest() {
	fs := flag.NewFlagSet("ingest", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "SQLite database path")
	_ = fs.Parse(os.Args[2:])
	if fs.NArg() < 1 {
		fatalf("usage: oap ingest --db <oap.sqlite> <record.json>")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fatalf("read record: %v", err)
	}
	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite: %v", err)
	}
	defer store.Close()
	objID, cur, err := store.IngestVerifiedRecord(ctx, raw)
	if err != nil {
		fatalf("ingest failed: %v", err)
	}
	fmt.Printf("ingested %s at cursor %d\n", objID, cur)
}

func cmdServe() {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "SQLite database path")
	listenAddr := fs.String("listen", "127.0.0.1:8420", "HTTP listen address")
	ns := fs.String("namespace", "oap-ns:local", "Catalog namespace URI")
	nodeID := fs.String("node-id", "", "Optional node oap-pub identifier")
	_ = fs.Parse(os.Args[2:])

	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	handler := httpsync.NewServer(httpsync.ServerConfig{
		NodeID:           *nodeID,
		CatalogNamespace: *ns,
	}, store)
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Fprintf(os.Stderr, "oap http-sync + /files/ listening on %s (%s & %s)\n",
		*listenAddr, httpsync.WellKnownPrefixV06, httpsync.WellKnownPrefixV05)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatalf("serve: %v", err)
	}
}

func cmdSync() {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "Local follower SQLite database path")
	peerURL := fs.String("peer", "", "Remote peer origin (hosting /.well-known/open-archive/v0.6/ or v0.5/)")
	_ = fs.Parse(os.Args[2:])
	if *peerURL == "" {
		fatalf("usage: oap sync --db <oap.sqlite> --peer <origin>")
	}
	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	client := &httpsync.Client{BatchLimit: 500, RequestZstd: true}
	count, cur, err := client.SyncAll(ctx, *peerURL, store)
	if err != nil {
		fatalf("sync failed: %v", err)
	}
	fmt.Printf("synced %d verified records (latest peer cursor: %d)\n", count, cur)
}

func loadNostrEventsFile(path string) ([]nostrface.NostrEvent, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}

	// Format 1: JSON array of NostrEvent
	if trimmed[0] == '[' {
		var list []nostrface.NostrEvent
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}

	// Format 2: Single JSON object (either conformance vector wrapper {"cases":[{"event":...}]} or single NostrEvent)
	var wrapper struct {
		Cases []struct {
			Event nostrface.NostrEvent `json:"event"`
		} `json:"cases"`
		Events []nostrface.NostrEvent `json:"events"`
	}
	if err := json.Unmarshal(trimmed, &wrapper); err == nil {
		if len(wrapper.Cases) > 0 {
			out := make([]nostrface.NostrEvent, len(wrapper.Cases))
			for i, c := range wrapper.Cases {
				out[i] = c.Event
			}
			return out, nil
		}
		if len(wrapper.Events) > 0 {
			return wrapper.Events, nil
		}
	}

	var single nostrface.NostrEvent
	if err := json.Unmarshal(trimmed, &single); err == nil && single.ID != "" {
		return []nostrface.NostrEvent{single}, nil
	}

	// Format 3: NDJSON stream of NostrEvent lines
	var out []nostrface.NostrEvent
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev nostrface.NostrEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}

func loadOrCreateAuthorityKey(path string) (*authorityKeyFile, []manifest.Signer, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		var ak authorityKeyFile
		if err := json.Unmarshal(raw, &ak); err != nil {
			return nil, nil, err
		}
		edPriv, err := hex.DecodeString(ak.EdPrivHex)
		if err != nil {
			return nil, nil, err
		}
		pqPriv, err := hex.DecodeString(ak.PQPrivHex)
		if err != nil {
			return nil, nil, err
		}
		return &ak, []manifest.Signer{
			{KeyID: ak.EdKeyID, Alg: crypto.SigEd25519, PrivKey: edPriv},
			{KeyID: ak.PQKeyID, Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
		}, nil
	}
	if !os.IsNotExist(err) {
		return nil, nil, err
	}

	edPub, edPriv, err := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	if err != nil {
		return nil, nil, err
	}
	pqPub, pqPriv, err := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	if err != nil {
		return nil, nil, err
	}
	coldPub, coldPriv, err := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	if err != nil {
		return nil, nil, err
	}
	coldB3, coldS3, err := crypto.ComputeRecoveryCommitments(coldPub)
	if err != nil {
		return nil, nil, err
	}

	ksJCS, err := keyset.SignGenesis(&keyset.Descriptor{
		Policy:    crypto.PolicyHybridRequired,
		CreatedAt: time.Now().Unix(),
		Keys: []keyset.KeyEntry{
			{KeyID: "auth-ed-0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(edPub)},
			{KeyID: "auth-pq-0", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event", "sign_location", "sign_checkpoint"}, PubKey: hex.EncodeToString(pqPub)},
		},
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  coldB3,
			SHA3256: coldS3,
		},
	},
		keyset.KeySigner{KeyID: "auth-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv},
		keyset.KeySigner{KeyID: "auth-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	)
	if err != nil {
		return nil, nil, err
	}
	desc, err := keyset.VerifyGenesis(ksJCS)
	if err != nil {
		return nil, nil, err
	}

	ak := &authorityKeyFile{
		AuthorityID: desc.PublisherID,
		KeysetSeq:   0,
		KeysetJCS:   string(ksJCS),
		EdKeyID:     "auth-ed-0",
		EdPrivHex:   hex.EncodeToString(edPriv),
		PQKeyID:     "auth-pq-0",
		PQPrivHex:   hex.EncodeToString(pqPriv),
		ColdPubHex:  hex.EncodeToString(coldPub),
		ColdPrivHex: hex.EncodeToString(coldPriv),
	}
	encoded, err := json.MarshalIndent(ak, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		return nil, nil, err
	}
	return ak, []manifest.Signer{
		{KeyID: ak.EdKeyID, Alg: crypto.SigEd25519, PrivKey: edPriv},
		{KeyID: ak.PQKeyID, Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	}, nil
}

func computeDeltaRecordsSincePrev(
	ctx context.Context,
	store *sqlite.Store,
	prevSeq uint32,
	allObjs []checkpoint.CatalogObject,
	allJCS [][]byte,
) ([][]byte, error) {
	// Replay checkpoints 0..prevSeq object IDs so incremental bundle contains new objects in topological order.
	baseFull, incs, _, err := store.LatestCheckpoints(ctx)
	if err != nil || baseFull == nil {
		return allJCS, err
	}
	seen := map[string]bool{}
	stage, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		return nil, err
	}
	defer stage.Close()

	rows := append([]sqlite.CheckpointRow{*baseFull}, incs...)
	for _, r := range rows {
		if r.Sequence > prevSeq {
			break
		}
		b, _, err := checkpoint.DecodeAndVerifyBundleV06(r.BundleCBOR, "", nil)
		if err != nil {
			return nil, err
		}
		for _, ks := range b.Keysets {
			id, _, err := stage.IngestVerifiedRecord(ctx, ks)
			if err == nil {
				seen[id] = true
			}
		}
		for _, rec := range b.Records {
			id, _, err := stage.IngestVerifiedRecord(ctx, rec)
			if err == nil {
				seen[id] = true
			}
		}
	}

	var delta [][]byte
	for i, obj := range allObjs {
		if !seen[obj.ObjectID] {
			delta = append(delta, allJCS[i])
		}
	}
	if len(delta) == 0 {
		return nil, fmt.Errorf("no new catalog objects added since checkpoint %d", prevSeq)
	}
	return delta, nil
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage:
  oap version
  oap keygen [--key publisher.key.json] [--policy hybrid_required|pq_only|classical_witness] [--db oap.sqlite] [--force]
  oap publish [--db oap.sqlite] [--key publisher.key.json] [--origin http://127.0.0.1:8420] [--item oap-item:archive:<slug>] [--title <str>] [--torrent-out <file.torrent>] <file-or-dir>
  oap serve [--db oap.sqlite] [--listen 127.0.0.1:8420] [--namespace oap-ns:local]
  oap fetch [--peer http://127.0.0.1:8420] [--db cache.sqlite] [-o <dest>] [--allow-http] <manifest_id | content_id | logical_item_id>
  oap sync [--db oap.sqlite] --peer <origin>
  oap verify [--db oap.sqlite]
  oap import nostrface [--db oap.sqlite] <events.json|events.ndjson>
  oap checkpoint create [--db oap.sqlite] [--key oap-authority.key.json] [--mode auto|full|incremental] [--out-dir oap-bundles]
  oap anchor --network regtest [--db oap.sqlite] [--chain oap-regtest-chain.json] [--seq N]
  oap recover --genesis <txid> [--network regtest] [--chain oap-regtest-chain.json] [--bundles oap-bundles] [--db oap-recovered.sqlite]
  oap blob <file> [blake3|sha256|sha3-256]
  oap tree <directory> [blake3|sha256|sha3-256]
  oap decode-opreturn <56..80-byte-hex>
  oap bridge-kind2003 <event.json>
  oap ingest [--db oap.sqlite] <record.json>`)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "oap: "+format+"\n", args...)
	os.Exit(1)
}
