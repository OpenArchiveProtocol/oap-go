// Command oap is the reference CLI for Open Archive Protocol (v0.5).
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"openarchiveprotocol.org/oap/adapters/bridges/nostrface"
	"openarchiveprotocol.org/oap/adapters/discovery/httpsync"
	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
)

const version = "0.5.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("oap %s (oap.core@0.5)\n", version)

	case "blob":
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

	case "tree":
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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"content_id": res.ContentID,
			"hash_alg":   res.HashAlg,
			"total_size": res.TotalSize,
			"file_count": res.FileCount,
			"entries":    res.Entries,
		})

	case "decode-opreturn":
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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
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
			"slug_hint":         anchor.SlugHint,
		})

	case "bridge-kind2003":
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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"publisher_id":        res.PublisherID,
			"logical_item_id":     res.LogicalItemID,
			"title":               res.Title,
			"canonical_root_name": res.CanonicalRootName,
			"btih":                res.InfoHashV1,
			"btmh":                res.InfoHashV2,
			"oap_content_id":      contentID,
			"missing_file_hashes": res.MissingFileHashes,
		})

	case "ingest":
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

	case "serve":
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
			Profiles:         []string{"oap.core@0.5", "oap.http-sync@0.5"},
		}, store)
		srv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		fmt.Fprintf(os.Stderr, "oap http-sync listening on %s (%s)\n", *listenAddr, httpsync.WellKnownPrefix)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fatalf("serve: %v", err)
		}

	case "sync":
		fs := flag.NewFlagSet("sync", flag.ExitOnError)
		dbPath := fs.String("db", "oap.sqlite", "Local follower SQLite database path")
		peerURL := fs.String("peer", "", "Remote peer origin (hosting /.well-known/open-archive/v0.5/)")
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

		client := &httpsync.Client{BatchLimit: 500}
		count, cur, err := client.SyncAll(ctx, *peerURL, store)
		if err != nil {
			fatalf("sync failed: %v", err)
		}
		fmt.Printf("synced %d verified records (latest peer cursor: %d)\n", count, cur)

	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: oap <version | blob | tree | decode-opreturn | bridge-kind2003 | ingest | serve | sync> [args...]")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "oap: "+format+"\n", args...)
	os.Exit(1)
}
