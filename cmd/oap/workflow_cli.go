package main

import (
	"context"
	"flag"
	"os"
	"strings"
	"time"

	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/workflow"
	"openarchiveprotocol.org/oap/core/crypto"
)

func cmdKeygen() {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	keyPath := fs.String("key", workflow.DefaultKeyPath, "Publisher signing keyfile output path (0600)")
	policyFlag := fs.String("policy", string(crypto.PolicyHybridRequired), "Keyset signing policy: hybrid_required, pq_only, or classical_witness")
	dbPath := fs.String("db", "", "Optional SQLite catalog database path to ingest genesis keyset into")
	force := fs.Bool("force", false, "Overwrite existing keyfile if present")
	_ = fs.Parse(reorderFlagsBeforeArgs(os.Args[2:], map[string]bool{"force": true}))

	kf, _, err := workflow.GenerateKeyFile(crypto.Policy(strings.TrimSpace(*policyFlag)), time.Now())
	if err != nil {
		fatalf("keygen: %v", err)
	}
	if err := workflow.SaveKeyFile(*keyPath, kf, *force); err != nil {
		fatalf("save keyfile %s: %v", *keyPath, err)
	}

	out := map[string]any{
		"key_file":        *keyPath,
		"publisher_id":    kf.PublisherID,
		"policy":          kf.Policy,
		"keyset_sequence": kf.KeysetSeq,
	}

	if strings.TrimSpace(*dbPath) != "" {
		ctx := context.Background()
		store, err := sqlite.Open(ctx, *dbPath)
		if err != nil {
			fatalf("open sqlite %s: %v", *dbPath, err)
		}
		defer store.Close()
		if _, cur, err := store.IngestVerifiedRecord(ctx, []byte(kf.KeysetJCS)); err != nil {
			fatalf("ingest genesis keyset: %v", err)
		} else {
			out["ingested_db"] = *dbPath
			out["cursor"] = cur
		}
	}

	writeJSON(out)
}

func cmdPublish() {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	dbPath := fs.String("db", "oap.sqlite", "SQLite catalog database path")
	keyPath := fs.String("key", workflow.DefaultKeyPath, "Publisher signing keyfile (auto-created with hybrid_required if absent)")
	origin := fs.String("origin", workflow.DefaultOrigin, "Base HTTP origin served by `oap serve`")
	httpsURL := fs.String("https-url", "", "Optional explicit HTTPS mirror URL override (must end in '/' for directories)")
	itemID := fs.String("item", "", "Logical item ID (oap-item:<namespace>:<slug>; auto-derived if omitted)")
	title := fs.String("title", "", "Human-readable title (defaults to file or folder name)")
	summary := fs.String("summary", "", "Optional summary description")
	license := fs.String("license", "", "Optional SPDX license identifier")
	tagsRaw := fs.String("tags", "", "Optional comma-separated tags")
	hashAlg := fs.String("hash", string(crypto.HashBLAKE3), "Content hash algorithm: blake3, sha256, or sha3-256")
	detachedThresh := fs.Int("detached-threshold", workflow.DefaultDetachedThreshold, "Emit detached tree object when file count exceeds N (0 forces detached)")
	torrentOut := fs.String("torrent-out", "", "Optional output path for Canonical Packing v1.1 hybrid .torrent file")

	_ = fs.Parse(reorderFlagsBeforeArgs(os.Args[2:], nil))
	if fs.NArg() < 1 {
		fatalf("usage: oap publish [--db oap.sqlite] [--key publisher.key.json] [--origin http://127.0.0.1:8420] [--item oap-item:archive:<slug>] [--title <str>] [--torrent-out <file.torrent>] <file-or-dir>")
	}

	var tags []string
	if strings.TrimSpace(*tagsRaw) != "" {
		for _, part := range strings.Split(*tagsRaw, ",") {
			if t := strings.TrimSpace(part); t != "" {
				tags = append(tags, t)
			}
		}
	}

	ctx := context.Background()
	store, err := sqlite.Open(ctx, *dbPath)
	if err != nil {
		fatalf("open sqlite %s: %v", *dbPath, err)
	}
	defer store.Close()

	res, err := workflow.Publish(ctx, store, workflow.PublishOptions{
		SourcePath:           fs.Arg(0),
		KeyPath:              *keyPath,
		Origin:               *origin,
		HTTPSURL:             *httpsURL,
		LogicalItemID:        *itemID,
		Title:                *title,
		Summary:              *summary,
		License:              *license,
		Tags:                 tags,
		HashAlg:              crypto.HashAlg(strings.TrimSpace(*hashAlg)),
		DetachedThreshold:    *detachedThresh,
		DetachedThresholdSet: true,
		TorrentOut:           *torrentOut,
	})
	if err != nil {
		fatalf("publish: %v", err)
	}
	writeJSON(res)
}

func cmdFetch() {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	peerOrigin := fs.String("peer", "", "Remote OAP HTTP sync peer origin (defaults to http://127.0.0.1:8420 when --db is omitted)")
	dbPath := fs.String("db", "", "Optional local SQLite catalog database path (uses :memory: when omitted with --peer)")
	var outPath string
	fs.StringVar(&outPath, "o", "", "Output file or directory path")
	fs.StringVar(&outPath, "out", "", "Output file or directory path")
	allowHTTP := fs.Bool("allow-http", false, "Allow plain HTTP downloads from non-loopback mirrors")

	_ = fs.Parse(reorderFlagsBeforeArgs(os.Args[2:], map[string]bool{"allow-http": true}))
	if fs.NArg() < 1 {
		fatalf("usage: oap fetch [--peer http://127.0.0.1:8420] [--db cache.sqlite] [-o <dest>] [--allow-http] <manifest_id | content_id | logical_item_id>")
	}

	peer := strings.TrimSpace(*peerOrigin)
	db := strings.TrimSpace(*dbPath)
	if peer == "" && db == "" {
		peer = workflow.DefaultOrigin
	}

	ctx := context.Background()
	res, err := workflow.Fetch(ctx, workflow.FetchOptions{
		Target:            fs.Arg(0),
		PeerOrigin:        peer,
		DBPath:            db,
		OutputPath:        outPath,
		AllowInsecureHTTP: *allowHTTP,
	})
	if err != nil {
		fatalf("fetch: %v", err)
	}
	writeJSON(res)
}

// reorderFlagsBeforeArgs allows flags and positional arguments in any order
// (e.g. `oap publish ./folder --title "Demo"` as well as `oap publish --title "Demo" ./folder`).
func reorderFlagsBeforeArgs(args []string, boolFlags map[string]bool) []string {
	var flagsPart []string
	var posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagsPart = append(flagsPart, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			if boolFlags != nil && boolFlags[name] {
				continue
			}
			if i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, a)
	}
	return append(flagsPart, posPart...)
}
