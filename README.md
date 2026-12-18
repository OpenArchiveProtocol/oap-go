<img src="./.github/heading.svg" alt="Open Archive Protocol" width="100%">

# Go reference implementation

Build the OAP command-line tool to publish files and folders, serve and fetch cryptographically verified artifacts, inspect signed Nostr events, sync a catalog, and test checkpoint recovery locally.

[CLI](cmd/oap) · [Core](core) · [Adapters](adapters) · [Conformance tests](conformance_test.go) · [MIT license](LICENSE)

## Quick start

The module `openarchiveprotocol.org/oap` targets **v0.6-draft.3** with v0.5 signed records. Use Go 1.26.10 or later. For the conformance suite, place the spec checkout alongside this one at `../spec`.

```sh
go test -count=1 ./...
go build -o bin/oap ./cmd/oap
./bin/oap version
```

### Publish, serve, and fetch a folder in 3 commands

`oap publish` generates a `0600` hybrid post-quantum signing key (`publisher.key.json` with a pre-committed cold `slh-dsa-sha2-128s` recovery key) if absent, hashes a file (`oap:blob:...`) or directory (`oap:tree:...`), signs and ingests the topological catalog records (`keyset` -> optional detached `tree` -> `manifest` -> `publish` or chained `new_version` `event` -> `location`), optionally emits a Canonical Packing v1.1 hybrid `.torrent` (`--torrent-out`), and registers the local bytes for range-resumable serving on `oap serve`.

```sh
# 1. Publish a folder (or single file) into catalog.sqlite
./bin/oap publish ./core --db catalog.sqlite --item oap-item:archive:oap-core

# 2. Serve catalog delta-sync (/.well-known/open-archive/v0.6/*) + /files/<content_id>
./bin/oap serve --db catalog.sqlite --listen 127.0.0.1:8420

# 3. In another terminal (or machine), fetch and verify every file + Merkle root
./bin/oap fetch --peer http://127.0.0.1:8420 -o ./restored-core oap-item:archive:oap-core
```

To generate a publisher keyfile explicitly ahead of time (choosing `hybrid_required`, `pq_only`, or `classical_witness`) or compute standalone content IDs:

```sh
./bin/oap keygen --key publisher.key.json --policy hybrid_required
./bin/oap blob README.md sha256
./bin/oap tree ./core
```

To exercise all four anchor modes, key rotation and recovery after a simulated reorganization, run the [recovery test](adapters/recovery/engine/engine_test.go).

```sh
go test -v ./adapters/recovery/engine -run TestAutonomousCatalogRecovery
```

## Packages

### Core (`oap.core@0.5` / `v0.6`)
- `core/jcs` — Strict integer-only RFC 8785 JSON Canonicalization Scheme (UTF-16 code unit key sorting, float & duplicate-key rejection, lone-surrogate rejection, and `"OAP-<TYPE>-v0.5\x00"` signing preimages).
- `core/cbor` — Lossless RFC 8949 Core Deterministic CBOR (`application/oap+cbor`) round-tripping identically back to JCS.
- `core/crypto` — Tier-1 hash agility (`blake3`, `sha256`, `sha3-256`), hybrid post-quantum & bridge signatures (`ed25519`, `ml-dsa-65` FIPS 204, `slh-dsa-sha2-128s` FIPS 205, BIP-340 `secp256k1-schnorr`), dual cold recovery commitments, and Strict No-Downgrade policy enforcement.
- `core/keyset` — Genesis `oap-pub:blake3:<hex>` derivation, policy signature verification (`hybrid_required`, `pq_only`, `classical_witness`, `classical_ephemeral`), routine and cold `slh-dsa-sha2-128s` key rotation (`VerifyRotation`), `Mode 0x04` keyset commitment digests, and deterministic `classical_witness` synthesis.
- `core/filetree` — Single-pass directory walker aligned byte-for-byte with Canonical Packing Standard v1.1 (component-wise raw UTF-8 byte sorting, zero Unicode normalization, `.gitattributes` preserved, symlink root-containment, and odd-promoted binary Merkle tree builder).
- `core/manifest` — Immutable Content Manifests (`oap-manifest:blake3:<hex>`), Detached FileTrees (`oap-treeobj:blake3:<hex>`), sub-tree `slices` verification, `previews` safety validation, Location Announcements (`oap-loc:blake3:<hex>`), Batch Witness Aggregation (`sig_mode: "batch_aggregated"`), and trustless Nostr NIP-01 bridge manifests (`sig_mode: "bridged_nostr_nip01"`).
- `core/lifecycle` — Order-independent causal & equivocation resolution engine (`publish`, `update`, `new_version`, `supersede`, `revoke`, `tombstone`, `rotate_keys`) with bounded quarantine buffering and cold `slh-dsa-sha2-128s` key recovery override.
- `core/checkpoint` — Dual-hash (`blake3` + `sha3-256`) & selector-agile Catalog Super-Roots, self-contained `v0.6` uncompressed `checkpoint.oap.cbor` bundles (`header`, contiguous `keysets`, topological `records`, and intervening `Mode 0x03`/`0x04` `transitions`), single-file `oap-checkpoint` hybrid torrent `BTIH` packing, and 160-byte recursive Bitcoin `Commitment Digest` ($D_N$) emission.

### Pluggable Profile Adapters
- `adapters/recovery/bitcoin` — `oap.bitcoin-opreturn@0.6` & `@0.5` 56–80 byte `"OAP\x06"` / `"OAP\x05"` `OP_RETURN` wire encoder/decoder (`"BTIH"` + 20-byte infohash locator on modes `0x01`/`0x02`, 56-byte envelopes on modes `0x03`/`0x04`), 4-mode commitment digests, and `(Network, GenesisTxID)` UTXO baton lineage tracker (`RegtestChain`, spoof segregation, and chain reorganization rollback).
- `adapters/recovery/engine` — Autonomous catalog recovery engine (`engine.Recover`) tracing regtest/on-chain baton lineages from a trusted genesis `txid`, fetching `checkpoint.oap.cbor` across BitTorrent, IPFS CARv1, and HTTPS mirrors (discarding corrupt mirrors via 20-byte `BTIH` checks), replaying all four anchor modes inside an isolated staging SQLite database, and committing only after final BLAKE3 and SHA3-256 Super-Roots match.
- `adapters/distribution/btcanonical` — `oap.bt-canonical@1.1` single-pass Canonical Packing Standard v1.1 6-key hybrid BitTorrent v1+v2 builder (`btih`, `btmh`, BEP-52 16 KiB `btmh_pieces_root`, indexed `.pad/<n>-<len>`, unified exact `uint64` piece-length ladder, and `PackCheckpointCBOR`).
- `adapters/distribution/httpsdist` — `oap.https@1.0` HTTPS mirror validation, SSRF/downgrade redirect protection, `Accept-Encoding: identity` enforcement, and RFC 9110 strong-ETag `If-Range` resumable downloads (`206` / `200` / `416`).
- `adapters/distribution/ipfsdist` — `oap.ipfs@1.0` canonical lowercase base32 CIDv1 (`0x55` raw / `0x70` dag-pb, SHA2-256), lossless CIDv0 -> CIDv1 conversion, pin expiration enforcement, and single-root CARv1 checkpoint archives (`raw` `<= 256 KiB` or `unixfs-v1-2025` chunked DAG-PB, forbidding `dag-cbor` `0x71`).
- `adapters/discovery/httpsync` — `oap.http-sync@0.6` & `@0.5` capability negotiation (`/.well-known/open-archive/v0.6/node` with safe `404`/`410`-only fallback to `v0.5`), scoped `(origin, namespace, version, types)` cursors, NDJSON delta-sync, optional bounded RFC 8878 `Content-Encoding: zstd` checkpoint transfer, and `/files/<content_id>` range-resumable (`ETag` + `206 Partial Content`) local artifact serving.
- `adapters/workflow` — End-to-end publisher key generation (`GenerateKeyFile`, `LoadOrCreateKeyFile`), topological file/directory publication (`Publish` with automatic `new_version` chaining, detached-tree thresholding, and optional Canonical Packing v1.1 `.torrent` output), and cryptographically verified remote/offline retrieval (`Fetch`).
- `adapters/bridges/nostrface` — `oap.nostrface@0.1` & `oap.nostr@1.0` zero-download NIP-35 `kind:2003` migration adapter (`MigrateEvents` classifying legacy events into `imported`, `unresolved_hashes`, and `quarantined` while embedding verbatim BIP-340-signed NIP-01 events for independent offline verification).
- `adapters/indexing/sqlite` — Pure-Go SQLite (`modernc.org/sqlite`) topological verified object store, monotonic NDJSON delta-sync log, keyset rotation verifier, checkpoint store, local artifact root registry, and full cryptographic catalog auditor (`ReverifyAll`).
- `cmd/oap` — Reference `oap` CLI (`keygen`, `publish`, `serve`, `fetch`, `sync`, `verify`, `import nostrface`, `checkpoint create`, `anchor`, `recover`, `version`, `blob`, `tree`, `decode-opreturn`, `bridge-kind2003`, `ingest`).

## Local recovery walkthrough

The CLI uses a JSON ledger for regtest and local bundles. Run in a fresh workspace. Replace `<txid>` with the genesis transaction ID printed by the anchor command.

```bash
go test -count=1 ./...
go build -o bin/oap ./cmd/oap

./bin/oap import nostrface ../spec/vectors/v0.5/05-nostr-kind2003-bridge/vectors.json
./bin/oap checkpoint create
./bin/oap anchor --network regtest
./bin/oap recover --genesis <txid> --db oap-recovered.sqlite
./bin/oap verify --db oap-recovered.sqlite
```
