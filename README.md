# `oap-go` — Open Archive Protocol Reference Go Implementation

**Module Path:** `openarchiveprotocol.org/oap`  
**Specification Target:** `oap.core@0.5` + Pluggable Profiles  
**License:** `MIT`

## Packages

### Core (`oap.core@0.5`)
- `core/jcs` — Strict integer-only RFC 8785 JSON Canonicalization Scheme (UTF-16 code unit key sorting, float & duplicate-key rejection, lone-surrogate rejection, and `"OAP-<TYPE>-v0.5\x00"` signing preimages).
- `core/cbor` — Lossless RFC 8949 Core Deterministic CBOR (`application/oap+cbor`) round-tripping identically back to JCS.
- `core/crypto` — Tier-1 hash agility (`blake3`, `sha256`, `sha3-256`), hybrid post-quantum & bridge signatures (`ed25519`, `ml-dsa-65` FIPS 204, `slh-dsa-sha2-128s` FIPS 205, BIP-340 `secp256k1-schnorr`), dual cold recovery commitments, and Strict No-Downgrade policy enforcement.
- `core/keyset` — Genesis `oap-pub:blake3:<hex>` derivation, policy signature verification (`hybrid_required`, `pq_only`, `classical_witness`, `classical_ephemeral`), and deterministic `classical_witness` synthesis.
- `core/filetree` — Single-pass directory walker aligned byte-for-byte with Canonical Packing Standard v1.1 (component-wise raw UTF-8 byte sorting, zero Unicode normalization, `.gitattributes` preserved, symlink root-containment, and odd-promoted binary Merkle tree builder).
- `core/manifest` — Immutable Content Manifests (`oap-manifest:blake3:<hex>`), Detached FileTrees (`oap-treeobj:blake3:<hex>`), sub-tree `slices` verification, `previews` safety validation, Location Announcements (`oap-loc:blake3:<hex>`), and Batch Witness Aggregation (`sig_mode: "batch_aggregated"` with standalone Merkle inclusion proofs).
- `core/lifecycle` — Order-independent causal & equivocation resolution engine (`publish`, `update`, `new_version`, `supersede`, `revoke`, `tombstone`, `rotate_keys`) with bounded quarantine buffering and cold `slh-dsa-sha2-128s` key recovery override.
- `core/checkpoint` — Dual-hash (`blake3` + `sha3-256`) Catalog Super-Root builder, `full` and `incremental` Deterministic CBOR snapshots, and Bitcoin recursive `Commitment Digest` ($D_N$) emission.

### Pluggable Profile Adapters
- `adapters/discovery/httpsync` — `oap.http-sync@0.5` stateless HTTP NDJSON topological delta-sync server & verifying follower client under `/.well-known/open-archive/v0.5/{node,sync,objects,checkpoints/latest}`.
- `adapters/distribution/btcanonical` — `oap.bt-canonical@1.1` single-pass Canonical Packing Standard v1.1 6-key hybrid BitTorrent v1+v2 builder (`btih`, `btmh`, BEP-52 16 KiB `btmh_pieces_root`, indexed `.pad/<n>-<len>`, and PirateFace piece-length ladder).
- `adapters/bridges/nostrface` — `oap.nostr@1.0` zero-download NIP-35 `kind:2003` -> OAP v0.5 bridge (NIP-01 event ID + BIP-340 Schnorr verification, NostrFace & OpenFace file tag parsing, and NIP-19 `npub` / `nsec` Bech32 encoding).
- `adapters/recovery/bitcoin` — `oap.bitcoin-opreturn@0.5` 56–80 byte `"OAP\x05"` `OP_RETURN` wire encoder/decoder, 8-byte `Namespace Tag`, recursive 32-byte `Commitment Digest` ($D_N$), and zero-fetch `vout[1]` UTXO baton continuity verifier.
- `adapters/indexing/sqlite` — Pure-Go SQLite (`modernc.org/sqlite`) topological verified object store, monotonic NDJSON delta-sync log, checkpoint store, and peer sync cursor tracker.
- `cmd/oap` — Reference `oap` CLI (`version`, `blob`, `tree`, `decode-opreturn`, `bridge-kind2003`, `ingest`, `serve`, `sync`).

## Build & Test

```bash
go test -v ./...
go build -o bin/oap ./cmd/oap
```
