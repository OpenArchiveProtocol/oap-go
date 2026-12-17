# `oap-go` — Open Archive Protocol Reference Go Implementation

**Module Path:** `openarchiveprotocol.org/oap`  
**Specification Target:** `oap.core@0.5` + Pluggable Profiles  
**License:** `MIT`

## Phase 1 Packages

- `core/jcs` — Strict integer-only RFC 8785 JSON Canonicalization Scheme (UTF-16 code unit key sorting, float & duplicate-key rejection, lone-surrogate rejection, and `"OAP-<TYPE>-v0.5\x00"` signing preimages).
- `core/cbor` — Lossless RFC 8949 Core Deterministic CBOR (`application/oap+cbor`) round-tripping identically back to JCS.
- `core/crypto` — Tier-1 hash agility (`blake3`, `sha256`, `sha3-256`), hybrid post-quantum & bridge signatures (`ed25519`, `ml-dsa-65` FIPS 204, `slh-dsa-sha2-128s` FIPS 205, BIP-340 `secp256k1-schnorr`), dual cold recovery commitments, and Strict No-Downgrade policy enforcement.
- `core/filetree` — Single-pass directory walker aligned byte-for-byte with Canonical Packing Standard v1.1 (component-wise raw UTF-8 byte sorting, zero Unicode normalization, `.gitattributes` preserved, symlink root-containment, and odd-promoted binary Merkle tree builder).
- `adapters/recovery/bitcoin` — 56–80 byte `"OAP\x05"` `OP_RETURN` wire encoder/decoder, 8-byte `Namespace Tag`, recursive 32-byte `Commitment Digest` ($D_N$), and zero-fetch `vout[1]` UTXO baton continuity verifier (`oap.bitcoin-opreturn@0.5`).
- `adapters/indexing/sqlite` — Pure-Go SQLite (`modernc.org/sqlite`) object store, monotonic NDJSON delta-sync log, and UTXO baton tip store.
- `cmd/oap` — Reference `oap` CLI (`version`, `blob`, `tree`, `decode-opreturn`).

## Build & Test

```bash
go test -v ./...
go build -o bin/oap ./cmd/oap
```
