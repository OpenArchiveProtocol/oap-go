// Package engine implements the OAP v0.6 autonomous catalog recovery engine:
// tracing verified Bitcoin OP_RETURN ("OAP\x06") UTXO baton lineages from a
// trusted genesis transaction, fetching uncompressed checkpoint.oap.cbor
// bundles across BitTorrent, IPFS CARv1, and HTTPS mirrors (discarding corrupt
// mirrors via 20-byte BTIH verification), replaying all four anchor modes
// (0x01 full, 0x02 incremental, 0x03 batch, 0x04 key_lifecycle) inside an
// isolated staging SQLite store, and publishing to the destination catalog only
// after final BLAKE3 and SHA3-256 Catalog Super-Roots match.
package engine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"openarchiveprotocol.org/oap/adapters/distribution/btcanonical"
	"openarchiveprotocol.org/oap/adapters/distribution/httpsdist"
	"openarchiveprotocol.org/oap/adapters/distribution/ipfsdist"
	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/checkpoint"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
)

const DefaultMaxIncrementalSpan = 11

var (
	ErrNoFullCheckpoint          = errors.New("oap/recovery: no Mode 0x01 full checkpoint found on verified baton lineage")
	ErrMissingCheckpointBundle   = errors.New("oap/recovery: required checkpoint.oap.cbor unavailable across all mirrors")
	ErrIncrementalWindowExceeded = errors.New("oap/recovery: incremental checkpoint span exceeds maximum (11) without a full snapshot")
	ErrUnprovenTrailingAnchor    = errors.New("oap/recovery: trailing Mode 0x03/0x04 anchor lacks a subsequent checkpoint transition proof")
	ErrCommitmentMismatch        = errors.New("oap/recovery: recomputed 32-byte Commitment Digest does not match on-chain OP_RETURN")
	ErrTransitionMismatch        = errors.New("oap/recovery: checkpoint transitions array does not match intervening on-chain baton steps")
	ErrProtocolVersion           = errors.New("oap/recovery: expected OAP\\x06 anchor on recovery lineage")
)

// BundleMirror retrieves raw uncompressed checkpoint.oap.cbor bytes for a
// checkpoint anchor identified by its sequence and 40-char lowercase hex BTIH.
type BundleMirror interface {
	Name() string
	FetchCheckpointCBOR(ctx context.Context, sequence uint32, btihHex string) ([]byte, error)
}

// MemoryMirror is an in-process BundleMirror useful for testing multi-mirror
// fallback and corrupt-mirror rejection.
type MemoryMirror struct {
	Label     string
	ByBTIH    map[string][]byte
	BySeq     map[uint32][]byte
}

func (m *MemoryMirror) Name() string {
	if m.Label != "" {
		return m.Label
	}
	return "memory"
}

func (m *MemoryMirror) FetchCheckpointCBOR(_ context.Context, sequence uint32, btihHex string) ([]byte, error) {
	if m.ByBTIH != nil {
		if raw, ok := m.ByBTIH[strings.ToLower(btihHex)]; ok {
			return append([]byte(nil), raw...), nil
		}
	}
	if m.BySeq != nil {
		if raw, ok := m.BySeq[sequence]; ok {
			return append([]byte(nil), raw...), nil
		}
	}
	return nil, os.ErrNotExist
}

// BitTorrentDirMirror loads swarm-retrieved single-file oap-checkpoint payloads
// from a local directory (supporting <dir>/<btih>/oap-checkpoint/checkpoint.oap.cbor,
// <dir>/<btih>/checkpoint.oap.cbor, or <dir>/<btih>.oap.cbor).
type BitTorrentDirMirror struct {
	Dir string
}

func (m *BitTorrentDirMirror) Name() string { return "bittorrent:" + m.Dir }

func (m *BitTorrentDirMirror) FetchCheckpointCBOR(_ context.Context, sequence uint32, btihHex string) ([]byte, error) {
	btih := strings.ToLower(btihHex)
	candidates := []string{
		filepath.Join(m.Dir, btih, "oap-checkpoint", "checkpoint.oap.cbor"),
		filepath.Join(m.Dir, btih, "checkpoint.oap.cbor"),
		filepath.Join(m.Dir, btih+".oap.cbor"),
		filepath.Join(m.Dir, fmt.Sprintf("checkpoint-%d-%s.oap.cbor", sequence, btih)),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err == nil {
			return raw, nil
		}
	}
	return nil, os.ErrNotExist
}

// IPFSCARMirror reconstructs uncompressed checkpoint.oap.cbor bundles from
// single-root CARv1 archives (<dir>/<btih>.car alongside <dir>/<btih>.cid, or
// an explicit BTIH->(CARBytes, RootCID) map).
type IPFSCARMirror struct {
	Dir          string
	MaxBytes     int
	InMemoryCARs map[string]CAREntry // keyed by lowercase 40-hex btih
}

// CAREntry pairs raw CARv1 bytes with their expected canonical lowercase CIDv1 root.
type CAREntry struct {
	RootCID  string
	CARBytes []byte
}

func (m *IPFSCARMirror) Name() string {
	if m.Dir != "" {
		return "ipfs-car:" + m.Dir
	}
	return "ipfs-car:memory"
}

func (m *IPFSCARMirror) FetchCheckpointCBOR(_ context.Context, _ uint32, btihHex string) ([]byte, error) {
	btih := strings.ToLower(btihHex)
	if m.InMemoryCARs != nil {
		if ent, ok := m.InMemoryCARs[btih]; ok {
			return ipfsdist.DecodeCheckpointCARv1(ent.CARBytes, ent.RootCID, m.MaxBytes)
		}
	}
	if m.Dir == "" {
		return nil, os.ErrNotExist
	}
	carBytes, err := os.ReadFile(filepath.Join(m.Dir, btih+".car"))
	if err != nil {
		return nil, err
	}
	cidRaw, err := os.ReadFile(filepath.Join(m.Dir, btih+".cid"))
	if err != nil {
		return nil, err
	}
	rootCID := strings.TrimSpace(string(cidRaw))
	return ipfsdist.DecodeCheckpointCARv1(carBytes, rootCID, m.MaxBytes)
}

// HTTPSBundleMirror downloads uncompressed <BaseURL>/<btih>.oap.cbor bundles
// under oap.https@1.0 transport rules (Accept-Encoding: identity).
type HTTPSBundleMirror struct {
	BaseURL string // Must end with "/"
	Client  *httpsdist.Client
}

func (m *HTTPSBundleMirror) Name() string { return "https:" + m.BaseURL }

func (m *HTTPSBundleMirror) FetchCheckpointCBOR(ctx context.Context, _ uint32, btihHex string) ([]byte, error) {
	c := m.Client
	if c == nil {
		c = &httpsdist.Client{}
	}
	u, err := httpsdist.ResolveTreeFileURL(m.BaseURL, strings.ToLower(btihHex)+".oap.cbor", c.AllowInsecureHTTP, c.AllowLocalNetwork)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.FetchRawBytesWithLimit(ctx, u, nil)
	return raw, err
}

// Config parameterizes an autonomous OAP v0.6 catalog recovery run.
type Config struct {
	Network                  string
	GenesisTxID              string
	ExpectedAuthorityID      string // Optional; pinned from verified Genesis if empty
	Chain                    *bitcoin.RegtestChain
	Mirrors                  []BundleMirror
	MaxIncrementalSpan       int  // Defaults to 11 when <= 0
	AllowVerifiedBatonResets bool // Accept BatonResetClaim only if signed by unbroken authority keyset lineage
	MinResetConfirmations    int  // Confirmation finality required for baton_reset (defaults to 6 on non-regtest, 1 on regtest when <= 0)
}

// Report summarizes a completed autonomous catalog recovery run.
type Report struct {
	Network                string   `json:"network"`
	GenesisTxID            string   `json:"genesis_txid"`
	TipTxID                string   `json:"tip_txid"`
	TipSequence            uint32   `json:"tip_sequence"`
	AuthorityID            string   `json:"authority_id"`
	AuthorityKeysetSeq     uint64   `json:"authority_keyset_sequence"`
	CatalogNamespace       string   `json:"catalog_namespace"`
	RecoveredObjectCount   int      `json:"recovered_object_count"`
	AppliedCheckpoints     []uint32 `json:"applied_checkpoints"`
	AppliedTransitions     []uint32 `json:"applied_transitions"`
	CatalogSuperRootBLAKE3 string   `json:"catalog_super_root_blake3"`
	CatalogSuperRootSHA3   string   `json:"catalog_super_root_sha3_256"`
	DiscardedMirrors       []string `json:"discarded_mirrors,omitempty"`
	RejectedSpoofs         []string `json:"rejected_spoofs,omitempty"`
}

// Recover reconstructs and cryptographically verifies the complete OAP catalog
// state anchored by cfg.GenesisTxID on cfg.Chain, staging everything in memory
// first and writing to destStore only after final Super-Root verification succeeds.
func Recover(ctx context.Context, cfg Config, destStore *sqlite.Store) (*Report, error) {
	if cfg.Chain == nil {
		return nil, errors.New("oap/recovery: nil chain")
	}
	if cfg.GenesisTxID == "" {
		return nil, errors.New("oap/recovery: empty GenesisTxID")
	}
	maxInc := cfg.MaxIncrementalSpan
	if maxInc <= 0 {
		maxInc = DefaultMaxIncrementalSpan
	}

	var discardedMirrors []string
	fetchVerifiedBTIH := func(seq uint32, btihHex string) ([]byte, error) {
		want := strings.ToLower(btihHex)
		for _, m := range cfg.Mirrors {
			raw, err := m.FetchCheckpointCBOR(ctx, seq, want)
			if err != nil {
				continue
			}
			pack, perr := btcanonical.PackCheckpointCBOR(raw)
			if perr != nil || pack.InfoHashV1 != want {
				gotHash := "pack_error"
				if perr == nil {
					gotHash = pack.InfoHashV1
				}
				discardedMirrors = append(discardedMirrors, fmt.Sprintf("%s(seq=%d,got=%s,want=%s)", m.Name(), seq, gotHash, want))
				continue
			}
			return raw, nil
		}
		return nil, fmt.Errorf("%w: seq=%d btih=%s", ErrMissingCheckpointBundle, seq, want)
	}

	approvedResets := map[string]bool{}
	lineage, err := cfg.Chain.TraceLineage(cfg.GenesisTxID, nil)
	if err != nil {
		return nil, err
	}

	// Pin authority identity from Genesis Seq 0 whenever Seq 0 bundle is reachable
	// or ExpectedAuthorityID is supplied, and optionally evaluate BatonResetClaims.
	authorityID := cfg.ExpectedAuthorityID
	knownKeysets := map[uint64][]byte{}

	if len(lineage.Steps) == 0 {
		return nil, bitcoin.ErrGenesisNotFound
	}
	if lineage.Steps[0].Anchor.Version != bitcoin.ProtocolVer06 {
		return nil, ErrProtocolVersion
	}

	minResetConfs := cfg.MinResetConfirmations
	if minResetConfs <= 0 {
		netName := strings.ToLower(strings.TrimSpace(cfg.Chain.Network))
		if netName == "" || netName == "regtest" {
			minResetConfs = 1
		} else {
			minResetConfs = bitcoin.DefaultResetFinalityConfirmations
		}
	}
	chainTipHeight := 0
	if len(cfg.Chain.Blocks) > 0 {
		chainTipHeight = cfg.Chain.Blocks[len(cfg.Chain.Blocks)-1].Height
	}

	if cfg.AllowVerifiedBatonResets && len(lineage.ResetClaims) > 0 {
		// Seed genesis keyset lineage from Seq 0 so reset claims must prove unbroken authority continuity.
		genRaw, gerr := fetchVerifiedBTIH(0, lineage.Steps[0].Anchor.BTIHLocatorHex())
		if gerr == nil {
			genBundle, ksMap, verr := checkpoint.DecodeAndVerifyBundleV06(genRaw, authorityID, nil)
			if verr == nil {
				authorityID = genBundle.Header.AuthorityID
				knownKeysets = ksMap
				for {
					curTipStep := lineage.Steps[len(lineage.Steps)-1]
					curTipSeq := curTipStep.Anchor.Sequence
					type evaluatedClaim struct {
						cand   bitcoin.BatonResetCandidate
						nextKS map[uint64][]byte
					}
					var evaluated []evaluatedClaim
					byTxID := map[string]map[uint64][]byte{}

					for _, claim := range lineage.ResetClaims {
						if approvedResets[claim.TxID] || claim.Anchor.Sequence != curTipSeq+1 || !claim.Anchor.HasBTIHLocator {
							continue
						}
						confs := chainTipHeight - claim.BlockHeight + 1
						if confs < minResetConfs {
							continue
						}
						claimRaw, cerr := fetchVerifiedBTIH(claim.Anchor.Sequence, claim.Anchor.BTIHLocatorHex())
						if cerr != nil {
							continue
						}
						claimBundle, nextKS, verr := checkpoint.DecodeAndVerifyBundleV06(claimRaw, authorityID, knownKeysets)
						if verr != nil {
							continue
						}
						if claimBundle.Header.Sequence != claim.Anchor.Sequence ||
							claimBundle.Header.NamespaceTagHex != claim.Anchor.NamespaceHex() {
							continue
						}
						usedCold := false
						for seqKey, ksRaw := range nextKS {
							if seqKey == 0 {
								continue
							}
							if _, already := knownKeysets[seqKey]; already {
								continue
							}
							if prevRaw, ok := nextKS[seqKey-1]; ok && keyset.IsColdRecoveryRotation(prevRaw, ksRaw) {
								usedCold = true
								break
							}
						}
						cand := bitcoin.BatonResetCandidate{
							TxID:            claim.TxID,
							BlockHeight:     claim.BlockHeight,
							TxIndex:         claim.TxIndex,
							Confirmations:   confs,
							AuthorityValid:  true,
							CommitmentValid: strings.EqualFold(claimBundle.Header.CommitmentDigestBLAKE3, claim.Anchor.CommitmentDigestHex()),
							ColdRecovery:    usedCold,
						}
						evaluated = append(evaluated, evaluatedClaim{cand: cand, nextKS: nextKS})
						byTxID[claim.TxID] = nextKS
					}

					cands := make([]bitcoin.BatonResetCandidate, len(evaluated))
					for i, ev := range evaluated {
						cands[i] = ev.cand
					}
					winnerTxID, ok := bitcoin.SelectWinningBatonReset(cands, minResetConfs)
					if !ok {
						break
					}
					approvedResets[winnerTxID] = true
					knownKeysets = byTxID[winnerTxID]
					lineage, err = cfg.Chain.TraceLineage(cfg.GenesisTxID, approvedResets)
					if err != nil {
						return nil, err
					}
				}
			}
		}
	}

	for _, st := range lineage.Steps {
		if st.Anchor.Version != bitcoin.ProtocolVer06 {
			return nil, fmt.Errorf("%w: tx %s has version 0x%02x", ErrProtocolVersion, st.TxID, st.Anchor.Version)
		}
	}

	// Locate the latest Mode 0x01 Full Checkpoint on the verified baton line.
	baseIdx := -1
	for i := len(lineage.Steps) - 1; i >= 0; i-- {
		if lineage.Steps[i].Anchor.Mode == bitcoin.ModeFullCheckpoint {
			baseIdx = i
			break
		}
	}
	if baseIdx < 0 {
		return nil, ErrNoFullCheckpoint
	}

	// Trailing anchor MUST end at a checkpoint (Mode 0x01 or 0x02) so all
	// intervening Mode 0x03/0x04 steps have signed transition proofs.
	lastMode := lineage.Steps[len(lineage.Steps)-1].Anchor.Mode
	if lastMode != bitcoin.ModeFullCheckpoint && lastMode != bitcoin.ModeIncrementalCheckpoint {
		return nil, fmt.Errorf("%w: tip seq %d mode %s",
			ErrUnprovenTrailingAnchor,
			lineage.Steps[len(lineage.Steps)-1].Anchor.Sequence,
			lastMode.String())
	}

	incCount := 0
	for i := baseIdx + 1; i < len(lineage.Steps); i++ {
		if lineage.Steps[i].Anchor.Mode == bitcoin.ModeIncrementalCheckpoint {
			incCount++
		}
	}
	if incCount > maxInc {
		return nil, fmt.Errorf("%w: %d incrementals > %d", ErrIncrementalWindowExceeded, incCount, maxInc)
	}

	// Stage everything in an isolated in-memory SQLite catalog first.
	staging, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		return nil, err
	}
	defer staging.Close()

	var prevD [32]byte
	var prevTxBytes [32]byte
	if baseIdx > 0 {
		prevStep := lineage.Steps[baseIdx-1]
		prevD = prevStep.Anchor.CommitmentDigest
		prevTxBytes, err = crypto.ParseLowerHex32(prevStep.TxID)
		if err != nil {
			return nil, err
		}
	}

	replayKS := map[uint64][]byte{}
	// If baseIdx > 0 and ExpectedAuthorityID wasn't provided, pin authorityID from Genesis Seq 0 if available.
	if baseIdx > 0 && authorityID == "" && lineage.Steps[0].Anchor.Mode == bitcoin.ModeFullCheckpoint {
		if genRaw, gerr := fetchVerifiedBTIH(0, lineage.Steps[0].Anchor.BTIHLocatorHex()); gerr == nil {
			if gb, ks0, verr := checkpoint.DecodeAndVerifyBundleV06(genRaw, "", nil); verr == nil {
				authorityID = gb.Header.AuthorityID
				replayKS = ks0
			}
		}
	}

	var stagedCheckpoints []sqlite.CheckpointRow
	var appliedChkSeqs []uint32
	var appliedTrSeqs []uint32
	var catalogNS string
	var latestKeysetSeq uint64

	idx := baseIdx
	for idx < len(lineage.Steps) {
		// Group any intervening Mode 0x03 / 0x04 steps [idx .. chkIdx-1] leading into checkpoint chkIdx.
		chkIdx := idx
		for chkIdx < len(lineage.Steps) &&
			lineage.Steps[chkIdx].Anchor.Mode != bitcoin.ModeFullCheckpoint &&
			lineage.Steps[chkIdx].Anchor.Mode != bitcoin.ModeIncrementalCheckpoint {
			chkIdx++
		}
		if chkIdx >= len(lineage.Steps) {
			return nil, ErrUnprovenTrailingAnchor
		}

		interveningSteps := lineage.Steps[idx:chkIdx]
		chkStep := lineage.Steps[chkIdx]
		btihHex := chkStep.Anchor.BTIHLocatorHex()

		rawBundle, err := fetchVerifiedBTIH(chkStep.Anchor.Sequence, btihHex)
		if err != nil {
			return nil, err
		}

		bundle, updatedKS, err := checkpoint.DecodeAndVerifyBundleV06(rawBundle, authorityID, replayKS)
		if err != nil {
			return nil, fmt.Errorf("oap/recovery: seq %d bundle verification failed: %w", chkStep.Anchor.Sequence, err)
		}
		if authorityID == "" {
			authorityID = bundle.Header.AuthorityID
		}
		if catalogNS == "" {
			catalogNS = bundle.Header.CatalogNamespace
		} else if bundle.Header.CatalogNamespace != catalogNS {
			return nil, fmt.Errorf("oap/recovery: catalog_namespace changed from %q to %q", catalogNS, bundle.Header.CatalogNamespace)
		}
		if bundle.Header.NamespaceTagHex != chkStep.Anchor.NamespaceHex() {
			return nil, fmt.Errorf("oap/recovery: header namespace_tag_hex %s != on-chain %s",
				bundle.Header.NamespaceTagHex, chkStep.Anchor.NamespaceHex())
		}
		if bundle.Header.Sequence != chkStep.Anchor.Sequence {
			return nil, fmt.Errorf("oap/recovery: header sequence %d != on-chain %d",
				bundle.Header.Sequence, chkStep.Anchor.Sequence)
		}

		// Verify 1-to-1 correspondence between intervening on-chain steps and bundle.Transitions.
		if len(bundle.Transitions) != len(interveningSteps) {
			return nil, fmt.Errorf("%w: seq %d bundle has %d transitions, chain has %d intervening steps",
				ErrTransitionMismatch, chkStep.Anchor.Sequence, len(bundle.Transitions), len(interveningSteps))
		}

		for tIdx, step := range interveningSteps {
			tr := bundle.Transitions[tIdx]
			if tr.Sequence != step.Anchor.Sequence || !strings.EqualFold(tr.TxID, step.TxID) {
				return nil, fmt.Errorf("%w: transition[%d] (seq=%d, tx=%s) != chain (seq=%d, tx=%s)",
					ErrTransitionMismatch, tIdx, tr.Sequence, tr.TxID, step.Anchor.Sequence, step.TxID)
			}

			switch step.Anchor.Mode {
			case bitcoin.ModePayloadBatch:
				if tr.Mode != "batch" {
					return nil, fmt.Errorf("%w: expected batch transition at seq %d, got %q", ErrTransitionMismatch, tr.Sequence, tr.Mode)
				}
				recBytes := make([][]byte, len(tr.Records))
				for i, r := range tr.Records {
					canonR, err := jcs.Canonicalize(r)
					if err != nil {
						return nil, err
					}
					if _, _, err := staging.IngestVerifiedRecord(ctx, canonR); err != nil {
						return nil, fmt.Errorf("oap/recovery: batch seq %d record[%d]: %w", step.Anchor.Sequence, i, err)
					}
					recBytes[i] = canonR
				}
				objs, _, err := staging.ListAllCatalogObjects(ctx)
				if err != nil {
					return nil, err
				}
				rN, err := checkpoint.ComputeSuperRootForAlg(step.Anchor.HashAlg, objs)
				if err != nil {
					return nil, err
				}
				bN, _, err := checkpoint.ComputeModePayloadDigest(step.Anchor.HashAlg, "batch", step.Anchor.Sequence, recBytes)
				if err != nil {
					return nil, err
				}
				dN, err := bitcoin.ComputeCommitmentDigest(step.Anchor.HashAlg, step.Anchor.NamespaceTag, step.Anchor.Sequence, prevD, prevTxBytes, rN, bN)
				if err != nil {
					return nil, err
				}
				if dN != step.Anchor.CommitmentDigest {
					return nil, fmt.Errorf("%w: Mode 0x03 batch seq %d got %x, want %x",
						ErrCommitmentMismatch, step.Anchor.Sequence, dN, step.Anchor.CommitmentDigest)
				}
				prevD = dN
				prevTxBytes, err = crypto.ParseLowerHex32(step.TxID)
				if err != nil {
					return nil, err
				}
				appliedTrSeqs = append(appliedTrSeqs, step.Anchor.Sequence)

			case bitcoin.ModeKeyLifecycle:
				if tr.Mode != "key_lifecycle" {
					return nil, fmt.Errorf("%w: expected key_lifecycle transition at seq %d, got %q", ErrTransitionMismatch, tr.Sequence, tr.Mode)
				}
				// Mode 0x04 keeps R_N = R_{N-1} BEFORE adding the rotated keyset to catalog state.
				objsBefore, _, err := staging.ListAllCatalogObjects(ctx)
				if err != nil {
					return nil, err
				}
				rN, err := checkpoint.ComputeSuperRootForAlg(step.Anchor.HashAlg, objsBefore)
				if err != nil {
					return nil, err
				}
				canonKS, err := jcs.Canonicalize(tr.Keyset)
				if err != nil {
					return nil, err
				}
				var rotDesc keyset.Descriptor
				if err := json.Unmarshal(canonKS, &rotDesc); err != nil {
					return nil, err
				}
				if rotDesc.PublisherID != authorityID {
					return nil, fmt.Errorf("%w: Mode 0x04 keyset publisher %s != authority %s",
						ErrTransitionMismatch, rotDesc.PublisherID, authorityID)
				}
				expectedBytes, ok := updatedKS[rotDesc.Sequence]
				if !ok || string(expectedBytes) != string(canonKS) {
					return nil, fmt.Errorf("%w: Mode 0x04 keyset seq %d does not match bundle authority keyset lineage",
						ErrTransitionMismatch, rotDesc.Sequence)
				}
				bN, err := keyset.ComputeKeysetAnchorDigest(step.Anchor.HashAlg, canonKS)
				if err != nil {
					return nil, err
				}
				dN, err := bitcoin.ComputeCommitmentDigest(step.Anchor.HashAlg, step.Anchor.NamespaceTag, step.Anchor.Sequence, prevD, prevTxBytes, rN, bN)
				if err != nil {
					return nil, err
				}
				if dN != step.Anchor.CommitmentDigest {
					return nil, fmt.Errorf("%w: Mode 0x04 key_lifecycle seq %d got %x, want %x",
						ErrCommitmentMismatch, step.Anchor.Sequence, dN, step.Anchor.CommitmentDigest)
				}
				// Ingest the verified rotated authority keyset into active catalog state after D_N check.
				if _, _, err := staging.IngestVerifiedRecord(ctx, canonKS); err != nil {
					return nil, fmt.Errorf("oap/recovery: ingest rotated authority keyset seq %d: %w", rotDesc.Sequence, err)
				}
				prevD = dN
				prevTxBytes, err = crypto.ParseLowerHex32(step.TxID)
				if err != nil {
					return nil, err
				}
				appliedTrSeqs = append(appliedTrSeqs, step.Anchor.Sequence)

			default:
				return nil, fmt.Errorf("oap/recovery: unexpected intervening mode %s", step.Anchor.Mode.String())
			}
		}

		// Ingest authority keysets up to bundle.Header.KeysetSequence (idempotent if already ingested via Mode 0x04).
		for _, ksRaw := range bundle.Keysets {
			if _, _, err := staging.IngestVerifiedRecord(ctx, ksRaw); err != nil {
				return nil, fmt.Errorf("oap/recovery: seq %d authority keyset ingest: %w", chkStep.Anchor.Sequence, err)
			}
		}

		// Ingest checkpoint records in topological order.
		recBytes := make([][]byte, len(bundle.Records))
		for i, r := range bundle.Records {
			canonR, err := jcs.Canonicalize(r)
			if err != nil {
				return nil, err
			}
			if _, _, err := staging.IngestVerifiedRecord(ctx, canonR); err != nil {
				return nil, fmt.Errorf("oap/recovery: seq %d record[%d] ingest: %w", chkStep.Anchor.Sequence, i, err)
			}
			recBytes[i] = canonR
		}

		// Recompute cumulative Catalog Super-Roots and verify against signed header + on-chain D_N.
		activeObjs, _, err := staging.ListAllCatalogObjects(ctx)
		if err != nil {
			return nil, err
		}
		b3Super, s3Super, err := checkpoint.ComputeSuperRoots(activeObjs)
		if err != nil {
			return nil, err
		}
		if hex.EncodeToString(b3Super[:]) != bundle.Header.CatalogSuperRootBLAKE3 ||
			hex.EncodeToString(s3Super[:]) != bundle.Header.CatalogSuperRootSHA3 {
			return nil, fmt.Errorf("oap/recovery: seq %d recomputed Super-Roots (%x / %x) != header (%s / %s)",
				chkStep.Anchor.Sequence,
				b3Super, s3Super,
				bundle.Header.CatalogSuperRootBLAKE3, bundle.Header.CatalogSuperRootSHA3)
		}

		rN := b3Super
		if chkStep.Anchor.HashAlg != crypto.HashBLAKE3 {
			rN, err = checkpoint.ComputeSuperRootForAlg(chkStep.Anchor.HashAlg, activeObjs)
			if err != nil {
				return nil, err
			}
		}
		bN, _, err := checkpoint.ComputeModePayloadDigest(chkStep.Anchor.HashAlg, bundle.Header.Mode, bundle.Header.Sequence, recBytes)
		if err != nil {
			return nil, err
		}
		dN, err := bitcoin.ComputeCommitmentDigest(chkStep.Anchor.HashAlg, chkStep.Anchor.NamespaceTag, chkStep.Anchor.Sequence, prevD, prevTxBytes, rN, bN)
		if err != nil {
			return nil, err
		}
		if dN != chkStep.Anchor.CommitmentDigest {
			return nil, fmt.Errorf("%w: checkpoint seq %d got %x, want %x",
				ErrCommitmentMismatch, chkStep.Anchor.Sequence, dN, chkStep.Anchor.CommitmentDigest)
		}

		hdrRaw, err := json.Marshal(bundle.Header)
		if err != nil {
			return nil, err
		}
		hdrJCS, err := jcs.Canonicalize(hdrRaw)
		if err != nil {
			return nil, err
		}

		stagedCheckpoints = append(stagedCheckpoints, sqlite.CheckpointRow{
			Sequence:     bundle.Header.Sequence,
			CheckpointID: bundle.Header.CheckpointID,
			Mode:         bundle.Header.Mode,
			HeaderJCS:    hdrJCS,
			BundleCBOR:   rawBundle,
			AnchorTxID:   chkStep.TxID,
			BTIH:         btihHex,
			CreatedAt:    bundle.Header.CreatedAt,
		})
		appliedChkSeqs = append(appliedChkSeqs, bundle.Header.Sequence)
		replayKS = updatedKS
		latestKeysetSeq = bundle.Header.KeysetSequence
		prevD = dN
		prevTxBytes, err = crypto.ParseLowerHex32(chkStep.TxID)
		if err != nil {
			return nil, err
		}
		idx = chkIdx + 1
	}

	// Final staging audit before touching destStore.
	objCount, finalB3, finalS3, err := staging.ReverifyAll(ctx)
	if err != nil {
		return nil, err
	}

	if destStore != nil {
		_, stagedJCS, err := staging.ListAllCatalogObjects(ctx)
		if err != nil {
			return nil, err
		}
		for _, rec := range stagedJCS {
			if _, _, err := destStore.IngestVerifiedRecord(ctx, rec); err != nil {
				return nil, fmt.Errorf("oap/recovery: destStore commit record: %w", err)
			}
		}
		for _, cpRow := range stagedCheckpoints {
			if err := destStore.PutCheckpoint(ctx, cpRow); err != nil {
				return nil, fmt.Errorf("oap/recovery: destStore commit checkpoint %d: %w", cpRow.Sequence, err)
			}
		}
		destCount, destB3, destS3, err := destStore.ReverifyAll(ctx)
		if err != nil {
			return nil, err
		}
		if destCount != objCount || destB3 != finalB3 || destS3 != finalS3 {
			return nil, errors.New("oap/recovery: destination store Super-Roots diverged from verified staging state")
		}
	}

	tipStep := lineage.Steps[len(lineage.Steps)-1]
	return &Report{
		Network:                lineage.Network,
		GenesisTxID:            cfg.GenesisTxID,
		TipTxID:                tipStep.TxID,
		TipSequence:            tipStep.Anchor.Sequence,
		AuthorityID:            authorityID,
		AuthorityKeysetSeq:     latestKeysetSeq,
		CatalogNamespace:       catalogNS,
		RecoveredObjectCount:   objCount,
		AppliedCheckpoints:     appliedChkSeqs,
		AppliedTransitions:     appliedTrSeqs,
		CatalogSuperRootBLAKE3: finalB3,
		CatalogSuperRootSHA3:   finalS3,
		DiscardedMirrors:       discardedMirrors,
		RejectedSpoofs:         lineage.RejectedSpoofs,
	}, nil
}
