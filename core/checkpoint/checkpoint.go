// Package checkpoint implements OAP v0.5 and v0.6 Portable Catalog Checkpoints
// (dual-hash BLAKE3 + SHA3-256 Super-Roots, SHA-256 selector parity,
// self-contained uncompressed checkpoint.oap.cbor containers with contiguous
// authority keysets and intervening Mode 0x03/0x04 transition proofs,
// single-file oap-checkpoint hybrid torrent BTIH locators, and Bitcoin
// OP_RETURN recursive Commitment Digest generation).
package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"openarchiveprotocol.org/oap/adapters/distribution/btcanonical"
	"openarchiveprotocol.org/oap/adapters/recovery/bitcoin"
	"openarchiveprotocol.org/oap/core/cbor"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/manifest"
)

const (
	chkIDDomainPrefix   = "OAP-CHK-ID-v0.5\x00"
	chkLeafDomainPrefix = "OAP-CHK-LEAF-v0.5\x00"
	chkNodeDomainPrefix = "OAP-CHK-NODE-v0.5\x00"
)

var (
	ErrInvalidCheckpoint = errors.New("oap/checkpoint: invalid catalog checkpoint")
	ErrCheckpointID      = errors.New("oap/checkpoint: checkpoint_id mismatch")
	ErrBundleHash        = errors.New("oap/checkpoint: CBOR bundle hash does not match header")
	ErrBundleKeysets     = errors.New("oap/checkpoint: outer bundle keysets are non-contiguous, duplicated, or unauthorized")
	ErrBundleTransitions = errors.New("oap/checkpoint: intervening Mode 0x03/0x04 transition proof invalid")
)

// CatalogObject represents an active verified record included in catalog state.
type CatalogObject struct {
	ObjectID string `json:"object_id"`
	JCSBytes []byte `json:"-"`
}

// Header models an OAP v0.5 Portable Catalog Checkpoint Header matching
// spec/schemas/v0.5/checkpoint.schema.json.
type Header struct {
	OAPVersion             string             `json:"oap_version"`
	Type                   string             `json:"type"` // "checkpoint"
	CheckpointID           string             `json:"checkpoint_id,omitempty"`
	AuthorityID            string             `json:"authority_id"`
	KeysetSequence         uint64             `json:"keyset_sequence"`
	CatalogNamespace       string             `json:"catalog_namespace"`
	NamespaceTagHex        string             `json:"namespace_tag_hex"`
	Mode                   string             `json:"mode"` // "full" | "incremental"
	Sequence               uint32             `json:"sequence"`
	PrevCheckpointID       *string            `json:"prev_checkpoint_id"`
	PrevChainTxID          *string            `json:"prev_chain_txid,omitempty"`
	CommitmentDigestBLAKE3 string             `json:"commitment_digest_blake3,omitempty"`
	ItemCount              uint32             `json:"item_count"`
	CatalogSuperRootBLAKE3 string             `json:"catalog_super_root_blake3"`
	CatalogSuperRootSHA3   string             `json:"catalog_super_root_sha3_256"`
	DeltaBundleBLAKE3      string             `json:"delta_bundle_blake3"`
	CreatedAt              int64              `json:"created_at"`
	Signatures             []keyset.Signature `json:"signatures,omitempty"`
}

// InterveningTransition proves an intervening 56-byte Mode 0x03 ("batch") or
// Mode 0x04 ("key_lifecycle") baton spend inside the next checkpoint.oap.cbor.
type InterveningTransition struct {
	Mode     string            `json:"mode"`               // "batch" | "key_lifecycle"
	Sequence uint32            `json:"sequence"`           // Strictly ascending baton sequence
	TxID     string            `json:"txid"`               // 64-char Bitcoin txid of this transition
	Records  []json.RawMessage `json:"records,omitempty"`  // Present when Mode == "batch"
	Keyset   json.RawMessage   `json:"keyset,omitempty"`   // Present when Mode == "key_lifecycle"
}

// BundleV06 models the self-contained uncompressed v0.6 checkpoint.oap.cbor
// Deterministic CBOR file: {"header": ..., "keysets": [...], "records": [...], "transitions"?: [...]}.
type BundleV06 struct {
	Header      Header                  `json:"header"`
	Keysets     []json.RawMessage       `json:"keysets"`
	Records     []json.RawMessage       `json:"records"`
	Transitions []InterveningTransition `json:"transitions,omitempty"`
}

// ComputeSuperRootForAlg computes the catalog Merkle Super-Root under alg
// (blake3, sha256, or sha3-256) over activeObjects sorted lexicographically by ObjectID.
func ComputeSuperRootForAlg(alg crypto.HashAlg, activeObjects []CatalogObject) ([32]byte, error) {
	var zero [32]byte
	if len(activeObjects) == 0 {
		return zero, ErrInvalidCheckpoint
	}
	if _, err := crypto.NewHasher(alg); err != nil {
		return zero, err
	}
	sorted := make([]CatalogObject, len(activeObjects))
	copy(sorted, activeObjects)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ObjectID < sorted[j].ObjectID
	})

	leaves := make([][32]byte, len(sorted))
	for i, obj := range sorted {
		if i > 0 && sorted[i].ObjectID == sorted[i-1].ObjectID {
			return zero, fmt.Errorf("%w: duplicate object_id %s", ErrInvalidCheckpoint, obj.ObjectID)
		}
		objSum, err := crypto.Hash(alg, obj.JCSBytes)
		if err != nil {
			return zero, err
		}
		pre := make([]byte, 0, len(chkLeafDomainPrefix)+len(obj.ObjectID)+1+32)
		pre = append(pre, chkLeafDomainPrefix...)
		pre = append(pre, obj.ObjectID...)
		pre = append(pre, 0x00)
		pre = append(pre, objSum[:]...)
		leaves[i], err = crypto.Hash(alg, pre)
		if err != nil {
			return zero, err
		}
	}
	return reduceMerkle(alg, leaves), nil
}

// ComputeSuperRoots computes both the BLAKE3 and SHA3-256 Merkle Super-Roots
// over activeObjects sorted lexicographically by ObjectID.
func ComputeSuperRoots(activeObjects []CatalogObject) (blake3Root [32]byte, sha3Root [32]byte, err error) {
	blake3Root, err = ComputeSuperRootForAlg(crypto.HashBLAKE3, activeObjects)
	if err != nil {
		return blake3Root, sha3Root, err
	}
	sha3Root, err = ComputeSuperRootForAlg(crypto.HashSHA3_256, activeObjects)
	return blake3Root, sha3Root, err
}

func reduceMerkle(alg crypto.HashAlg, leaves [][32]byte) [32]byte {
	cur := leaves
	var buf [len(chkNodeDomainPrefix) + 64]byte
	copy(buf[:len(chkNodeDomainPrefix)], chkNodeDomainPrefix)
	for len(cur) > 1 {
		next := make([][32]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				copy(buf[len(chkNodeDomainPrefix):len(chkNodeDomainPrefix)+32], cur[i][:])
				copy(buf[len(chkNodeDomainPrefix)+32:], cur[i+1][:])
				p, _ := crypto.Hash(alg, buf[:])
				next = append(next, p)
			} else {
				next = append(next, cur[i])
			}
		}
		cur = next
	}
	return cur[0]
}

// EncodeInnerPayloadCBOR encodes {"mode": mode, "oap_version": "0.5", "records": records, "sequence": seq}
// into RFC 8949 Core Deterministic CBOR (used for full, incremental, and batch payload digests).
func EncodeInnerPayloadCBOR(mode string, seq uint32, recordsJCS [][]byte) ([]byte, error) {
	rawRecords := make([]json.RawMessage, len(recordsJCS))
	for i, r := range recordsJCS {
		canon, err := jcs.Canonicalize(r)
		if err != nil {
			return nil, err
		}
		rawRecords[i] = json.RawMessage(canon)
	}
	innerJSON, err := json.Marshal(map[string]any{
		"oap_version": "0.5",
		"mode":        mode,
		"sequence":    seq,
		"records":     rawRecords,
	})
	if err != nil {
		return nil, err
	}
	return cbor.FromJSON(innerJSON)
}

// ComputeModePayloadDigest computes B_N under hash selector alg for mode
// ("full", "incremental", or "batch").
func ComputeModePayloadDigest(alg crypto.HashAlg, mode string, seq uint32, recordsJCS [][]byte) ([32]byte, []byte, error) {
	var zero [32]byte
	innerCBOR, err := EncodeInnerPayloadCBOR(mode, seq, recordsJCS)
	if err != nil {
		return zero, nil, err
	}
	sum, err := crypto.Hash(alg, innerCBOR)
	return sum, innerCBOR, err
}

// ComputeCheckpointID derives "oap-chk:blake3:<hex>" omitting checkpoint_id and signatures.
func ComputeCheckpointID(rawHeaderJSON []byte) (string, error) {
	canon, err := jcs.StripFieldsAndCanonicalize(rawHeaderJSON, "checkpoint_id", "signatures")
	if err != nil {
		return "", err
	}
	preimage := append([]byte(chkIDDomainPrefix), canon...)
	sum, err := crypto.Hash(crypto.HashBLAKE3, preimage)
	if err != nil {
		return "", err
	}
	return "oap-chk:blake3:" + hex.EncodeToString(sum[:]), nil
}

// BuildInput supplies the state and chaining parameters for creating a checkpoint.
type BuildInput struct {
	AuthorityID          string
	KeysetSequence       uint64
	AuthorityKeysetsJCS  [][]byte                // Contiguous signed authority keysets ending at KeysetSequence
	CatalogNamespace     string
	Mode                 string                  // "full" | "incremental"
	Sequence             uint32
	PrevCheckpointID     *string
	PrevCommitmentDigest [32]byte                // 32 zero bytes on sequence == 0
	PrevChainTxIDHex     string                  // "" on sequence == 0
	AllActiveObjects     []CatalogObject
	BundleRecordsJCS     [][]byte                // Topologically ordered records
	Transitions          []InterveningTransition // Optional intervening Mode 0x03 / 0x04 steps
	HashSelector         crypto.HashAlg          // Defaults to blake3
	CreatedAt            int64
}

// BuildAndSign creates the inner Deterministic CBOR records payload, computes
// dual BLAKE3 + SHA3-256 Super-Roots, computes the recursive 32-byte Commitment
// Digest D_N, and signs the Checkpoint Header (v0.5 compatible).
func BuildAndSign(in BuildInput, signers ...manifest.Signer) (hdr *Header, hdrJCS []byte, innerCBOR []byte, err error) {
	if in.Mode != "full" && in.Mode != "incremental" {
		return nil, nil, nil, ErrInvalidCheckpoint
	}
	b3Super, s3Super, err := ComputeSuperRoots(in.AllActiveObjects)
	if err != nil {
		return nil, nil, nil, err
	}

	b3BundleSum, innerCBOR, err := ComputeModePayloadDigest(crypto.HashBLAKE3, in.Mode, in.Sequence, in.BundleRecordsJCS)
	if err != nil {
		return nil, nil, nil, err
	}

	selector := in.HashSelector
	if selector == "" {
		selector = crypto.HashBLAKE3
	}
	stateRootForCommit := b3Super
	payloadForCommit := b3BundleSum
	if selector != crypto.HashBLAKE3 {
		stateRootForCommit, err = ComputeSuperRootForAlg(selector, in.AllActiveObjects)
		if err != nil {
			return nil, nil, nil, err
		}
		payloadForCommit, err = crypto.Hash(selector, innerCBOR)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	nsTag := bitcoin.NamespaceTag(in.CatalogNamespace)
	var prevTxBytes [32]byte
	var prevTxPtr *string
	if in.Sequence > 0 && in.PrevChainTxIDHex != "" {
		prevTxBytes, err = crypto.ParseLowerHex32(in.PrevChainTxIDHex)
		if err != nil {
			return nil, nil, nil, err
		}
		txCopy := in.PrevChainTxIDHex
		prevTxPtr = &txCopy
	}

	commitDigest, err := bitcoin.ComputeCommitmentDigest(
		selector,
		nsTag,
		in.Sequence,
		in.PrevCommitmentDigest,
		prevTxBytes,
		stateRootForCommit,
		payloadForCommit,
	)
	if err != nil {
		return nil, nil, nil, err
	}

	itemCount := uint32(len(in.BundleRecordsJCS))
	if in.Mode == "full" {
		itemCount = uint32(len(in.AllActiveObjects))
	}

	h := Header{
		OAPVersion:             "0.5",
		Type:                   "checkpoint",
		AuthorityID:            in.AuthorityID,
		KeysetSequence:         in.KeysetSequence,
		CatalogNamespace:       in.CatalogNamespace,
		NamespaceTagHex:        hex.EncodeToString(nsTag[:]),
		Mode:                   in.Mode,
		Sequence:               in.Sequence,
		PrevCheckpointID:       in.PrevCheckpointID,
		PrevChainTxID:          prevTxPtr,
		CommitmentDigestBLAKE3: hex.EncodeToString(commitDigest[:]),
		ItemCount:              itemCount,
		CatalogSuperRootBLAKE3: hex.EncodeToString(b3Super[:]),
		CatalogSuperRootSHA3:   hex.EncodeToString(s3Super[:]),
		DeltaBundleBLAKE3:      hex.EncodeToString(b3BundleSum[:]),
		CreatedAt:              in.CreatedAt,
	}

	unsignedRaw, err := json.Marshal(h)
	if err != nil {
		return nil, nil, nil, err
	}
	chkID, err := ComputeCheckpointID(unsignedRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	h.CheckpointID = chkID

	withIDRaw, err := json.Marshal(h)
	if err != nil {
		return nil, nil, nil, err
	}
	sigIn, err := jcs.SigningInput("checkpoint", withIDRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	sigs := make([]keyset.Signature, 0, len(signers))
	for _, s := range signers {
		rawSig, err := crypto.Sign(s.Alg, s.PrivKey, sigIn)
		if err != nil {
			return nil, nil, nil, err
		}
		sigs = append(sigs, keyset.Signature{
			KeyID: s.KeyID,
			Alg:   s.Alg,
			Sig:   hex.EncodeToString(rawSig),
		})
	}
	h.Signatures = sigs
	signedRaw, err := json.Marshal(h)
	if err != nil {
		return nil, nil, nil, err
	}
	hdrJCS, err = jcs.Canonicalize(signedRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	return &h, hdrJCS, innerCBOR, nil
}

// BuiltBundleV06 holds the complete self-contained v0.6 checkpoint.oap.cbor
// bytes and its single-file oap-checkpoint BitTorrent hybrid pack result.
type BuiltBundleV06 struct {
	Header    *Header
	HeaderJCS []byte
	InnerCBOR []byte
	OuterCBOR []byte // Uncompressed checkpoint.oap.cbor bytes
	Pack      *btcanonical.PackResult
}

// BuildBundleV06 builds and signs the Checkpoint Header, packages the outer
// uncompressed Deterministic CBOR file checkpoint.oap.cbor
// ({"header", "keysets", "records", "transitions"?: [...]}), and packs it as a
// single-file "oap-checkpoint" hybrid torrent yielding its 20-byte BTIH locator.
func BuildBundleV06(in BuildInput, signers ...manifest.Signer) (*BuiltBundleV06, error) {
	if len(in.AuthorityKeysetsJCS) == 0 {
		return nil, fmt.Errorf("%w: at least one authority keyset is required", ErrBundleKeysets)
	}
	hdr, hdrJCS, innerCBOR, err := BuildAndSign(in, signers...)
	if err != nil {
		return nil, err
	}

	ksRaw := make([]json.RawMessage, len(in.AuthorityKeysetsJCS))
	for i, k := range in.AuthorityKeysetsJCS {
		canon, err := jcs.Canonicalize(k)
		if err != nil {
			return nil, err
		}
		ksRaw[i] = json.RawMessage(canon)
	}
	recRaw := make([]json.RawMessage, len(in.BundleRecordsJCS))
	for i, r := range in.BundleRecordsJCS {
		canon, err := jcs.Canonicalize(r)
		if err != nil {
			return nil, err
		}
		recRaw[i] = json.RawMessage(canon)
	}

	outerMap := map[string]any{
		"header":  json.RawMessage(hdrJCS),
		"keysets": ksRaw,
		"records": recRaw,
	}
	if len(in.Transitions) > 0 {
		outerMap["transitions"] = in.Transitions
	}
	outerJSON, err := json.Marshal(outerMap)
	if err != nil {
		return nil, err
	}
	outerCBOR, err := cbor.FromJSON(outerJSON)
	if err != nil {
		return nil, err
	}

	// Self-verify contiguous keysets before returning.
	if _, _, err := DecodeAndVerifyBundleV06(outerCBOR, in.AuthorityID, nil); err != nil {
		return nil, err
	}

	pack, err := btcanonical.PackCheckpointCBOR(outerCBOR)
	if err != nil {
		return nil, err
	}
	return &BuiltBundleV06{
		Header:    hdr,
		HeaderJCS: hdrJCS,
		InnerCBOR: innerCBOR,
		OuterCBOR: outerCBOR,
		Pack:      pack,
	}, nil
}

// DecodeAndVerifyBundleV06 decodes an uncompressed v0.6 checkpoint.oap.cbor
// file, enforces strictly contiguous non-empty authority keysets with zero
// extraneous entries, advances priorAuthorityKeysets (which may be nil when the
// bundle starts at sequence 0), verifies header.delta_bundle_blake3 over the
// preserved records order, and verifies header.signatures.
func DecodeAndVerifyBundleV06(
	rawOuterCBOR []byte,
	expectedAuthorityID string,
	priorAuthorityKeysets map[uint64][]byte,
) (*BundleV06, map[uint64][]byte, error) {
	canonOuterJCS, err := cbor.ToCanonicalJCS(rawOuterCBOR)
	if err != nil {
		return nil, nil, err
	}
	// Reject unknown top-level fields in checkpoint.oap.cbor.
	var topKeys map[string]json.RawMessage
	if err := json.Unmarshal(canonOuterJCS, &topKeys); err != nil {
		return nil, nil, err
	}
	for k := range topKeys {
		switch k {
		case "header", "keysets", "records", "transitions":
		default:
			return nil, nil, fmt.Errorf("%w: unexpected top-level key %q in checkpoint.oap.cbor", ErrInvalidCheckpoint, k)
		}
	}

	var b BundleV06
	if err := json.Unmarshal(canonOuterJCS, &b); err != nil {
		return nil, nil, err
	}
	if len(b.Keysets) == 0 {
		return nil, nil, fmt.Errorf("%w: empty keysets array", ErrBundleKeysets)
	}
	if expectedAuthorityID != "" && b.Header.AuthorityID != expectedAuthorityID {
		return nil, nil, fmt.Errorf("%w: authority %s != expected %s", ErrInvalidCheckpoint, b.Header.AuthorityID, expectedAuthorityID)
	}

	knownKS := make(map[uint64][]byte, len(priorAuthorityKeysets)+len(b.Keysets))
	for seq, raw := range priorAuthorityKeysets {
		knownKS[seq] = raw
	}

	var expectedStartSeq uint64
	for i, ksMsg := range b.Keysets {
		canonKS, err := jcs.Canonicalize(ksMsg)
		if err != nil {
			return nil, nil, err
		}
		var desc keyset.Descriptor
		if err := json.Unmarshal(canonKS, &desc); err != nil {
			return nil, nil, err
		}
		if desc.PublisherID != b.Header.AuthorityID {
			return nil, nil, fmt.Errorf("%w: unrelated keyset publisher %s != %s", ErrBundleKeysets, desc.PublisherID, b.Header.AuthorityID)
		}
		if i == 0 {
			expectedStartSeq = desc.Sequence
			if b.Header.Mode == "full" && len(knownKS) == 0 && expectedStartSeq != 0 {
				return nil, nil, fmt.Errorf("%w: full snapshot without trusted key history must start at keyset seq 0", ErrBundleKeysets)
			}
		} else if desc.Sequence != expectedStartSeq+uint64(i) {
			return nil, nil, fmt.Errorf("%w: non-contiguous keyset sequence %d", ErrBundleKeysets, desc.Sequence)
		}

		if desc.Sequence == 0 {
			if _, err := keyset.VerifyGenesis(canonKS); err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrBundleKeysets, err)
			}
		} else {
			prevRaw, ok := knownKS[desc.Sequence-1]
			if !ok {
				return nil, nil, fmt.Errorf("%w: missing predecessor keyset seq %d", ErrBundleKeysets, desc.Sequence-1)
			}
			if _, err := keyset.VerifyRotation(prevRaw, canonKS); err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrBundleKeysets, err)
			}
		}
		knownKS[desc.Sequence] = canonKS
	}

	lastSeq := expectedStartSeq + uint64(len(b.Keysets)-1)
	if lastSeq != b.Header.KeysetSequence {
		return nil, nil, fmt.Errorf("%w: keysets end at seq %d, header requires seq %d", ErrBundleKeysets, lastSeq, b.Header.KeysetSequence)
	}

	// Verify transitions ordering if present.
	for i, tr := range b.Transitions {
		if i > 0 && tr.Sequence <= b.Transitions[i-1].Sequence {
			return nil, nil, fmt.Errorf("%w: non-ascending transition sequence %d", ErrBundleTransitions, tr.Sequence)
		}
		if tr.Sequence >= b.Header.Sequence {
			return nil, nil, fmt.Errorf("%w: transition seq %d >= header seq %d", ErrBundleTransitions, tr.Sequence, b.Header.Sequence)
		}
		switch tr.Mode {
		case "batch":
			if len(tr.Records) == 0 {
				return nil, nil, fmt.Errorf("%w: empty records in batch transition seq %d", ErrBundleTransitions, tr.Sequence)
			}
		case "key_lifecycle":
			if len(tr.Keyset) == 0 {
				return nil, nil, fmt.Errorf("%w: empty keyset in key_lifecycle transition seq %d", ErrBundleTransitions, tr.Sequence)
			}
		default:
			return nil, nil, fmt.Errorf("%w: unknown transition mode %q", ErrBundleTransitions, tr.Mode)
		}
	}

	recBytes := make([][]byte, len(b.Records))
	for i, r := range b.Records {
		recBytes[i] = []byte(r)
	}
	innerCBOR, err := EncodeInnerPayloadCBOR(b.Header.Mode, b.Header.Sequence, recBytes)
	if err != nil {
		return nil, nil, err
	}

	authKSRaw := knownKS[b.Header.KeysetSequence]
	var authKSDesc keyset.Descriptor
	if err := json.Unmarshal(authKSRaw, &authKSDesc); err != nil {
		return nil, nil, err
	}
	hdrJCS := []byte(topKeys["header"])
	if _, err := Verify(hdrJCS, innerCBOR, &authKSDesc); err != nil {
		return nil, nil, err
	}
	return &b, knownKS, nil
}

// Verify checks a signed Checkpoint Header against authorityKS and optionally
// verifies innerCBOR against DeltaBundleBLAKE3.
func Verify(rawHeaderJCS []byte, innerCBOR []byte, authorityKS *keyset.Descriptor) (*Header, error) {
	if _, err := jcs.Canonicalize(rawHeaderJCS); err != nil {
		return nil, err
	}
	var h Header
	if err := json.Unmarshal(rawHeaderJCS, &h); err != nil {
		return nil, err
	}
	if h.OAPVersion != "0.5" || h.Type != "checkpoint" {
		return nil, ErrInvalidCheckpoint
	}
	wantID, err := ComputeCheckpointID(rawHeaderJCS)
	if err != nil {
		return nil, err
	}
	if h.CheckpointID != wantID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrCheckpointID, h.CheckpointID, wantID)
	}
	if authorityKS != nil {
		if h.AuthorityID != authorityKS.PublisherID || h.KeysetSequence != authorityKS.Sequence {
			return nil, ErrInvalidCheckpoint
		}
		if err := keyset.VerifyRecordSignatures(authorityKS, "checkpoint", rawHeaderJCS); err != nil {
			return nil, err
		}
	}
	if innerCBOR != nil {
		sum, _ := crypto.Hash(crypto.HashBLAKE3, innerCBOR)
		if hex.EncodeToString(sum[:]) != h.DeltaBundleBLAKE3 {
			return nil, ErrBundleHash
		}
	}
	return &h, nil
}

// ToBitcoinOpReturn converts a verified Checkpoint Header into its 56..80 byte
// "OAP\x05" Bitcoin OP_RETURN payload (oap.bitcoin-opreturn@0.5).
func (h *Header) ToBitcoinOpReturn(domain bitcoin.CatalogDomain, slugHint string, pqSigned bool, batonReset bool) ([]byte, error) {
	mode := bitcoin.ModeFullCheckpoint
	if h.Mode == "incremental" {
		mode = bitcoin.ModeIncrementalCheckpoint
	}
	nsBytes, err := hex.DecodeString(h.NamespaceTagHex)
	if err != nil || len(nsBytes) != 8 {
		return nil, ErrInvalidCheckpoint
	}
	var ns [8]byte
	copy(ns[:], nsBytes)
	digest, err := crypto.ParseLowerHex32(h.CommitmentDigestBLAKE3)
	if err != nil {
		return nil, err
	}
	return bitcoin.EncodeOpReturn(bitcoin.Anchor{
		Version:          bitcoin.ProtocolVer05,
		Mode:             mode,
		Domain:           domain,
		NamespaceTag:     ns,
		Sequence:         h.Sequence,
		ItemCount:        h.ItemCount,
		HashAlg:          crypto.HashBLAKE3,
		PQSigned:         pqSigned,
		BatonReset:       batonReset,
		CommitmentDigest: digest,
		SlugHint:         slugHint,
	})
}

// ToBitcoinOpReturnV06 converts a BuiltBundleV06 into its exact 80-byte
// "OAP\x06" Bitcoin OP_RETURN payload carrying "BTIH" + 20-byte torrent locator.
func (b *BuiltBundleV06) ToBitcoinOpReturnV06(domain bitcoin.CatalogDomain, hashAlg crypto.HashAlg, pqSigned bool, batonReset bool) ([]byte, error) {
	mode := bitcoin.ModeFullCheckpoint
	if b.Header.Mode == "incremental" {
		mode = bitcoin.ModeIncrementalCheckpoint
	}
	if hashAlg == "" {
		hashAlg = crypto.HashBLAKE3
	}
	nsBytes, err := hex.DecodeString(b.Header.NamespaceTagHex)
	if err != nil || len(nsBytes) != 8 {
		return nil, ErrInvalidCheckpoint
	}
	var ns [8]byte
	copy(ns[:], nsBytes)
	digest, err := crypto.ParseLowerHex32(b.Header.CommitmentDigestBLAKE3)
	if err != nil {
		return nil, err
	}
	btih20, err := bitcoin.ParseBTIH20(b.Pack.InfoHashV1)
	if err != nil {
		return nil, err
	}
	return bitcoin.EncodeOpReturnV06(bitcoin.Anchor{
		Version:          bitcoin.ProtocolVer06,
		Mode:             mode,
		Domain:           domain,
		NamespaceTag:     ns,
		Sequence:         b.Header.Sequence,
		ItemCount:        b.Header.ItemCount,
		HashAlg:          hashAlg,
		PQSigned:         pqSigned,
		BatonReset:       batonReset,
		CommitmentDigest: digest,
		HasBTIHLocator:   true,
		BTIHLocator:      btih20,
	})
}
