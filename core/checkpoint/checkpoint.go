// Package checkpoint implements OAP v0.5 Portable Catalog Checkpoints
// (dual-hash BLAKE3 + SHA3-256 Super-Roots, Deterministic CBOR delta/full
// snapshots, and Bitcoin OP_RETURN recursive Commitment Digest generation).
package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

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

// ComputeSuperRoots computes both the BLAKE3 and SHA3-256 Merkle Super-Roots
// over activeObjects sorted lexicographically by ObjectID.
func ComputeSuperRoots(activeObjects []CatalogObject) (blake3Root [32]byte, sha3Root [32]byte, err error) {
	if len(activeObjects) == 0 {
		return blake3Root, sha3Root, ErrInvalidCheckpoint
	}
	sorted := make([]CatalogObject, len(activeObjects))
	copy(sorted, activeObjects)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ObjectID < sorted[j].ObjectID
	})

	b3Leaves := make([][32]byte, len(sorted))
	s3Leaves := make([][32]byte, len(sorted))
	for i, obj := range sorted {
		if i > 0 && sorted[i].ObjectID == sorted[i-1].ObjectID {
			return blake3Root, sha3Root, fmt.Errorf("%w: duplicate object_id %s", ErrInvalidCheckpoint, obj.ObjectID)
		}
		b3Obj, _ := crypto.Hash(crypto.HashBLAKE3, obj.JCSBytes)
		s3Obj, _ := crypto.Hash(crypto.HashSHA3_256, obj.JCSBytes)

		b3Pre := make([]byte, 0, len(chkLeafDomainPrefix)+len(obj.ObjectID)+1+32)
		b3Pre = append(b3Pre, chkLeafDomainPrefix...)
		b3Pre = append(b3Pre, obj.ObjectID...)
		b3Pre = append(b3Pre, 0x00)
		b3Pre = append(b3Pre, b3Obj[:]...)
		b3Leaves[i], _ = crypto.Hash(crypto.HashBLAKE3, b3Pre)

		s3Pre := make([]byte, 0, len(chkLeafDomainPrefix)+len(obj.ObjectID)+1+32)
		s3Pre = append(s3Pre, chkLeafDomainPrefix...)
		s3Pre = append(s3Pre, obj.ObjectID...)
		s3Pre = append(s3Pre, 0x00)
		s3Pre = append(s3Pre, s3Obj[:]...)
		s3Leaves[i], _ = crypto.Hash(crypto.HashSHA3_256, s3Pre)
	}

	blake3Root = reduceMerkle(crypto.HashBLAKE3, b3Leaves)
	sha3Root = reduceMerkle(crypto.HashSHA3_256, s3Leaves)
	return blake3Root, sha3Root, nil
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
	AuthorityID            string
	KeysetSequence         uint64
	CatalogNamespace       string
	Mode                   string // "full" | "incremental"
	Sequence               uint32
	PrevCheckpointID       *string
	PrevCommitmentDigest   [32]byte // 32 zero bytes on sequence == 0
	PrevChainTxIDHex       string   // "" on sequence == 0
	AllActiveObjects       []CatalogObject
	BundleRecordsJCS       [][]byte // Full snapshot records ("full") or delta records ("incremental")
	CreatedAt              int64
}

// BuildAndSign creates a Deterministic CBOR bundle of BundleRecordsJCS, computes
// dual BLAKE3 + SHA3-256 Super-Roots, computes the recursive 32-byte Commitment
// Digest D_N, and signs the Checkpoint Header.
func BuildAndSign(in BuildInput, signers ...manifest.Signer) (hdr *Header, hdrJCS []byte, bundleCBOR []byte, err error) {
	if in.Mode != "full" && in.Mode != "incremental" {
		return nil, nil, nil, ErrInvalidCheckpoint
	}
	b3Super, s3Super, err := ComputeSuperRoots(in.AllActiveObjects)
	if err != nil {
		return nil, nil, nil, err
	}

	// Encode bundle as {"oap_version":"0.5","records":[...]} into Deterministic CBOR
	rawRecords := make([]json.RawMessage, len(in.BundleRecordsJCS))
	for i, r := range in.BundleRecordsJCS {
		rawRecords[i] = json.RawMessage(r)
	}
	bundleJSON, err := json.Marshal(map[string]any{
		"oap_version": "0.5",
		"mode":        in.Mode,
		"sequence":    in.Sequence,
		"records":     rawRecords,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	bundleCBOR, err = cbor.FromJSON(bundleJSON)
	if err != nil {
		return nil, nil, nil, err
	}
	bundleSum, _ := crypto.Hash(crypto.HashBLAKE3, bundleCBOR)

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
		crypto.HashBLAKE3,
		nsTag,
		in.Sequence,
		in.PrevCommitmentDigest,
		prevTxBytes,
		b3Super,
		bundleSum,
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
		DeltaBundleBLAKE3:      hex.EncodeToString(bundleSum[:]),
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
	return &h, hdrJCS, bundleCBOR, nil
}

// Verify checks a signed Checkpoint Header against authorityKS and optionally
// verifies bundleCBOR against DeltaBundleBLAKE3.
func Verify(rawHeaderJCS []byte, bundleCBOR []byte, authorityKS *keyset.Descriptor) (*Header, error) {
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
	if bundleCBOR != nil {
		sum, _ := crypto.Hash(crypto.HashBLAKE3, bundleCBOR)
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
