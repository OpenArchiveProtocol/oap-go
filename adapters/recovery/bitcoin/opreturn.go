// Package bitcoin implements the OAP v0.5 self-describing 56..80 byte Bitcoin
// OP_RETURN wire envelope ("OAP\x05"), Namespace Tag derivation, recursive
// 32-byte Commitment Digest (D_N), and zero-fetch UTXO Baton continuity
// verification (oap.bitcoin-opreturn@0.5).
package bitcoin

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"openarchiveprotocol.org/oap/core/crypto"
)

const (
	MinPayloadSize = 56
	MaxPayloadSize = 80
	MaxSlugSize    = 24
	ProtocolVer05  = 0x05

	FlagPQSigned         uint8 = 0x01
	FlagHasSlugHint      uint8 = 0x02
	FlagShardedSuperRoot uint8 = 0x04
	FlagBatonReset       uint8 = 0x08

	commitDomainPrefix = "OAP-CHK-COMMIT-v0.5\x00"
	nsDomainPrefix     = "oap-ns:"
)

var (
	oapMagic  = [3]byte{0x4F, 0x41, 0x50} // "OAP"
	slugRegex = regexp.MustCompile(`^[a-zA-Z0-9.\-_/]{1,24}$`)

	ErrInvalidLength  = errors.New("oap/bitcoin: OP_RETURN payload must be 56..80 bytes")
	ErrInvalidMagic   = errors.New("oap/bitcoin: payload does not start with OAP\\x05 magic")
	ErrInvalidMode    = errors.New("oap/bitcoin: unsupported packet mode")
	ErrInvalidHashAlg = errors.New("oap/bitcoin: unsupported hash algorithm code")
	ErrInvalidSlug    = errors.New("oap/bitcoin: slug hint must match ^[a-zA-Z0-9.\\-_/]{1,24}$")
	ErrReservedFlags  = errors.New("oap/bitcoin: reserved flag bits 4..7 must be zero in v0.5")
)

// PacketMode identifies byte 4 of the OAP v0.5 OP_RETURN header.
type PacketMode uint8

const (
	ModeFullCheckpoint        PacketMode = 0x01
	ModeIncrementalCheckpoint PacketMode = 0x02
	ModePayloadBatch          PacketMode = 0x03
	ModeKeyLifecycle          PacketMode = 0x04
)

func (m PacketMode) String() string {
	switch m {
	case ModeFullCheckpoint:
		return "full_checkpoint"
	case ModeIncrementalCheckpoint:
		return "incremental_checkpoint"
	case ModePayloadBatch:
		return "payload_batch"
	case ModeKeyLifecycle:
		return "key_lifecycle"
	default:
		return "unknown"
	}
}

// CatalogDomain identifies byte 5 of the OAP v0.5 OP_RETURN header.
type CatalogDomain uint8

const (
	DomainGeneric  CatalogDomain = 0x00
	DomainAIModels CatalogDomain = 0x01
	DomainLibrary  CatalogDomain = 0x02
	DomainResearch CatalogDomain = 0x03
	DomainSoftware CatalogDomain = 0x04
	DomainMedia    CatalogDomain = 0x05
)

func (d CatalogDomain) String() string {
	switch d {
	case DomainGeneric:
		return "generic"
	case DomainAIModels:
		return "ai_models"
	case DomainLibrary:
		return "library"
	case DomainResearch:
		return "research"
	case DomainSoftware:
		return "software"
	case DomainMedia:
		return "media"
	default:
		if uint8(d) >= 0x80 {
			return "custom"
		}
		return "generic"
	}
}

// HashCode maps byte 22 of the OP_RETURN header to OAP Tier-1 hash algorithms.
type HashCode uint8

const (
	HashCodeBLAKE3   HashCode = 0x01
	HashCodeSHA256   HashCode = 0x02
	HashCodeSHA3_256 HashCode = 0x03
)

func HashCodeFromAlg(alg crypto.HashAlg) (HashCode, error) {
	switch alg {
	case crypto.HashBLAKE3:
		return HashCodeBLAKE3, nil
	case crypto.HashSHA256:
		return HashCodeSHA256, nil
	case crypto.HashSHA3_256:
		return HashCodeSHA3_256, nil
	default:
		return 0, ErrInvalidHashAlg
	}
}

func (c HashCode) HashAlg() (crypto.HashAlg, bool) {
	switch c {
	case HashCodeBLAKE3:
		return crypto.HashBLAKE3, true
	case HashCodeSHA256:
		return crypto.HashSHA256, true
	case HashCodeSHA3_256:
		return crypto.HashSHA3_256, true
	default:
		return "", false
	}
}

// BatonStatus matches opreturn.xyz's OapBatonStatus classification.
type BatonStatus string

const (
	BatonGenesis         BatonStatus = "genesis_baton"
	BatonVerified        BatonStatus = "baton_verified"
	BatonResetClaim      BatonStatus = "baton_reset_claim"
	BatonUnverifiedSpoof BatonStatus = "unverified_spoof"
)

// Anchor represents an OAP v0.5 56..80 byte OP_RETURN payload.
type Anchor struct {
	Version          uint8
	Mode             PacketMode
	Domain           CatalogDomain
	NamespaceTag     [8]byte
	Sequence         uint32
	ItemCount        uint32
	HashAlg          crypto.HashAlg
	HashCode         HashCode
	PQSigned         bool
	ShardedSuperRoot bool
	BatonReset       bool
	CommitmentDigest [32]byte
	SlugHint         string // Optional 1..24 ASCII slug
}

// NamespaceHex returns the 16-character lowercase hex Namespace Tag.
func (a *Anchor) NamespaceHex() string {
	return hex.EncodeToString(a.NamespaceTag[:])
}

// CommitmentDigestHex returns the 64-character lowercase hex Commitment Digest.
func (a *Anchor) CommitmentDigestHex() string {
	return hex.EncodeToString(a.CommitmentDigest[:])
}

// TxChainContext provides the surrounding Bitcoin transaction inputs/outputs
// needed to verify UTXO baton continuity without off-chain network requests.
type TxChainContext struct {
	TxID                  string
	OpReturnVout          uint32 // Expected: 0
	HasSpendableBatonVout bool   // True if vout[1] exists and is spendable (>= 546 sats)
	Vin0PrevTxID          string // tx.vin[0].txid
	Vin0PrevVout          uint32 // tx.vin[0].vout (must equal 1 for baton continuity)
	HasVin0               bool
}

// VerifiedTip records the latest verified anchor tip for a Namespace Tag.
type VerifiedTip struct {
	TxID     string
	Sequence uint32
}

// NamespaceTag derives the 8-byte Namespace Tag:
//
//	BLAKE3("oap-ns:" || slug_or_uri)[0..8]
//
// If namespace already begins with "oap-ns:", it is hashed as-is.
func NamespaceTag(namespace string) [8]byte {
	full := namespace
	if !strings.HasPrefix(full, nsDomainPrefix) {
		full = nsDomainPrefix + full
	}
	sum, _ := crypto.Hash(crypto.HashBLAKE3, []byte(full))
	var tag [8]byte
	copy(tag[:], sum[:8])
	return tag
}

// ComputeCommitmentDigest calculates the recursive 32-byte Commitment Digest D_N:
//
//	D_N = H("OAP-CHK-COMMIT-v0.5\x00" || ns_8 || u32be(seq_N) || D_{N-1} || prev_chain_txid_32 || catalog_super_root_N || delta_bundle_hash_N)
//
// For genesis (seq == 0), prevDigest and prevChainTxID MUST be 32 zero bytes.
func ComputeCommitmentDigest(
	alg crypto.HashAlg,
	ns [8]byte,
	seq uint32,
	prevDigest [32]byte,
	prevChainTxID [32]byte,
	catalogSuperRoot [32]byte,
	deltaBundleHash [32]byte,
) ([32]byte, error) {
	var seqBE [4]byte
	binary.BigEndian.PutUint32(seqBE[:], seq)

	buf := make([]byte, 0, len(commitDomainPrefix)+8+4+32*4)
	buf = append(buf, commitDomainPrefix...)
	buf = append(buf, ns[:]...)
	buf = append(buf, seqBE[:]...)
	buf = append(buf, prevDigest[:]...)
	buf = append(buf, prevChainTxID[:]...)
	buf = append(buf, catalogSuperRoot[:]...)
	buf = append(buf, deltaBundleHash[:]...)
	return crypto.Hash(alg, buf)
}

// EncodeOpReturn serializes an Anchor into its exact 56..80 byte OP_RETURN payload.
func EncodeOpReturn(a Anchor) ([]byte, error) {
	switch a.Mode {
	case ModeFullCheckpoint, ModeIncrementalCheckpoint, ModePayloadBatch, ModeKeyLifecycle:
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidMode, uint8(a.Mode))
	}

	hc := a.HashCode
	if hc == 0 {
		var err error
		hc, err = HashCodeFromAlg(a.HashAlg)
		if err != nil {
			return nil, err
		}
	} else if _, ok := hc.HashAlg(); !ok {
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidHashAlg, uint8(hc))
	}

	var flags uint8
	if a.PQSigned {
		flags |= FlagPQSigned
	}
	if a.ShardedSuperRoot {
		flags |= FlagShardedSuperRoot
	}
	if a.BatonReset {
		flags |= FlagBatonReset
	}

	var slugBytes []byte
	if a.SlugHint != "" {
		if len(a.SlugHint) > MaxSlugSize || !slugRegex.MatchString(a.SlugHint) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidSlug, a.SlugHint)
		}
		flags |= FlagHasSlugHint
		slugBytes = []byte(a.SlugHint)
	}

	out := make([]byte, MinPayloadSize+len(slugBytes))
	copy(out[0:3], oapMagic[:])
	out[3] = ProtocolVer05
	out[4] = uint8(a.Mode)
	out[5] = uint8(a.Domain)
	copy(out[6:14], a.NamespaceTag[:])
	binary.BigEndian.PutUint32(out[14:18], a.Sequence)
	binary.BigEndian.PutUint32(out[18:22], a.ItemCount)
	out[22] = uint8(hc)
	out[23] = flags
	copy(out[24:56], a.CommitmentDigest[:])
	if len(slugBytes) > 0 {
		copy(out[56:], slugBytes)
	}
	return out, nil
}

// DecodeOpReturn parses a 56..80 byte raw OP_RETURN data push into an Anchor,
// matching oap_v0_5_decoder_baton_chain_verifier_for_opreturn_xyz.ts.
func DecodeOpReturn(payload []byte) (*Anchor, error) {
	if len(payload) < MinPayloadSize || len(payload) > MaxPayloadSize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidLength, len(payload))
	}
	if !bytes.Equal(payload[0:3], oapMagic[:]) || payload[3] != ProtocolVer05 {
		return nil, ErrInvalidMagic
	}

	flags := payload[23]
	if flags&0xF0 != 0 {
		return nil, fmt.Errorf("%w: 0x%02x", ErrReservedFlags, flags)
	}

	var ns [8]byte
	copy(ns[:], payload[6:14])

	var digest [32]byte
	copy(digest[:], payload[24:56])

	hc := HashCode(payload[22])
	alg, _ := hc.HashAlg()

	var slug string
	if (flags&FlagHasSlugHint) != 0 && len(payload) > MinPayloadSize {
		candidate := string(payload[MinPayloadSize:])
		if slugRegex.MatchString(candidate) {
			slug = candidate
		}
	}

	return &Anchor{
		Version:          payload[3],
		Mode:             PacketMode(payload[4]),
		Domain:           CatalogDomain(payload[5]),
		NamespaceTag:     ns,
		Sequence:         binary.BigEndian.Uint32(payload[14:18]),
		ItemCount:        binary.BigEndian.Uint32(payload[18:22]),
		HashAlg:          alg,
		HashCode:         hc,
		PQSigned:         (flags & FlagPQSigned) != 0,
		ShardedSuperRoot: (flags & FlagShardedSuperRoot) != 0,
		BatonReset:       (flags & FlagBatonReset) != 0,
		CommitmentDigest: digest,
		SlugHint:         slug,
	}, nil
}

// VerifyBatonLink classifies UTXO Baton continuity between the latest verified
// namespace tip and an incoming OAP anchor transaction with zero off-chain I/O.
func VerifyBatonLink(incoming *Anchor, txCtx TxChainContext, prevTip *VerifiedTip) BatonStatus {
	if prevTip == nil && incoming.Sequence == 0 {
		return BatonGenesis
	}
	if prevTip != nil &&
		incoming.Sequence == prevTip.Sequence+1 &&
		txCtx.HasVin0 &&
		txCtx.Vin0PrevTxID == prevTip.TxID &&
		txCtx.Vin0PrevVout == 1 {
		return BatonVerified
	}
	if incoming.BatonReset {
		return BatonResetClaim
	}
	return BatonUnverifiedSpoof
}
