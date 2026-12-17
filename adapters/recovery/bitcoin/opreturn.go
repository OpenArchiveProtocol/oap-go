// Package bitcoin implements the OAP v0.5 ("OAP\x05") and v0.6 ("OAP\x06")
// self-describing 56..80 byte Bitcoin OP_RETURN wire envelopes, 20-byte BTIH
// recovery locators, Namespace Tag derivation, recursive 32-byte Commitment
// Digests (D_N) across all four packet modes, and lineage-keyed UTXO Baton
// continuity verification with chain reorganization rollback.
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
	ProtocolVer06  = 0x06

	FlagPQSigned         uint8 = 0x01
	FlagHasSlugHint      uint8 = 0x02 // v0.5: optional ASCII slug at 56..N
	FlagHasLocator       uint8 = 0x02 // v0.6: mandatory "BTIH" + 20B infohash on modes 1 & 2
	FlagShardedSuperRoot uint8 = 0x04
	FlagBatonReset       uint8 = 0x08

	commitDomainPrefix = "OAP-CHK-COMMIT-v0.5\x00"
	nsDomainPrefix     = "oap-ns:"
)

var (
	oapMagic     = [3]byte{0x4F, 0x41, 0x50}       // "OAP"
	btihTagMagic = [4]byte{0x42, 0x54, 0x49, 0x48} // "BTIH"
	slugRegex    = regexp.MustCompile(`^[a-zA-Z0-9.\-_/]{1,24}$`)

	ErrInvalidLength  = errors.New("oap/bitcoin: OP_RETURN payload must be 56..80 bytes")
	ErrInvalidMagic   = errors.New("oap/bitcoin: payload does not start with OAP\\x05 or OAP\\x06 magic")
	ErrInvalidMode    = errors.New("oap/bitcoin: unsupported packet mode")
	ErrInvalidHashAlg = errors.New("oap/bitcoin: unsupported hash algorithm code")
	ErrInvalidSlug    = errors.New("oap/bitcoin: slug hint must match ^[a-zA-Z0-9.\\-_/]{1,24}$")
	ErrInvalidLocator = errors.New("oap/bitcoin: invalid v0.6 BTIH locator framing")
	ErrReservedFlags  = errors.New("oap/bitcoin: reserved flag bits 4..7 must be zero")
)

// PacketMode identifies byte 4 of the OAP OP_RETURN header.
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

// CatalogDomain identifies byte 5 of the OAP OP_RETURN header.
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

// BatonStatus classifies UTXO baton spend continuity.
type BatonStatus string

const (
	BatonGenesis         BatonStatus = "genesis_baton"
	BatonVerified        BatonStatus = "baton_verified"
	BatonResetClaim      BatonStatus = "baton_reset_claim"
	BatonUnverifiedSpoof BatonStatus = "unverified_spoof"
)

// Anchor represents an OAP v0.5 ("OAP\x05") or v0.6 ("OAP\x06") OP_RETURN payload.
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
	SlugHint         string   // v0.5 optional 1..24 ASCII slug
	HasBTIHLocator   bool     // v0.6 true on modes 0x01 & 0x02
	BTIHLocator      [20]byte // v0.6 raw 20-byte BitTorrent v1 infohash
}

// NamespaceHex returns the 16-character lowercase hex Namespace Tag.
func (a *Anchor) NamespaceHex() string {
	return hex.EncodeToString(a.NamespaceTag[:])
}

// CommitmentDigestHex returns the 64-character lowercase hex Commitment Digest.
func (a *Anchor) CommitmentDigestHex() string {
	return hex.EncodeToString(a.CommitmentDigest[:])
}

// BTIHLocatorHex returns the 40-character lowercase hex BTIH locator ("" if unset).
func (a *Anchor) BTIHLocatorHex() string {
	if !a.HasBTIHLocator {
		return ""
	}
	return hex.EncodeToString(a.BTIHLocator[:])
}

// ParseBTIH20 parses a 40-character hex BitTorrent v1 infohash into 20 raw bytes.
func ParseBTIH20(btihHex string) ([20]byte, error) {
	var out [20]byte
	clean := strings.ToLower(strings.TrimSpace(btihHex))
	if len(clean) != 40 {
		return out, fmt.Errorf("%w: expected 40-char BTIH hex, got %d", ErrInvalidLocator, len(clean))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 20 {
		return out, fmt.Errorf("%w: %v", ErrInvalidLocator, err)
	}
	copy(out[:], raw)
	return out, nil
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

// VerifiedTip records the latest verified anchor tip for a lineage or namespace.
type VerifiedTip struct {
	TxID     string
	Sequence uint32
}

// NamespaceTag derives the 8-byte Namespace Tag:
//
//	BLAKE3("oap-ns:" || slug_or_uri)[0..8]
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

// ComputeCommitmentDigest calculates the 32-byte recursive Commitment Digest D_N
// over the 160-byte preimage across all four v0.6 modes:
//
//	D_N = H("OAP-CHK-COMMIT-v0.5\x00" || ns_8 || u32be(seq_N) || D_{N-1} || prev_chain_txid_32 || state_root_N || payload_digest_N)
//
// For genesis (seq == 0), prevDigest and prevChainTxID MUST be 32 zero bytes.
func ComputeCommitmentDigest(
	alg crypto.HashAlg,
	ns [8]byte,
	seq uint32,
	prevDigest [32]byte,
	prevChainTxID [32]byte,
	stateSuperRoot [32]byte,
	payloadDigest [32]byte,
) ([32]byte, error) {
	var seqBE [4]byte
	binary.BigEndian.PutUint32(seqBE[:], seq)

	buf := make([]byte, 0, len(commitDomainPrefix)+8+4+32*4)
	buf = append(buf, commitDomainPrefix...)
	buf = append(buf, ns[:]...)
	buf = append(buf, seqBE[:]...)
	buf = append(buf, prevDigest[:]...)
	buf = append(buf, prevChainTxID[:]...)
	buf = append(buf, stateSuperRoot[:]...)
	buf = append(buf, payloadDigest[:]...)
	return crypto.Hash(alg, buf)
}

// EncodeOpReturnV06 serializes an OAP v0.6 ("OAP\x06") OP_RETURN payload:
// 80 bytes with "BTIH" + 20-byte infohash on modes 0x01 & 0x02, or 56 bytes
// without locator on modes 0x03 & 0x04.
func EncodeOpReturnV06(a Anchor) ([]byte, error) {
	a.Version = ProtocolVer06
	return EncodeOpReturn(a)
}

// EncodeOpReturn serializes an Anchor into its exact 56..80 byte OP_RETURN
// payload (defaulting to v0.5 unless a.Version == 0x06 or a.HasBTIHLocator).
func EncodeOpReturn(a Anchor) ([]byte, error) {
	switch a.Mode {
	case ModeFullCheckpoint, ModeIncrementalCheckpoint, ModePayloadBatch, ModeKeyLifecycle:
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidMode, uint8(a.Mode))
	}

	ver := a.Version
	if ver == 0 {
		if a.HasBTIHLocator {
			ver = ProtocolVer06
		} else {
			ver = ProtocolVer05
		}
	}
	if ver != ProtocolVer05 && ver != ProtocolVer06 {
		return nil, fmt.Errorf("%w: version 0x%02x", ErrInvalidMagic, ver)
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

	var tailBytes []byte
	if ver == ProtocolVer06 {
		if a.SlugHint != "" {
			return nil, fmt.Errorf("%w: v0.6 replaces ASCII slug tail with BTIH locator", ErrInvalidLocator)
		}
		switch a.Mode {
		case ModeFullCheckpoint, ModeIncrementalCheckpoint:
			if !a.HasBTIHLocator {
				return nil, fmt.Errorf("%w: v0.6 mode 0x%02x requires 20-byte BTIH locator", ErrInvalidLocator, uint8(a.Mode))
			}
			flags |= FlagHasLocator
			tailBytes = make([]byte, 24)
			copy(tailBytes[0:4], btihTagMagic[:])
			copy(tailBytes[4:24], a.BTIHLocator[:])
		case ModePayloadBatch, ModeKeyLifecycle:
			if a.HasBTIHLocator {
				return nil, fmt.Errorf("%w: v0.6 mode 0x%02x forbids locator tail", ErrInvalidLocator, uint8(a.Mode))
			}
		}
	} else {
		if a.SlugHint != "" {
			if len(a.SlugHint) > MaxSlugSize || !slugRegex.MatchString(a.SlugHint) {
				return nil, fmt.Errorf("%w: %q", ErrInvalidSlug, a.SlugHint)
			}
			flags |= FlagHasSlugHint
			tailBytes = []byte(a.SlugHint)
		}
	}

	out := make([]byte, MinPayloadSize+len(tailBytes))
	copy(out[0:3], oapMagic[:])
	out[3] = ver
	out[4] = uint8(a.Mode)
	out[5] = uint8(a.Domain)
	copy(out[6:14], a.NamespaceTag[:])
	binary.BigEndian.PutUint32(out[14:18], a.Sequence)
	binary.BigEndian.PutUint32(out[18:22], a.ItemCount)
	out[22] = uint8(hc)
	out[23] = flags
	copy(out[24:56], a.CommitmentDigest[:])
	if len(tailBytes) > 0 {
		copy(out[56:], tailBytes)
	}
	return out, nil
}

// DecodeOpReturnV06 strictly parses an OAP v0.6 ("OAP\x06") OP_RETURN data push,
// rejecting OAP\x05 or any non-v0.6 version bytes.
func DecodeOpReturnV06(payload []byte) (*Anchor, error) {
	a, err := DecodeOpReturn(payload)
	if err != nil {
		return nil, err
	}
	if a.Version != ProtocolVer06 {
		return nil, fmt.Errorf("%w: expected OAP\\x06, got 0x%02x", ErrInvalidMagic, a.Version)
	}
	return a, nil
}

// DecodeOpReturn parses a 56..80 byte raw OP_RETURN data push, dispatching by
// the first 4 bytes ("OAP\x05" vs "OAP\x06") without reinterpreting v0.5 slugs
// as v0.6 locators.
func DecodeOpReturn(payload []byte) (*Anchor, error) {
	if len(payload) < MinPayloadSize || len(payload) > MaxPayloadSize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidLength, len(payload))
	}
	if !bytes.Equal(payload[0:3], oapMagic[:]) {
		return nil, ErrInvalidMagic
	}
	ver := payload[3]
	if ver != ProtocolVer05 && ver != ProtocolVer06 {
		return nil, ErrInvalidMagic
	}

	flags := payload[23]
	if flags&0xF0 != 0 {
		return nil, fmt.Errorf("%w: 0x%02x", ErrReservedFlags, flags)
	}

	mode := PacketMode(payload[4])
	hc := HashCode(payload[22])
	alg, ok := hc.HashAlg()
	if ver == ProtocolVer06 && !ok {
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidHashAlg, uint8(hc))
	}

	var ns [8]byte
	copy(ns[:], payload[6:14])
	var digest [32]byte
	copy(digest[:], payload[24:56])

	out := &Anchor{
		Version:          ver,
		Mode:             mode,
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
	}

	if ver == ProtocolVer06 {
		hasLoc := (flags & FlagHasLocator) != 0
		switch mode {
		case ModeFullCheckpoint, ModeIncrementalCheckpoint:
			if !hasLoc || len(payload) != MaxPayloadSize || !bytes.Equal(payload[56:60], btihTagMagic[:]) {
				return nil, ErrInvalidLocator
			}
			out.HasBTIHLocator = true
			copy(out.BTIHLocator[:], payload[60:80])
		case ModePayloadBatch, ModeKeyLifecycle:
			if hasLoc || len(payload) != MinPayloadSize {
				return nil, ErrInvalidLocator
			}
		default:
			return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidMode, uint8(mode))
		}
		return out, nil
	}

	if (flags&FlagHasSlugHint) != 0 && len(payload) > MinPayloadSize {
		candidate := string(payload[MinPayloadSize:])
		if slugRegex.MatchString(candidate) {
			out.SlugHint = candidate
		}
	}
	return out, nil
}

// VerifyBatonLink classifies UTXO Baton continuity between the latest verified
// tip and an incoming OAP anchor transaction with zero off-chain I/O.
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
