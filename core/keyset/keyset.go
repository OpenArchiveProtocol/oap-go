// Package keyset implements OAP v0.5/v0.6 Publisher Keyset Descriptor ID
// derivation, policy verification (hybrid_required, pq_only, classical_witness,
// classical_ephemeral), routine and cold-recovery keyset rotation verification,
// and deterministic classical_witness synthesis for bridged ecosystems.
package keyset

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
)

const (
	keysetIDDomainPrefix     = "OAP-KEYSET-ID-v0.5\x00"
	keysetAnchorDomainPrefix = "OAP-KEYSET-v0.5\x00"
)

var (
	ErrInvalidKeyset       = errors.New("oap/keyset: invalid keyset descriptor")
	ErrPublisherIDMismatch = errors.New("oap/keyset: genesis publisher_id does not match computed digest")
	ErrPolicyUnsatisfied   = errors.New("oap/keyset: signatures do not satisfy declared keyset policy")
	ErrPolicyDowngrade     = errors.New("oap/keyset: strict no-downgrade policy violation")
	ErrInvalidRotation     = errors.New("oap/keyset: keyset rotation failed predecessor or recovery verification")
)

// KeySigner pairs a key_id and signature algorithm with a private key.
type KeySigner struct {
	KeyID   string
	Alg     crypto.SigAlg
	PrivKey []byte
}

// KeyEntry represents one public key inside a Publisher Keyset.
type KeyEntry struct {
	KeyID  string        `json:"key_id"`
	Alg    crypto.SigAlg `json:"alg"`
	Usage  []string      `json:"usage"`
	PubKey string        `json:"pubkey"` // lowercase hex
}

// RecoveryCommitments commits to an unexposed cold slh-dsa-sha2-128s public key.
type RecoveryCommitments struct {
	Alg     crypto.SigAlg `json:"alg"`
	BLAKE3  string        `json:"blake3"`
	SHA3256 string        `json:"sha3_256"`
}

// Signature represents one detached signature entry attached to an OAP object.
type Signature struct {
	KeyID string        `json:"key_id"`
	Alg   crypto.SigAlg `json:"alg"`
	Sig   string        `json:"sig"` // lowercase hex
}

// Descriptor models an OAP v0.5 Publisher Keyset Descriptor.
type Descriptor struct {
	OAPVersion              string               `json:"oap_version"`
	Type                    string               `json:"type"`
	PublisherID             string               `json:"publisher_id,omitempty"`
	Sequence                uint64               `json:"sequence"`
	PrevKeysetDigest        *string              `json:"prev_keyset_digest,omitempty"`
	Policy                  crypto.Policy        `json:"policy"`
	CreatedAt               int64                `json:"created_at"`
	Keys                    []KeyEntry           `json:"keys"`
	NextRecoveryCommitments *RecoveryCommitments `json:"next_recovery_commitments,omitempty"`
	Signatures              []Signature          `json:"signatures,omitempty"`
}

// ComputeGenesisPublisherID derives "oap-pub:blake3:<hex>" from a sequence == 0
// keyset JSON payload (stripping top-level "publisher_id" and "signatures").
func ComputeGenesisPublisherID(rawKeysetJSON []byte) (string, error) {
	canonicalUnsigned, err := jcs.StripFieldsAndCanonicalize(rawKeysetJSON, "publisher_id", "signatures")
	if err != nil {
		return "", err
	}
	preimage := make([]byte, len(keysetIDDomainPrefix)+len(canonicalUnsigned))
	copy(preimage, keysetIDDomainPrefix)
	copy(preimage[len(keysetIDDomainPrefix):], canonicalUnsigned)
	sum, err := crypto.Hash(crypto.HashBLAKE3, preimage)
	if err != nil {
		return "", err
	}
	return "oap-pub:blake3:" + hex.EncodeToString(sum[:]), nil
}

// ComputeKeysetAnchorDigest computes H("OAP-KEYSET-v0.5\x00" || JCS(rawKeysetJSON)),
// used both for prev_keyset_digest chaining (with BLAKE3) and for Mode 0x04
// Bitcoin key-lifecycle commitment payload B_N under hash selector H.
func ComputeKeysetAnchorDigest(alg crypto.HashAlg, rawKeysetJSON []byte) ([32]byte, error) {
	var zero [32]byte
	canon, err := jcs.Canonicalize(rawKeysetJSON)
	if err != nil {
		return zero, err
	}
	preimage := make([]byte, len(keysetAnchorDomainPrefix)+len(canon))
	copy(preimage, keysetAnchorDomainPrefix)
	copy(preimage[len(keysetAnchorDomainPrefix):], canon)
	return crypto.Hash(alg, preimage)
}

// ComputeKeysetDigest returns "blake3:<64-lowercase-hex>" for prev_keyset_digest.
func ComputeKeysetDigest(rawKeysetJSON []byte) (string, error) {
	sum, err := ComputeKeysetAnchorDigest(crypto.HashBLAKE3, rawKeysetJSON)
	if err != nil {
		return "", err
	}
	return "blake3:" + hex.EncodeToString(sum[:]), nil
}

// SignGenesis populates OAPVersion, Type, Sequence=0, PublisherID, and
// Signatures on desc, returning canonical JCS bytes.
func SignGenesis(desc *Descriptor, signers ...KeySigner) ([]byte, error) {
	cp := *desc
	cp.OAPVersion = "0.5"
	cp.Type = "keyset"
	cp.Sequence = 0
	cp.PublisherID = ""
	cp.Signatures = nil

	unsigned, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	pubID, err := ComputeGenesisPublisherID(unsigned)
	if err != nil {
		return nil, err
	}
	cp.PublisherID = pubID
	return signKeysetDescriptor(&cp, signers...)
}

// SignRotation signs a sequence N+1 keyset descriptor authorized by signers
// (either active keys from prevKSJSON or the revealed cold recovery key).
func SignRotation(prevKSJSON []byte, next *Descriptor, signers ...KeySigner) ([]byte, error) {
	var prev Descriptor
	if err := json.Unmarshal(prevKSJSON, &prev); err != nil {
		return nil, err
	}
	prevDigest, err := ComputeKeysetDigest(prevKSJSON)
	if err != nil {
		return nil, err
	}
	cp := *next
	cp.OAPVersion = "0.5"
	cp.Type = "keyset"
	cp.PublisherID = prev.PublisherID
	cp.Sequence = prev.Sequence + 1
	cp.PrevKeysetDigest = &prevDigest
	cp.Signatures = nil
	return signKeysetDescriptor(&cp, signers...)
}

func signKeysetDescriptor(cp *Descriptor, signers ...KeySigner) ([]byte, error) {
	if len(signers) == 0 {
		return nil, ErrPolicyUnsatisfied
	}
	withID, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	sigIn, err := jcs.SigningInput("keyset", withID)
	if err != nil {
		return nil, err
	}
	sigs := make([]Signature, 0, len(signers))
	for _, s := range signers {
		rawSig, err := crypto.Sign(s.Alg, s.PrivKey, sigIn)
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, Signature{
			KeyID: s.KeyID,
			Alg:   s.Alg,
			Sig:   hex.EncodeToString(rawSig),
		})
	}
	cp.Signatures = sigs
	finalRaw, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(finalRaw)
}

// VerifyGenesis validates a Genesis Keyset (sequence == 0) JSON payload:
// strict JCS compliance, key algorithm hygiene, publisher_id derivation, and
// signature policy satisfaction (or deterministic hash identity for unsigned
// bridged classical_witness genesis keysets at created_at == 0).
func VerifyGenesis(rawKeysetJSON []byte) (*Descriptor, error) {
	if _, err := jcs.Canonicalize(rawKeysetJSON); err != nil {
		return nil, err
	}
	var desc Descriptor
	if err := json.Unmarshal(rawKeysetJSON, &desc); err != nil {
		return nil, err
	}
	if desc.OAPVersion != "0.5" || desc.Type != "keyset" || desc.Sequence != 0 || len(desc.Keys) == 0 {
		return nil, fmt.Errorf("%w: expected v0.5 genesis keyset (sequence 0)", ErrInvalidKeyset)
	}
	if err := validateKeyEntries(desc.Keys); err != nil {
		return nil, err
	}
	wantPubID, err := ComputeGenesisPublisherID(rawKeysetJSON)
	if err != nil {
		return nil, err
	}
	if desc.PublisherID != wantPubID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrPublisherIDMismatch, desc.PublisherID, wantPubID)
	}
	if desc.Policy == crypto.PolicyClassicalWitness && desc.CreatedAt == 0 && len(desc.Signatures) == 0 {
		return &desc, nil
	}
	if err := VerifyRecordSignatures(&desc, "keyset", rawKeysetJSON); err != nil {
		return nil, err
	}
	return &desc, nil
}

// VerifyRotation validates a sequence N+1 keyset against its verified sequence N
// predecessor, enforcing publisher_id continuity, sequence == prev.Sequence+1,
// prev_keyset_digest matching, Strict No-Downgrade, and authorization by either
// prev's active keys or prev.NextRecoveryCommitments (cold SLH-DSA recovery).
func VerifyRotation(prevKSJSON []byte, nextKSJSON []byte) (*Descriptor, error) {
	desc, _, err := verifyRotationWithTier(prevKSJSON, nextKSJSON)
	return desc, err
}

// IsColdRecoveryRotation reports whether nextKSJSON is a valid rotation of
// prevKSJSON authorized specifically by the pre-committed cold slh-dsa-sha2-128s
// recovery key (rather than prev's active hot keyset).
func IsColdRecoveryRotation(prevKSJSON []byte, nextKSJSON []byte) bool {
	_, cold, err := verifyRotationWithTier(prevKSJSON, nextKSJSON)
	return err == nil && cold
}

func verifyRotationWithTier(prevKSJSON []byte, nextKSJSON []byte) (*Descriptor, bool, error) {
	if _, err := jcs.Canonicalize(nextKSJSON); err != nil {
		return nil, false, err
	}
	var prev, next Descriptor
	if err := json.Unmarshal(prevKSJSON, &prev); err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal(nextKSJSON, &next); err != nil {
		return nil, false, err
	}
	if next.OAPVersion != "0.5" || next.Type != "keyset" || len(next.Keys) == 0 {
		return nil, false, ErrInvalidKeyset
	}
	if err := validateKeyEntries(next.Keys); err != nil {
		return nil, false, err
	}
	if next.PublisherID != prev.PublisherID || next.Sequence != prev.Sequence+1 {
		return nil, false, fmt.Errorf("%w: got (%s, seq %d), want (%s, seq %d)",
			ErrInvalidRotation, next.PublisherID, next.Sequence, prev.PublisherID, prev.Sequence+1)
	}
	if next.PrevKeysetDigest != nil && *next.PrevKeysetDigest != "" {
		wantPrevDigest, err := ComputeKeysetDigest(prevKSJSON)
		if err != nil {
			return nil, false, err
		}
		if *next.PrevKeysetDigest != wantPrevDigest {
			return nil, false, fmt.Errorf("%w: prev_keyset_digest %s != %s", ErrInvalidRotation, *next.PrevKeysetDigest, wantPrevDigest)
		}
	}
	if err := crypto.ValidatePolicyRotation(prev.Policy, next.Policy); err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrPolicyDowngrade, err)
	}

	// Path 1: Emergency cold recovery via revealed SLH-DSA key committed in prev.NextRecoveryCommitments
	// (checked first so cold recovery rotations are accurately tagged even if co-signed).
	if prev.NextRecoveryCommitments != nil {
		rec := prev.NextRecoveryCommitments
		sigIn, err := jcs.SigningInput("keyset", nextKSJSON)
		if err != nil {
			return nil, false, err
		}
		nextKeyByID := make(map[string]KeyEntry, len(next.Keys))
		for _, k := range next.Keys {
			nextKeyByID[k.KeyID] = k
		}
		for _, s := range next.Signatures {
			if s.Alg != rec.Alg {
				continue
			}
			ke, ok := nextKeyByID[s.KeyID]
			if !ok || ke.Alg != rec.Alg {
				continue
			}
			pubBytes, err := decodeLowerHex(ke.PubKey)
			if err != nil {
				continue
			}
			if err := crypto.VerifyRecoveryCommitments(pubBytes, rec.BLAKE3, rec.SHA3256); err != nil {
				continue
			}
			sigBytes, err := decodeLowerHex(s.Sig)
			if err != nil {
				continue
			}
			if err := crypto.Verify(s.Alg, pubBytes, sigIn, sigBytes); err == nil {
				return &next, true, nil
			}
		}
	}

	// Path 2: Authorized by predecessor's active keyset satisfying prev.Policy.
	if err := VerifyRecordSignatures(&prev, "keyset", nextKSJSON); err == nil {
		return &next, false, nil
	}

	return nil, false, ErrInvalidRotation
}

func validateKeyEntries(keys []KeyEntry) error {
	seenIDs := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if k.KeyID == "" {
			return ErrInvalidKeyset
		}
		if _, dup := seenIDs[k.KeyID]; dup {
			return fmt.Errorf("%w: duplicate key_id %q", ErrInvalidKeyset, k.KeyID)
		}
		seenIDs[k.KeyID] = struct{}{}
		switch k.Alg {
		case crypto.SigEd25519, crypto.SigMLDSA65, crypto.SigSLHDSASHA2_128s, crypto.SigSecp256k1Schnorr:
		case crypto.SigFNDSA512:
			return crypto.ErrAlgorithmReservedInV05
		default:
			return fmt.Errorf("%w: %q", crypto.ErrUnsupportedSigAlg, k.Alg)
		}
		if _, err := decodeLowerHex(k.PubKey); err != nil {
			return err
		}
	}
	return nil
}

// VerifyRecordSignatures checks that rawRecordJSON carries valid signatures from
// keys in desc satisfying desc.Policy.
func VerifyRecordSignatures(desc *Descriptor, recordType string, rawRecordJSON []byte) error {
	signingInput, err := jcs.SigningInput(recordType, rawRecordJSON)
	if err != nil {
		return err
	}
	var holder struct {
		Signatures []Signature `json:"signatures"`
	}
	if err := json.Unmarshal(rawRecordJSON, &holder); err != nil {
		return err
	}
	if len(holder.Signatures) == 0 {
		return ErrPolicyUnsatisfied
	}

	keyByID := make(map[string]KeyEntry, len(desc.Keys))
	for _, k := range desc.Keys {
		keyByID[k.KeyID] = k
	}

	hasValidClassical := false
	hasValidPQ := false

	for _, s := range holder.Signatures {
		ke, ok := keyByID[s.KeyID]
		if !ok || ke.Alg != s.Alg {
			return fmt.Errorf("%w: unknown or mismatched key_id %q", ErrInvalidKeyset, s.KeyID)
		}
		pubBytes, err := decodeLowerHex(ke.PubKey)
		if err != nil {
			return err
		}
		sigBytes, err := decodeLowerHex(s.Sig)
		if err != nil {
			return err
		}
		if err := crypto.Verify(s.Alg, pubBytes, signingInput, sigBytes); err != nil {
			return err
		}
		switch s.Alg {
		case crypto.SigEd25519, crypto.SigSecp256k1Schnorr:
			hasValidClassical = true
		case crypto.SigMLDSA65, crypto.SigSLHDSASHA2_128s:
			hasValidPQ = true
		}
	}

	switch desc.Policy {
	case crypto.PolicyHybridRequired:
		if !hasValidClassical || !hasValidPQ {
			return fmt.Errorf("%w: hybrid_required needs both classical and post-quantum signatures", ErrPolicyUnsatisfied)
		}
	case crypto.PolicyPQOnly:
		if !hasValidPQ {
			return fmt.Errorf("%w: pq_only requires a post-quantum signature", ErrPolicyUnsatisfied)
		}
	case crypto.PolicyClassicalWitness:
		if !hasValidClassical {
			return fmt.Errorf("%w: classical_witness requires a classical signature", ErrPolicyUnsatisfied)
		}
	case crypto.PolicyClassicalEphemeral:
		if recordType != "location" && recordType != "keyset" {
			return fmt.Errorf("%w: classical_ephemeral cannot sign %s records", ErrPolicyUnsatisfied, recordType)
		}
		if !hasValidClassical {
			return ErrPolicyUnsatisfied
		}
	default:
		return fmt.Errorf("%w: unknown policy %q", ErrInvalidKeyset, desc.Policy)
	}
	return nil
}

// SynthesizeClassicalWitnessID deterministically computes the OAP publisher_id
// ("oap-pub:blake3:<hex>") for a bridged classical witness public key (such as
// a Nostr BIP-340 x-only pubkey at created_at = 0) without requiring the
// external witness to hold a new OAP private key.
func SynthesizeClassicalWitnessID(alg crypto.SigAlg, rawPubKey []byte) (string, []byte, error) {
	desc := Descriptor{
		OAPVersion: "0.5",
		Type:       "keyset",
		Sequence:   0,
		Policy:     crypto.PolicyClassicalWitness,
		CreatedAt:  0,
		Keys: []KeyEntry{
			{
				KeyID:  "bridge-0",
				Alg:    alg,
				Usage:  []string{"sign_manifest", "sign_event", "sign_location"},
				PubKey: hex.EncodeToString(rawPubKey),
			},
		},
	}
	raw, err := json.Marshal(desc)
	if err != nil {
		return "", nil, err
	}
	pubID, err := ComputeGenesisPublisherID(raw)
	if err != nil {
		return "", nil, err
	}
	desc.PublisherID = pubID
	withID, err := json.Marshal(desc)
	if err != nil {
		return "", nil, err
	}
	canonical, err := jcs.Canonicalize(withID)
	if err != nil {
		return "", nil, err
	}
	return pubID, canonical, nil
}

func decodeLowerHex(s string) ([]byte, error) {
	if len(s) == 0 || len(s)%2 != 0 {
		return nil, ErrInvalidKeyset
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, fmt.Errorf("%w: non-lowercase hex", ErrInvalidKeyset)
		}
	}
	return hex.DecodeString(s)
}
