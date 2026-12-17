// Package keyset implements OAP v0.5 Publisher Keyset Descriptor ID derivation,
// policy verification (hybrid_required, pq_only, classical_witness,
// classical_ephemeral), and deterministic classical_witness synthesis for
// bridged ecosystems.
package keyset

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
)

const keysetIDDomainPrefix = "OAP-KEYSET-ID-v0.5\x00"

var (
	ErrInvalidKeyset      = errors.New("oap/keyset: invalid keyset descriptor")
	ErrPublisherIDMismatch = errors.New("oap/keyset: genesis publisher_id does not match computed digest")
	ErrPolicyUnsatisfied  = errors.New("oap/keyset: signatures do not satisfy declared keyset policy")
)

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

// VerifyGenesis validates a signed Genesis Keyset (sequence == 0) JSON payload:
// strict JCS compliance, publisher_id derivation, and signature policy satisfaction.
func VerifyGenesis(rawKeysetJSON []byte) (*Descriptor, error) {
	if _, err := jcs.Canonicalize(rawKeysetJSON); err != nil {
		return nil, err
	}
	var desc Descriptor
	if err := json.Unmarshal(rawKeysetJSON, &desc); err != nil {
		return nil, err
	}
	if desc.OAPVersion != "0.5" || desc.Type != "keyset" || desc.Sequence != 0 {
		return nil, fmt.Errorf("%w: expected v0.5 genesis keyset (sequence 0)", ErrInvalidKeyset)
	}
	wantPubID, err := ComputeGenesisPublisherID(rawKeysetJSON)
	if err != nil {
		return nil, err
	}
	if desc.PublisherID != wantPubID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrPublisherIDMismatch, desc.PublisherID, wantPubID)
	}
	if err := VerifyRecordSignatures(&desc, "keyset", rawKeysetJSON); err != nil {
		return nil, err
	}
	return &desc, nil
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
