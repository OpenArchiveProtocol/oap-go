// Package crypto implements OAP v0.5 Tier-1 hash agility (blake3, sha256,
// sha3-256), post-quantum and classical signature algorithms (ed25519,
// ml-dsa-65, slh-dsa-sha2-128s, secp256k1-schnorr), cold recovery key
// commitments, and Strict No-Downgrade keyset policy validation.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/zeebo/blake3"
)

// HashAlg identifies an OAP v0.5 Tier-1 cryptographic hash algorithm.
type HashAlg string

const (
	HashBLAKE3   HashAlg = "blake3"
	HashSHA256   HashAlg = "sha256"
	HashSHA3_256 HashAlg = "sha3-256"
)

// SigAlg identifies an OAP v0.5 cryptographic signature algorithm.
type SigAlg string

const (
	SigEd25519          SigAlg = "ed25519"
	SigMLDSA65          SigAlg = "ml-dsa-65"
	SigSLHDSASHA2_128s  SigAlg = "slh-dsa-sha2-128s"
	SigSecp256k1Schnorr SigAlg = "secp256k1-schnorr"
	SigFNDSA512         SigAlg = "fn-dsa-512" // Reserved in v0.5; emission forbidden.
)

// Policy identifies a publisher keyset signing policy.
type Policy string

const (
	PolicyHybridRequired     Policy = "hybrid_required"
	PolicyPQOnly             Policy = "pq_only"
	PolicyClassicalWitness   Policy = "classical_witness"
	PolicyClassicalEphemeral Policy = "classical_ephemeral"
)

// Exact key and signature byte lengths mandated by OAP Core v0.5 Section 5.1.
const (
	Ed25519PublicKeySize  = ed25519.PublicKeySize  // 32
	Ed25519PrivateKeySize = ed25519.PrivateKeySize // 64
	Ed25519SignatureSize  = ed25519.SignatureSize  // 64

	MLDSA65PublicKeySize  = mldsa65.PublicKeySize  // 1952
	MLDSA65PrivateKeySize = mldsa65.PrivateKeySize // 4032
	MLDSA65SignatureSize  = mldsa65.SignatureSize  // 3309

	SLHDSA128sPublicKeySize  = 32
	SLHDSA128sPrivateKeySize = 64
	SLHDSA128sSignatureSize  = 7856

	BIP340PublicKeySize  = schnorr.PubKeyBytesLen // 32 (x-only)
	BIP340PrivateKeySize = btcec.PrivKeyBytesLen  // 32
	BIP340SignatureSize  = schnorr.SignatureSize  // 64
)

const recoveryKeyDomainPrefix = "OAP-REC-KEY-v0.5\x00"

var (
	ErrUnsupportedHashAlg     = errors.New("oap/crypto: unsupported hash algorithm")
	ErrUnsupportedSigAlg      = errors.New("oap/crypto: unsupported signature algorithm")
	ErrAlgorithmReservedInV05 = errors.New("oap/crypto: fn-dsa-512 is reserved and forbidden in OAP v0.5")
	ErrInvalidHexDigest       = errors.New("oap/crypto: digest must be 64 lowercase hex characters")
	ErrInvalidKeySize         = errors.New("oap/crypto: invalid key byte size")
	ErrInvalidSignatureSize   = errors.New("oap/crypto: invalid signature byte size")
	ErrVerificationFailed     = errors.New("oap/crypto: signature verification failed")
	ErrPolicyDowngrade        = errors.New("oap/crypto: illegal downgrade from post-quantum keyset policy")
	ErrRecoveryMismatch       = errors.New("oap/crypto: recovery key does not match dual pre-commitments")
)

// NewHasher returns a streaming hash.Hash for a Tier-1 OAP hash algorithm.
func NewHasher(alg HashAlg) (hash.Hash, error) {
	switch alg {
	case HashBLAKE3:
		return blake3.New(), nil
	case HashSHA256:
		return sha256.New(), nil
	case HashSHA3_256:
		return sha3.New256(), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedHashAlg, alg)
	}
}

// Hash computes a 32-byte digest over data using alg.
func Hash(alg HashAlg, data []byte) ([32]byte, error) {
	switch alg {
	case HashBLAKE3:
		return blake3.Sum256(data), nil
	case HashSHA256:
		return sha256.Sum256(data), nil
	case HashSHA3_256:
		return sha3.Sum256(data), nil
	default:
		return [32]byte{}, fmt.Errorf("%w: %q", ErrUnsupportedHashAlg, alg)
	}
}

// FormatDigest formats a 32-byte digest as "<alg>:<64-lowercase-hex>".
func FormatDigest(alg HashAlg, digest [32]byte) string {
	return string(alg) + ":" + hex.EncodeToString(digest[:])
}

// ParseLowerHex32 parses a strict 64-character lowercase hex string into 32 bytes.
func ParseLowerHex32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, ErrInvalidHexDigest
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return out, ErrInvalidHexDigest
		}
	}
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		return out, ErrInvalidHexDigest
	}
	return out, nil
}

// ParseDigest parses "<alg>:<64-lowercase-hex>" and validates alg.
func ParseDigest(tagged string) (HashAlg, [32]byte, error) {
	idx := strings.IndexByte(tagged, ':')
	if idx <= 0 {
		return "", [32]byte{}, ErrInvalidHexDigest
	}
	alg := HashAlg(tagged[:idx])
	switch alg {
	case HashBLAKE3, HashSHA256, HashSHA3_256:
	default:
		return "", [32]byte{}, fmt.Errorf("%w: %q", ErrUnsupportedHashAlg, alg)
	}
	sum, err := ParseLowerHex32(tagged[idx+1:])
	if err != nil {
		return "", [32]byte{}, err
	}
	return alg, sum, nil
}

// GenerateKeyPair generates a raw public/private keypair for sigAlg.
// If rng is nil, crypto/rand.Reader is used.
func GenerateKeyPair(sigAlg SigAlg, rng io.Reader) (pubKey []byte, privKey []byte, err error) {
	if rng == nil {
		rng = rand.Reader
	}
	switch sigAlg {
	case SigEd25519:
		pub, priv, err := ed25519.GenerateKey(rng)
		if err != nil {
			return nil, nil, err
		}
		return []byte(pub), []byte(priv), nil

	case SigMLDSA65:
		pub, priv, err := mldsa65.GenerateKey(rng)
		if err != nil {
			return nil, nil, err
		}
		pubBytes, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pubBytes, privBytes, nil

	case SigSLHDSASHA2_128s:
		pub, priv, err := slhdsa.GenerateKey(rng, slhdsa.SHA2_128s)
		if err != nil {
			return nil, nil, err
		}
		pubBytes, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := priv.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		return pubBytes, privBytes, nil

	case SigSecp256k1Schnorr:
		var seed [BIP340PrivateKeySize]byte
		if _, err := io.ReadFull(rng, seed[:]); err != nil {
			return nil, nil, err
		}
		priv, pub := btcec.PrivKeyFromBytes(seed[:])
		xOnlyPub := schnorr.SerializePubKey(pub)
		return xOnlyPub, priv.Serialize(), nil

	case SigFNDSA512:
		return nil, nil, ErrAlgorithmReservedInV05

	default:
		return nil, nil, fmt.Errorf("%w: %q", ErrUnsupportedSigAlg, sigAlg)
	}
}

// Sign signs msg (typically an OAP domain-separated SigningInput) using sigAlg.
// For secp256k1-schnorr (BIP-340), which requires a 32-byte message digest,
// Sign hashes msg with SHA-256 before producing the 64-byte BIP-340 signature.
func Sign(sigAlg SigAlg, privKey []byte, msg []byte) ([]byte, error) {
	switch sigAlg {
	case SigEd25519:
		if len(privKey) != Ed25519PrivateKeySize {
			return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(privKey), Ed25519PrivateKeySize)
		}
		return ed25519.Sign(ed25519.PrivateKey(privKey), msg), nil

	case SigMLDSA65:
		if len(privKey) != MLDSA65PrivateKeySize {
			return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(privKey), MLDSA65PrivateKeySize)
		}
		var sk mldsa65.PrivateKey
		if err := sk.UnmarshalBinary(privKey); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		sig := make([]byte, MLDSA65SignatureSize)
		if err := mldsa65.SignTo(&sk, msg, nil, false, sig); err != nil {
			return nil, err
		}
		return sig, nil

	case SigSLHDSASHA2_128s:
		if len(privKey) != SLHDSA128sPrivateKeySize {
			return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(privKey), SLHDSA128sPrivateKeySize)
		}
		sk := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
		if err := sk.UnmarshalBinary(privKey); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		sig, err := slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(msg), nil)
		if err != nil {
			return nil, err
		}
		return sig, nil

	case SigSecp256k1Schnorr:
		if len(privKey) != BIP340PrivateKeySize {
			return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(privKey), BIP340PrivateKeySize)
		}
		sk, _ := btcec.PrivKeyFromBytes(privKey)
		digest := sha256.Sum256(msg)
		sig, err := schnorr.Sign(sk, digest[:])
		if err != nil {
			return nil, err
		}
		return sig.Serialize(), nil

	case SigFNDSA512:
		return nil, ErrAlgorithmReservedInV05

	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedSigAlg, sigAlg)
	}
}

// Verify checks a signature over msg with strict upfront public-key and
// signature byte-size enforcement.
func Verify(sigAlg SigAlg, pubKey []byte, msg []byte, sig []byte) error {
	switch sigAlg {
	case SigEd25519:
		if len(pubKey) != Ed25519PublicKeySize {
			return fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(pubKey), Ed25519PublicKeySize)
		}
		if len(sig) != Ed25519SignatureSize {
			return fmt.Errorf("%w: got %d, want %d", ErrInvalidSignatureSize, len(sig), Ed25519SignatureSize)
		}
		if !ed25519.Verify(ed25519.PublicKey(pubKey), msg, sig) {
			return ErrVerificationFailed
		}
		return nil

	case SigMLDSA65:
		if len(pubKey) != MLDSA65PublicKeySize {
			return fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(pubKey), MLDSA65PublicKeySize)
		}
		if len(sig) != MLDSA65SignatureSize {
			return fmt.Errorf("%w: got %d, want %d", ErrInvalidSignatureSize, len(sig), MLDSA65SignatureSize)
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		if !mldsa65.Verify(&pk, msg, nil, sig) {
			return ErrVerificationFailed
		}
		return nil

	case SigSLHDSASHA2_128s:
		if len(pubKey) != SLHDSA128sPublicKeySize {
			return fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(pubKey), SLHDSA128sPublicKeySize)
		}
		if len(sig) != SLHDSA128sSignatureSize {
			return fmt.Errorf("%w: got %d, want %d", ErrInvalidSignatureSize, len(sig), SLHDSA128sSignatureSize)
		}
		pk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
		}
		if !slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, nil) {
			return ErrVerificationFailed
		}
		return nil

	case SigSecp256k1Schnorr:
		digest := sha256.Sum256(msg)
		return VerifySchnorrDigest32(pubKey, digest, sig)

	case SigFNDSA512:
		return ErrAlgorithmReservedInV05

	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedSigAlg, sigAlg)
	}
}

// VerifySchnorrDigest32 verifies a 64-byte BIP-340 Schnorr signature against a
// 32-byte x-only secp256k1 public key and a pre-hashed 32-byte digest (used
// directly for NIP-01 Nostr event IDs such as kind:2003 bridge events).
func VerifySchnorrDigest32(xOnlyPubKey []byte, digest32 [32]byte, sigBytes []byte) error {
	if len(xOnlyPubKey) != BIP340PublicKeySize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(xOnlyPubKey), BIP340PublicKeySize)
	}
	if len(sigBytes) != BIP340SignatureSize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidSignatureSize, len(sigBytes), BIP340SignatureSize)
	}
	pk, err := schnorr.ParsePubKey(xOnlyPubKey)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
	}
	parsedSig, err := schnorr.ParseSignature(sigBytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrVerificationFailed, err)
	}
	if !parsedSig.Verify(digest32[:], pk) {
		return ErrVerificationFailed
	}
	return nil
}

// ComputeRecoveryCommitments computes the dual BLAKE3 + SHA3-256 cold recovery
// commitments over "OAP-REC-KEY-v0.5\x00" || rawSLHDSAPubKey.
func ComputeRecoveryCommitments(rawPubKey []byte) (blake3Hex string, sha3Hex string, err error) {
	if len(rawPubKey) != SLHDSA128sPublicKeySize {
		return "", "", fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(rawPubKey), SLHDSA128sPublicKeySize)
	}
	preimage := make([]byte, len(recoveryKeyDomainPrefix)+len(rawPubKey))
	copy(preimage, recoveryKeyDomainPrefix)
	copy(preimage[len(recoveryKeyDomainPrefix):], rawPubKey)

	b3 := blake3.Sum256(preimage)
	s3 := sha3.Sum256(preimage)
	return hex.EncodeToString(b3[:]), hex.EncodeToString(s3[:]), nil
}

// VerifyRecoveryCommitments checks a revealed slh-dsa-sha2-128s public key
// against both pre-committed lowercase hex digests in constant time.
func VerifyRecoveryCommitments(rawPubKey []byte, expectedBlake3Hex, expectedSha3Hex string) error {
	if _, err := ParseLowerHex32(expectedBlake3Hex); err != nil {
		return err
	}
	if _, err := ParseLowerHex32(expectedSha3Hex); err != nil {
		return err
	}
	gotB3, gotS3, err := ComputeRecoveryCommitments(rawPubKey)
	if err != nil {
		return err
	}
	okB3 := subtle.ConstantTimeCompare([]byte(gotB3), []byte(expectedBlake3Hex)) == 1
	okS3 := subtle.ConstantTimeCompare([]byte(gotS3), []byte(expectedSha3Hex)) == 1
	if !okB3 || !okS3 {
		return ErrRecoveryMismatch
	}
	return nil
}

// ValidatePolicyRotation enforces OAP Core v0.5 Section 5.3's Strict
// No-Downgrade Rule across keyset rotations.
func ValidatePolicyRotation(prevPolicy, nextPolicy Policy) error {
	isPrevPQ := prevPolicy == PolicyHybridRequired || prevPolicy == PolicyPQOnly
	isNextPQ := nextPolicy == PolicyHybridRequired || nextPolicy == PolicyPQOnly
	if isPrevPQ && !isNextPQ {
		return fmt.Errorf("%w: %s -> %s", ErrPolicyDowngrade, prevPolicy, nextPolicy)
	}
	return nil
}
