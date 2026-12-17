// Package nostrface implements the zero-download NIP-35 kind:2003 -> OAP v0.5
// bridge (oap.nostr@1.0), NIP-01 event ID & BIP-340 Schnorr verification, and
// NIP-19 Bech32 (npub / nsec) key encoding.
package nostrface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/keyset"
)

const KindTorrent = 2003

var (
	ErrInvalidNostrEvent = errors.New("oap/nostrface: invalid NIP-01 kind:2003 event")
	ErrEventIDMismatch   = errors.New("oap/nostrface: NIP-01 event id does not match SHA-256 commitment")
)

// NostrEvent represents a signed NIP-01 Nostr event.
type NostrEvent struct {
	ID        string     `json:"id"`
	PubKey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

// BridgedResult captures the OAP v0.5 records synthesized from a NIP-35
// kind:2003 event without downloading the underlying artifact bytes.
type BridgedResult struct {
	PublisherID       string
	GenesisKeysetJCS  []byte
	LogicalItemID     string
	Title             string
	UpstreamRevision  string
	CanonicalRootName string
	InfoHashV1        string
	InfoHashV2        string
	OAPContentID      string           // Resolved from explicit ["i", "oap:..."] or complete FileTree
	Trackers          []string
	WebSeeds          []string
	Tree              *filetree.Result // Non-nil when all files are present in tags with SHA-256 digests
	MissingFileHashes []string         // Paths of files lacking SHA-256 tags in kind:2003
}

// VerifyNIP01Event checks that ev.Kind == 2003, recomputes the canonical NIP-01
// SHA-256 event commitment [0, pubkey, created_at, kind, tags, content], and
// verifies the 64-byte BIP-340 Schnorr signature.
func VerifyNIP01Event(ev *NostrEvent) error {
	if ev == nil || ev.Kind != KindTorrent {
		return fmt.Errorf("%w: expected kind 2003", ErrInvalidNostrEvent)
	}
	wantID, err := crypto.ParseLowerHex32(ev.ID)
	if err != nil {
		return fmt.Errorf("%w: bad event id: %v", ErrInvalidNostrEvent, err)
	}
	pubBytes, err := hex.DecodeString(ev.PubKey)
	if err != nil || len(pubBytes) != crypto.BIP340PublicKeySize {
		return fmt.Errorf("%w: bad 32-byte x-only pubkey", ErrInvalidNostrEvent)
	}
	sigBytes, err := hex.DecodeString(ev.Sig)
	if err != nil || len(sigBytes) != crypto.BIP340SignatureSize {
		return fmt.Errorf("%w: bad 64-byte schnorr sig", ErrInvalidNostrEvent)
	}

	commitmentPayload, err := serializeNIP01Commitment(ev)
	if err != nil {
		return err
	}
	computedID := sha256.Sum256(commitmentPayload)
	if computedID != wantID {
		return fmt.Errorf("%w: computed %x != %s", ErrEventIDMismatch, computedID, ev.ID)
	}
	return crypto.VerifySchnorrDigest32(pubBytes, computedID, sigBytes)
}

func serializeNIP01Commitment(ev *NostrEvent) ([]byte, error) {
	tags := ev.Tags
	if tags == nil {
		tags = [][]string{}
	}
	arr := []any{0, ev.PubKey, ev.CreatedAt, ev.Kind, tags, ev.Content}
	// Go's encoding/json escapes '<', '>', '&' by default, whereas NIP-01
	// specifies standard JSON serialization without HTML escaping.
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(arr); err != nil {
		return nil, err
	}
	s := strings.TrimSuffix(sb.String(), "\n")
	return []byte(s), nil
}

// BridgeKind2003 verifies a NIP-35 kind:2003 event (supporting both NostrFace
// ["file", path, size] + ["sha256", path, hex] tags and OpenFace 5-element
// ["file", path, size, btmh_pieces_root, sha256] tags) and converts it into a
// deterministic classical_witness OAP publisher identity, FileTree, and
// decoupled distribution metadata.
//
// Optional supplementalSHA256 supplies SHA-256 hex digests for small non-LFS
// files (such as ".gitattributes") when omitted from legacy kind:2003 events.
func BridgeKind2003(ev *NostrEvent, supplementalSHA256 map[string]string) (*BridgedResult, error) {
	if err := VerifyNIP01Event(ev); err != nil {
		return nil, err
	}
	pubBytes, _ := hex.DecodeString(ev.PubKey)
	pubID, keysetJCS, err := keyset.SynthesizeClassicalWitnessID(crypto.SigSecp256k1Schnorr, pubBytes)
	if err != nil {
		return nil, err
	}

	type rawFile struct {
		path       string
		size       uint64
		sha256Hex  string
		piecesRoot string
	}

	var rawFiles []rawFile
	var rawFilesTotalSize uint64
	var declaredSize uint64
	var hasDeclaredSize bool
	shaByPath := make(map[string]string)
	var title, dTag, revision, btih, btmh, explicitOAPID string
	var trackers, webseeds []string

	for _, tag := range ev.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "title":
			if title == "" {
				title = tag[1]
			}
		case "t":
			if title == "" {
				title = tag[1]
			}
		case "d":
			dTag = tag[1]
		case "x":
			btih = strings.ToLower(tag[1])
		case "i":
			v := strings.ToLower(tag[1])
			if btmh == "" && strings.HasPrefix(v, "btmh:1220") && len(v) == 9+64 {
				btmh = v[9:]
			} else if explicitOAPID == "" && isValidOAPContentID(v) {
				explicitOAPID = v
			}
		case "btmh":
			v := strings.ToLower(tag[1])
			if btmh == "" {
				btmh = strings.TrimPrefix(v, "1220")
			}
		case "size":
			if sz, err := strconv.ParseUint(tag[1], 10, 64); err == nil {
				declaredSize = sz
				hasDeclaredSize = true
			}
		case "revision":
			revision = strings.ToLower(tag[1])
		case "openface_repo":
			// ["openface_repo", "model", "owner/repo", "", "<rev>"]
			if len(tag) >= 3 && dTag == "" {
				dTag = tag[2]
			}
			if len(tag) >= 5 && revision == "" {
				revision = strings.ToLower(tag[4])
			}
		case "tracker":
			trackers = append(trackers, tag[1])
		case "webseed":
			webseeds = append(webseeds, tag[1])
		case "sha256":
			if len(tag) >= 3 {
				shaByPath[tag[1]] = strings.ToLower(tag[2])
			}
		case "file":
			if len(tag) >= 3 {
				sz, err := strconv.ParseUint(tag[2], 10, 64)
				if err != nil {
					return nil, fmt.Errorf("%w: invalid file size %q", ErrInvalidNostrEvent, tag[2])
				}
				rawFilesTotalSize += sz
				rf := rawFile{path: tag[1], size: sz}
				if len(tag) >= 4 && len(tag[3]) == 64 {
					rf.piecesRoot = strings.ToLower(tag[3])
				}
				if len(tag) >= 5 && len(tag[4]) == 64 {
					rf.sha256Hex = strings.ToLower(tag[4])
				}
				rawFiles = append(rawFiles, rf)
			}
		}
	}

	// Normalize OpenFace d-tag "model:owner/repo::rev" -> "owner/repo"
	slug := dTag
	if idx := strings.Index(slug, "::"); idx > 0 {
		if revision == "" {
			revision = slug[idx+2:]
		}
		slug = slug[:idx]
	}
	slug = strings.TrimPrefix(slug, "model:")
	slug = strings.TrimPrefix(slug, "dataset:")
	if slug == "" {
		slug = ev.ID[:16]
	}
	if title == "" {
		title = slug
	}

	var canonicalRoot string
	if parts := strings.SplitN(slug, "/", 2); len(parts) == 2 && len(revision) >= 12 {
		canonicalRoot = parts[0] + "--" + parts[1] + "@" + revision[:12]
	}

	var entries []filetree.Entry
	var missing []string
	for _, rf := range rawFiles {
		if filetree.ShouldExcludeComponent(rf.path, false) {
			continue
		}
		sha := rf.sha256Hex
		if sha == "" {
			sha = shaByPath[rf.path]
		}
		if sha == "" && supplementalSHA256 != nil {
			sha = strings.ToLower(supplementalSHA256[rf.path])
		}
		if sha == "" {
			missing = append(missing, rf.path)
			continue
		}
		entries = append(entries, filetree.Entry{
			Path:           rf.path,
			Size:           rf.size,
			Hash:           "sha256:" + sha,
			BTMHPiecesRoot: rf.piecesRoot,
		})
	}

	// Compacted >440 KiB kind:2003 events truncate inline ["file", ...] tags
	// while preserving full ["size", total]. Never synthesize a partial tree root.
	isTruncatedInline := hasDeclaredSize && rawFilesTotalSize != declaredSize

	res := &BridgedResult{
		PublisherID:       pubID,
		GenesisKeysetJCS:  keysetJCS,
		LogicalItemID:     "oap-item:ai:" + slug,
		Title:             title,
		UpstreamRevision:  revision,
		CanonicalRootName: canonicalRoot,
		InfoHashV1:        btih,
		InfoHashV2:        btmh,
		OAPContentID:      explicitOAPID,
		Trackers:          trackers,
		WebSeeds:          webseeds,
		MissingFileHashes: missing,
	}

	if !isTruncatedInline && len(missing) == 0 && len(entries) > 0 {
		treeRes, err := filetree.BuildTree(crypto.HashSHA256, entries)
		if err != nil {
			return nil, err
		}
		res.Tree = treeRes
		if res.OAPContentID == "" {
			res.OAPContentID = treeRes.ContentID
		}
	}
	return res, nil
}

func isValidOAPContentID(s string) bool {
	var rest string
	switch {
	case strings.HasPrefix(s, "oap:tree:"):
		rest = s[len("oap:tree:"):]
	case strings.HasPrefix(s, "oap:blob:"):
		rest = s[len("oap:blob:"):]
	default:
		return false
	}
	switch {
	case strings.HasPrefix(rest, "blake3:"):
		rest = rest[len("blake3:"):]
	case strings.HasPrefix(rest, "sha256:"):
		rest = rest[len("sha256:"):]
	case strings.HasPrefix(rest, "sha3-256:"):
		rest = rest[len("sha3-256:"):]
	default:
		return false
	}
	_, err := crypto.ParseLowerHex32(rest)
	return err == nil
}

// EncodeNIP19Npub encodes a 32-byte x-only BIP-340 public key as a Bech32
// "npub1..." identifier per NIP-19 / BIP-173.
func EncodeNIP19Npub(xOnlyPub32 []byte) (string, error) {
	if len(xOnlyPub32) != 32 {
		return "", crypto.ErrInvalidKeySize
	}
	return bech32Encode("npub", xOnlyPub32)
}

// EncodeNIP19Nsec encodes a 32-byte secp256k1 private key as a Bech32
// "nsec1..." identifier per NIP-19 / BIP-173.
func EncodeNIP19Nsec(priv32 []byte) (string, error) {
	if len(priv32) != 32 {
		return "", crypto.ErrInvalidKeySize
	}
	return bech32Encode("nsec", priv32)
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Encode(hrp string, data8 []byte) (string, error) {
	data5, err := convertBits(data8, 8, 5, true)
	if err != nil {
		return "", err
	}
	checksum := bech32CreateChecksum(hrp, data5)
	combined := append(data5, checksum...)
	var sb strings.Builder
	sb.Grow(len(hrp) + 1 + len(combined))
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range combined {
		sb.WriteByte(bech32Charset[v])
	}
	return sb.String(), nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc int
	var bits uint
	var ret []byte
	maxv := (1 << toBits) - 1
	for _, value := range data {
		acc = (acc << fromBits) | int(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, errors.New("bech32: invalid padding")
	}
	return ret, nil
}

func bech32Polymod(values []byte) int {
	gen := [5]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ int(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	ret := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, hrp[i]>>5)
	}
	ret = append(ret, 0)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, hrp[i]&31)
	}
	return ret
}

func bech32CreateChecksum(hrp string, data []byte) []byte {
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ 1
	ret := make([]byte, 6)
	for i := 0; i < 6; i++ {
		ret[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return ret
}
