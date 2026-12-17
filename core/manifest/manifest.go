// Package manifest implements OAP v0.5 Content Manifests (type: "manifest"),
// Detached FileTrees (type: "tree"), Location Announcements (type: "location"),
// sub-tree slice verification, preview validation, and Batch Witness Aggregation.
package manifest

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
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
)

const (
	treeObjIDDomainPrefix  = "OAP-TREEOBJ-v0.5\x00"
	manifestIDDomainPrefix = "OAP-MANIFEST-ID-v0.5\x00"
	locationIDDomainPrefix = "OAP-LOCATION-ID-v0.5\x00"
)

var (
	ErrInvalidManifest   = errors.New("oap/manifest: invalid manifest record")
	ErrIDMismatch        = errors.New("oap/manifest: deterministic object ID mismatch")
	ErrInvalidDetached   = errors.New("oap/manifest: invalid detached tree object")
	ErrInvalidSlice      = errors.New("oap/manifest: slice counts or byte totals do not match FileTree")
	ErrInvalidPreview    = errors.New("oap/manifest: invalid preview (Base64 data URIs forbidden; blurhash <= 64 chars)")
	ErrInvalidLocation   = errors.New("oap/manifest: invalid location announcement")
)

// Signer pairs a key_id and algorithm with a raw private key for signing records.
type Signer struct {
	KeyID   string
	Alg     crypto.SigAlg
	PrivKey []byte
}

// DetachedTree models a standalone type: "tree" object ("oap-treeobj:blake3:<hex>").
type DetachedTree struct {
	OAPVersion   string           `json:"oap_version"`
	Type         string           `json:"type"`
	TreeObjectID string           `json:"tree_object_id,omitempty"`
	ContentID    string           `json:"content_id"`
	HashAlg      crypto.HashAlg   `json:"hash_alg"`
	TotalSize    uint64           `json:"total_size"`
	FileCount    int              `json:"file_count"`
	Entries      []filetree.Entry `json:"entries"`
}

// Slice defines a verifiable named sub-tree selector in content.slices.
type Slice struct {
	SliceID      string   `json:"slice_id"`
	Description  string   `json:"description,omitempty"`
	IncludePaths []string `json:"include_paths"`
	FileCount    int      `json:"file_count"`
	SliceSize    uint64   `json:"slice_size"`
}

// ContentSection describes the immutable blob or tree bound by a Manifest.
type ContentSection struct {
	ID             string           `json:"id"`
	Kind           string           `json:"kind"` // "blob" | "tree"
	HashAlg        crypto.HashAlg   `json:"hash_alg"`
	SHA256         string           `json:"sha256,omitempty"`
	TotalSize      uint64           `json:"total_size"`
	FileCount      int              `json:"file_count"`
	TreeMode       string           `json:"tree_mode,omitempty"` // "inline" | "detached"
	TreeObjectID   string           `json:"tree_object_id,omitempty"`
	Entries        []filetree.Entry `json:"entries,omitempty"`
	PreviewEntries []filetree.Entry `json:"preview_entries,omitempty"`
	Slices         []Slice          `json:"slices,omitempty"`
}

// Preview models a compact blurhash + content-addressed cover/thumbnail ref.
type Preview struct {
	Role           string `json:"role"`
	MimeType       string `json:"mime_type"`
	Width          int    `json:"width,omitempty"`
	Height         int    `json:"height,omitempty"`
	InlineBlurhash string `json:"inline_blurhash"`
	BlobID         string `json:"blob_id,omitempty"`
	TreePath       string `json:"tree_path,omitempty"`
}

// MetadataSection holds core human-readable and extensible domain metadata.
type MetadataSection struct {
	Title       string            `json:"title"`
	Summary     string            `json:"summary,omitempty"`
	License     string            `json:"license,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	ExternalIDs map[string]string `json:"external_ids,omitempty"`
	Previews    []Preview         `json:"previews,omitempty"`
	Extensions  map[string]any    `json:"extensions,omitempty"`
}

// Relation expresses a typed lineage edge (e.g. quantization_of, edition_of).
type Relation struct {
	Rel      string `json:"rel"`
	TargetID string `json:"target_id"`
	Note     string `json:"note,omitempty"`
}

// Manifest models an immutable OAP v0.5 Content Manifest.
type Manifest struct {
	OAPVersion     string             `json:"oap_version"`
	Type           string             `json:"type"`
	ManifestID     string             `json:"manifest_id,omitempty"`
	PublisherID    string             `json:"publisher_id"`
	KeysetSequence uint64             `json:"keyset_sequence"`
	LogicalItemID  string             `json:"logical_item_id"`
	CreatedAt      int64              `json:"created_at"`
	Content        ContentSection     `json:"content"`
	Metadata       MetadataSection    `json:"metadata"`
	Provenance     map[string]any     `json:"provenance,omitempty"`
	Relations      []Relation         `json:"relations,omitempty"`
	SigMode        string             `json:"sig_mode,omitempty"` // "" / "inline" | "batch_aggregated"
	BatchProof     *BatchProof        `json:"batch_proof,omitempty"`
	Signatures     []keyset.Signature `json:"signatures,omitempty"`
}

// Location models a mutable/replaceable OAP v0.5 Location Announcement.
type Location struct {
	OAPVersion      string             `json:"oap_version"`
	Type            string             `json:"type"`
	LocationID      string             `json:"location_id,omitempty"`
	ContentID       string             `json:"content_id"`
	ManifestID      string             `json:"manifest_id,omitempty"`
	AnnouncerID     string             `json:"announcer_id"`
	KeysetSequence  uint64             `json:"keyset_sequence"`
	AvailableSlices []string           `json:"available_slices,omitempty"`
	CreatedAt       int64              `json:"created_at"`
	ExpiresAt       int64              `json:"expires_at,omitempty"`
	Endpoints       []map[string]any   `json:"endpoints"`
	Signatures      []keyset.Signature `json:"signatures,omitempty"`
}

// NewDetachedTree builds a content-addressed DetachedTree object and its canonical JCS bytes.
func NewDetachedTree(res *filetree.Result) (*DetachedTree, []byte, error) {
	if res == nil || len(res.Entries) == 0 {
		return nil, nil, ErrInvalidDetached
	}
	dt := &DetachedTree{
		OAPVersion: "0.5",
		Type:       "tree",
		ContentID:  res.ContentID,
		HashAlg:    res.HashAlg,
		TotalSize:  res.TotalSize,
		FileCount:  res.FileCount,
		Entries:    res.Entries,
	}
	raw, err := json.Marshal(dt)
	if err != nil {
		return nil, nil, err
	}
	id, err := ComputeDetachedTreeID(raw)
	if err != nil {
		return nil, nil, err
	}
	dt.TreeObjectID = id
	withID, err := json.Marshal(dt)
	if err != nil {
		return nil, nil, err
	}
	canon, err := jcs.Canonicalize(withID)
	if err != nil {
		return nil, nil, err
	}
	return dt, canon, nil
}

// ComputeDetachedTreeID computes "oap-treeobj:blake3:<hex>" over a detached tree JSON object.
func ComputeDetachedTreeID(rawJSON []byte) (string, error) {
	canon, err := jcs.StripFieldsAndCanonicalize(rawJSON, "tree_object_id")
	if err != nil {
		return "", err
	}
	preimage := append([]byte(treeObjIDDomainPrefix), canon...)
	sum, err := crypto.Hash(crypto.HashBLAKE3, preimage)
	if err != nil {
		return "", err
	}
	return "oap-treeobj:blake3:" + hex.EncodeToString(sum[:]), nil
}

// VerifyDetachedTree validates a detached tree JSON object's tree_object_id and Merkle root.
func VerifyDetachedTree(rawJSON []byte) (*DetachedTree, error) {
	if _, err := jcs.Canonicalize(rawJSON); err != nil {
		return nil, err
	}
	var dt DetachedTree
	if err := json.Unmarshal(rawJSON, &dt); err != nil {
		return nil, err
	}
	if dt.OAPVersion != "0.5" || dt.Type != "tree" {
		return nil, ErrInvalidDetached
	}
	wantID, err := ComputeDetachedTreeID(rawJSON)
	if err != nil {
		return nil, err
	}
	if dt.TreeObjectID != wantID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrIDMismatch, dt.TreeObjectID, wantID)
	}
	rebuilt, err := filetree.BuildTree(dt.HashAlg, dt.Entries)
	if err != nil {
		return nil, err
	}
	if rebuilt.ContentID != dt.ContentID || rebuilt.TotalSize != dt.TotalSize || rebuilt.FileCount != dt.FileCount {
		return nil, fmt.Errorf("%w: entries do not match content_id %s", ErrInvalidDetached, dt.ContentID)
	}
	return &dt, nil
}

// ComputeManifestID derives "oap-manifest:blake3:<hex>" omitting manifest_id,
// signatures, sig_mode, and batch_proof so a manifest's identity is invariant
// between inline-signed and batch-aggregated delivery.
func ComputeManifestID(rawJSON []byte) (string, error) {
	canon, err := jcs.StripFieldsAndCanonicalize(rawJSON, "manifest_id", "signatures", "sig_mode", "batch_proof")
	if err != nil {
		return "", err
	}
	preimage := append([]byte(manifestIDDomainPrefix), canon...)
	sum, err := crypto.Hash(crypto.HashBLAKE3, preimage)
	if err != nil {
		return "", err
	}
	return "oap-manifest:blake3:" + hex.EncodeToString(sum[:]), nil
}

// ValidatePreviews enforces OAP Core v0.5 Section 6.2 preview invariants
// (no raw Base64 blobs, inline_blurhash <= 64 printable ASCII chars).
func ValidatePreviews(previews []Preview) error {
	for _, p := range previews {
		if len(p.InlineBlurhash) < 6 || len(p.InlineBlurhash) > 64 {
			return fmt.Errorf("%w: blurhash length %d out of bounds", ErrInvalidPreview, len(p.InlineBlurhash))
		}
		if strings.HasPrefix(strings.ToLower(p.InlineBlurhash), "data:") {
			return fmt.Errorf("%w: data: URI forbidden in inline_blurhash", ErrInvalidPreview)
		}
		for i := 0; i < len(p.InlineBlurhash); i++ {
			c := p.InlineBlurhash[i]
			if c < 0x20 || c > 0x7e {
				return fmt.Errorf("%w: non-ASCII character in inline_blurhash", ErrInvalidPreview)
			}
		}
		if p.BlobID != "" && strings.HasPrefix(strings.ToLower(p.BlobID), "data:") {
			return ErrInvalidPreview
		}
	}
	return nil
}

// ValidateSlices verifies that every declared Slice matches exact file counts
// and byte sums over entries.
func ValidateSlices(entries []filetree.Entry, slices []Slice) error {
	for _, sl := range slices {
		if sl.SliceID == "" || len(sl.IncludePaths) == 0 {
			return fmt.Errorf("%w: empty slice_id or include_paths", ErrInvalidSlice)
		}
		count := 0
		var sum uint64
		for _, e := range entries {
			if matchesSlice(e.Path, sl.IncludePaths) {
				count++
				sum += e.Size
			}
		}
		if count != sl.FileCount || sum != sl.SliceSize {
			return fmt.Errorf("%w: slice %q declared (%d files, %d B), computed (%d files, %d B)",
				ErrInvalidSlice, sl.SliceID, sl.FileCount, sl.SliceSize, count, sum)
		}
	}
	return nil
}

func matchesSlice(entryPath string, includePaths []string) bool {
	for _, inc := range includePaths {
		if strings.HasSuffix(inc, "/") {
			if strings.HasPrefix(entryPath, inc) {
				return true
			}
		} else if entryPath == inc || strings.HasPrefix(entryPath, inc+"/") {
			return true
		}
	}
	return false
}

// SignManifest populates OAPVersion, Type, ManifestID, and inline Signatures,
// returning canonical RFC 8785 JCS bytes.
func SignManifest(m *Manifest, signers ...Signer) ([]byte, error) {
	cp := *m
	cp.OAPVersion = "0.5"
	cp.Type = "manifest"
	cp.Signatures = nil
	cp.BatchProof = nil

	if err := ValidatePreviews(cp.Metadata.Previews); err != nil {
		return nil, err
	}
	if cp.Content.Kind == "tree" && cp.Content.TreeMode != "detached" && len(cp.Content.Entries) > 0 && len(cp.Content.Slices) > 0 {
		if err := ValidateSlices(cp.Content.Entries, cp.Content.Slices); err != nil {
			return nil, err
		}
	}

	unsigned, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	id, err := ComputeManifestID(unsigned)
	if err != nil {
		return nil, err
	}
	cp.ManifestID = id

	withID, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	sigInput, err := jcs.SigningInput("manifest", withID)
	if err != nil {
		return nil, err
	}
	sigs, err := signPreimage(sigInput, signers)
	if err != nil {
		return nil, err
	}
	cp.Signatures = sigs
	finalRaw, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(finalRaw)
}

// VerifyManifest validates a Manifest JSON document's strict JCS compliance,
// deterministic manifest_id, content Merkle tree (when inline), previews,
// slices, and either inline keyset signatures or an aggregated BatchProof.
func VerifyManifest(rawJSON []byte, ks *keyset.Descriptor) (*Manifest, error) {
	if _, err := jcs.Canonicalize(rawJSON); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		return nil, err
	}
	if m.OAPVersion != "0.5" || m.Type != "manifest" || m.Metadata.Title == "" {
		return nil, ErrInvalidManifest
	}
	if ks != nil && (m.PublisherID != ks.PublisherID || m.KeysetSequence != ks.Sequence) {
		return nil, fmt.Errorf("%w: keyset (%s, seq %d) != manifest (%s, seq %d)",
			ErrInvalidManifest, ks.PublisherID, ks.Sequence, m.PublisherID, m.KeysetSequence)
	}
	if err := ValidatePreviews(m.Metadata.Previews); err != nil {
		return nil, err
	}
	wantID, err := ComputeManifestID(rawJSON)
	if err != nil {
		return nil, err
	}
	if m.ManifestID != wantID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrIDMismatch, m.ManifestID, wantID)
	}

	if m.Content.Kind == "tree" && m.Content.TreeMode != "detached" {
		rebuilt, err := filetree.BuildTree(m.Content.HashAlg, m.Content.Entries)
		if err != nil {
			return nil, err
		}
		if rebuilt.ContentID != m.Content.ID || rebuilt.TotalSize != m.Content.TotalSize || rebuilt.FileCount != m.Content.FileCount {
			return nil, fmt.Errorf("%w: inline entries do not hash to %s", ErrInvalidManifest, m.Content.ID)
		}
		if len(m.Content.Slices) > 0 {
			if err := ValidateSlices(m.Content.Entries, m.Content.Slices); err != nil {
				return nil, err
			}
		}
	}

	if ks != nil {
		switch m.SigMode {
		case "batch_aggregated":
			if err := VerifyRecordBatchProof("manifest", rawJSON, m.BatchProof, ks); err != nil {
				return nil, err
			}
		case "bridged_nostr_nip01":
			if err := verifyBridgedNostrManifest(&m, ks); err != nil {
				return nil, err
			}
		default:
			if err := keyset.VerifyRecordSignatures(ks, "manifest", rawJSON); err != nil {
				return nil, err
			}
		}
	}
	return &m, nil
}

func verifyBridgedNostrManifest(m *Manifest, ks *keyset.Descriptor) error {
	if ks.Policy != crypto.PolicyClassicalWitness || len(ks.Keys) != 1 || ks.Keys[0].Alg != crypto.SigSecp256k1Schnorr {
		return fmt.Errorf("%w: bridged_nostr_nip01 requires single secp256k1-schnorr classical_witness keyset", ErrInvalidManifest)
	}
	rawEvAny, ok := m.Provenance["nostr_event"]
	if !ok {
		return fmt.Errorf("%w: missing provenance.nostr_event", ErrInvalidManifest)
	}
	evBytes, err := json.Marshal(rawEvAny)
	if err != nil {
		return err
	}
	var ev struct {
		ID        string     `json:"id"`
		PubKey    string     `json:"pubkey"`
		CreatedAt int64      `json:"created_at"`
		Kind      int        `json:"kind"`
		Tags      [][]string `json:"tags"`
		Content   string     `json:"content"`
		Sig       string     `json:"sig"`
	}
	if err := json.Unmarshal(evBytes, &ev); err != nil {
		return err
	}
	if ev.Kind != 2003 || strings.ToLower(ev.PubKey) != ks.Keys[0].PubKey || m.CreatedAt != ev.CreatedAt {
		return fmt.Errorf("%w: bridged kind:2003 header mismatch", ErrInvalidManifest)
	}
	wantID, err := crypto.ParseLowerHex32(ev.ID)
	if err != nil {
		return err
	}
	pubBytes, err := hex.DecodeString(ev.PubKey)
	if err != nil || len(pubBytes) != crypto.BIP340PublicKeySize {
		return ErrInvalidManifest
	}
	sigBytes, err := hex.DecodeString(ev.Sig)
	if err != nil || len(sigBytes) != crypto.BIP340SignatureSize {
		return ErrInvalidManifest
	}
	tags := ev.Tags
	if tags == nil {
		tags = [][]string{}
	}
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]any{0, ev.PubKey, ev.CreatedAt, ev.Kind, tags, ev.Content}); err != nil {
		return err
	}
	computedID := sha256.Sum256([]byte(strings.TrimSuffix(sb.String(), "\n")))
	if computedID != wantID {
		return fmt.Errorf("%w: NIP-01 event id mismatch", ErrInvalidManifest)
	}
	if err := crypto.VerifySchnorrDigest32(pubBytes, computedID, sigBytes); err != nil {
		return err
	}
	shaByPath := map[string]string{}
	for _, t := range ev.Tags {
		if len(t) >= 3 && t[0] == "sha256" {
			shaByPath[t[1]] = strings.ToLower(t[2])
		}
	}
	var entries []filetree.Entry
	for _, t := range ev.Tags {
		if len(t) >= 3 && t[0] == "file" {
			if filetree.ShouldExcludeComponent(t[1], false) {
				continue
			}
			sz, err := strconv.ParseUint(t[2], 10, 64)
			if err != nil {
				return err
			}
			sha := shaByPath[t[1]]
			if sha == "" && len(t) >= 5 && len(t[4]) == 64 {
				sha = strings.ToLower(t[4])
			}
			if sha == "" {
				return fmt.Errorf("%w: bridged manifest missing signed sha256 for %s", ErrInvalidManifest, t[1])
			}
			entries = append(entries, filetree.Entry{Path: t[1], Size: sz, Hash: "sha256:" + sha})
		}
	}
	treeRes, err := filetree.BuildTree(crypto.HashSHA256, entries)
	if err != nil {
		return err
	}
	if treeRes.ContentID != m.Content.ID {
		return fmt.Errorf("%w: bridged tree %s != manifest content.id %s", ErrInvalidManifest, treeRes.ContentID, m.Content.ID)
	}
	return nil
}

// ComputeLocationID derives "oap-loc:blake3:<hex>" omitting location_id and signatures.
func ComputeLocationID(rawJSON []byte) (string, error) {
	canon, err := jcs.StripFieldsAndCanonicalize(rawJSON, "location_id", "signatures")
	if err != nil {
		return "", err
	}
	preimage := append([]byte(locationIDDomainPrefix), canon...)
	sum, err := crypto.Hash(crypto.HashBLAKE3, preimage)
	if err != nil {
		return "", err
	}
	return "oap-loc:blake3:" + hex.EncodeToString(sum[:]), nil
}

// SignLocation signs a Location announcement and returns canonical JCS bytes.
func SignLocation(loc *Location, signers ...Signer) ([]byte, error) {
	cp := *loc
	cp.OAPVersion = "0.5"
	cp.Type = "location"
	cp.Signatures = nil
	if len(cp.Endpoints) == 0 || cp.ContentID == "" || cp.AnnouncerID == "" {
		return nil, ErrInvalidLocation
	}
	unsigned, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	id, err := ComputeLocationID(unsigned)
	if err != nil {
		return nil, err
	}
	cp.LocationID = id
	withID, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	sigIn, err := jcs.SigningInput("location", withID)
	if err != nil {
		return nil, err
	}
	sigs, err := signPreimage(sigIn, signers)
	if err != nil {
		return nil, err
	}
	cp.Signatures = sigs
	finalRaw, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(finalRaw)
}

// VerifyLocation verifies a signed Location announcement against announcerKeyset.
func VerifyLocation(rawJSON []byte, announcerKeyset *keyset.Descriptor) (*Location, error) {
	if _, err := jcs.Canonicalize(rawJSON); err != nil {
		return nil, err
	}
	var loc Location
	if err := json.Unmarshal(rawJSON, &loc); err != nil {
		return nil, err
	}
	if loc.OAPVersion != "0.5" || loc.Type != "location" || len(loc.Endpoints) == 0 {
		return nil, ErrInvalidLocation
	}
	wantID, err := ComputeLocationID(rawJSON)
	if err != nil {
		return nil, err
	}
	if loc.LocationID != wantID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrIDMismatch, loc.LocationID, wantID)
	}
	if announcerKeyset != nil {
		if loc.AnnouncerID != announcerKeyset.PublisherID || loc.KeysetSequence != announcerKeyset.Sequence {
			return nil, ErrInvalidLocation
		}
		if err := keyset.VerifyRecordSignatures(announcerKeyset, "location", rawJSON); err != nil {
			return nil, err
		}
	}
	return &loc, nil
}

func signPreimage(signingInput []byte, signers []Signer) ([]keyset.Signature, error) {
	if len(signers) == 0 {
		return nil, errors.New("oap/manifest: at least one signer is required")
	}
	sigs := make([]keyset.Signature, 0, len(signers))
	for _, s := range signers {
		rawSig, err := crypto.Sign(s.Alg, s.PrivKey, signingInput)
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, keyset.Signature{
			KeyID: s.KeyID,
			Alg:   s.Alg,
			Sig:   hex.EncodeToString(rawSig),
		})
	}
	return sigs, nil
}
