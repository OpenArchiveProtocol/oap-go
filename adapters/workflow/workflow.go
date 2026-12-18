// Package workflow implements end-to-end publisher key generation (`oap keygen`),
// local file and folder publication (`oap publish`), and verified remote or
// offline retrieval (`oap fetch`) on top of OAP Core, SQLite, HTTP delta-sync,
// HTTPS resumable distribution, and Canonical BitTorrent v1.1 hybrid packing.
package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"openarchiveprotocol.org/oap/adapters/discovery/httpsync"
	"openarchiveprotocol.org/oap/adapters/distribution/btcanonical"
	"openarchiveprotocol.org/oap/adapters/distribution/httpsdist"
	"openarchiveprotocol.org/oap/adapters/indexing/sqlite"
	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/lifecycle"
	"openarchiveprotocol.org/oap/core/manifest"
)

const (
	DefaultOrigin            = "http://127.0.0.1:8420"
	DefaultKeyPath           = "publisher.key.json"
	DefaultDetachedThreshold = 64
)

var logicalItemIDPattern = regexp.MustCompile(`^oap-item:[a-z0-9._-]+:[a-zA-Z0-9._/-]+$`)

var keyUsageAll = []string{
	"sign_keyset",
	"sign_manifest",
	"sign_event",
	"sign_location",
	"sign_checkpoint",
}

// KeyFile persists a publisher's (or checkpoint authority's) signing keys and
// pre-committed cold SLH-DSA-SHA2-128s recovery key with 0600 permissions.
// AuthorityID is populated identically to PublisherID so the same keyfile works
// seamlessly across `oap keygen`, `oap publish`, and `oap checkpoint create`.
type KeyFile struct {
	PublisherID string        `json:"publisher_id"`
	AuthorityID string        `json:"authority_id,omitempty"`
	Policy      crypto.Policy `json:"policy"`
	KeysetSeq   uint64        `json:"keyset_sequence"`
	KeysetJCS   string        `json:"keyset_jcs"`
	EdKeyID     string        `json:"ed_key_id,omitempty"`
	EdPrivHex   string        `json:"ed_priv_hex,omitempty"`
	PQKeyID     string        `json:"pq_key_id,omitempty"`
	PQPrivHex   string        `json:"pq_priv_hex,omitempty"`
	ColdPubHex  string        `json:"cold_slh_dsa_pub_hex,omitempty"`
	ColdPrivHex string        `json:"cold_slh_dsa_priv_hex,omitempty"`
}

// PublishOptions parameterizes `oap publish` for a single file or directory.
type PublishOptions struct {
	SourcePath           string
	KeyPath              string
	Origin               string // Base origin served by `oap serve` (default http://127.0.0.1:8420)
	HTTPSURL             string // Optional explicit HTTPS mirror URL override
	LogicalItemID        string // Optional oap-item:<ns>:<slug>
	Title                string
	Summary              string
	License              string
	Tags                 []string
	HashAlg              crypto.HashAlg
	DetachedThreshold    int
	DetachedThresholdSet bool
	TorrentOut           string // Optional .torrent output path
	Now                  time.Time
}

// PublishResult summarizes all verified OAP objects produced by Publish.
type PublishResult struct {
	PublisherID    string        `json:"publisher_id"`
	KeyFileCreated bool          `json:"key_file_created"`
	LogicalItemID  string        `json:"logical_item_id"`
	ManifestID     string        `json:"manifest_id"`
	TreeObjectID   string        `json:"tree_object_id,omitempty"`
	EventID        string        `json:"event_id"`
	EventKind      string        `json:"event_kind"`
	EventSequence  uint64        `json:"event_sequence"`
	LocationID     string        `json:"location_id"`
	ContentID      string        `json:"content_id"`
	Kind           string        `json:"kind"`
	TreeMode       string        `json:"tree_mode,omitempty"`
	HashAlg        string        `json:"hash_alg"`
	FileCount      int           `json:"file_count"`
	TotalSize      uint64        `json:"total_size"`
	HTTPSURL       string        `json:"https_url"`
	TorrentPath    string        `json:"torrent_path,omitempty"`
	BTIH           string        `json:"btih,omitempty"`
	BTMH           string        `json:"btmh,omitempty"`
	MagnetURI      string        `json:"magnet_uri,omitempty"`
	Policy         crypto.Policy `json:"policy"`
}

// FetchOptions parameterizes `oap fetch` against a remote HTTP sync peer and/or
// a local SQLite catalog database.
type FetchOptions struct {
	Target            string // oap-manifest:..., oap:blob:..., oap:tree:..., or oap-item:...
	PeerOrigin        string // Optional remote HTTP sync peer origin
	DBPath            string // Optional SQLite path (uses :memory: when empty and Store == nil)
	Store             *sqlite.Store
	OutputPath        string // Destination file or directory path
	AllowInsecureHTTP bool   // Allow plain HTTP on non-loopback mirrors
	Transport         http.RoundTripper
	Partial           *httpsdist.PartialState // Optional resume state for single-blob callers/tests
	Now               time.Time
}

// FetchResult summarizes a cryptographically verified `oap fetch` download.
type FetchResult struct {
	Target        string `json:"target"`
	OutputPath    string `json:"output_path"`
	PublisherID   string `json:"publisher_id"`
	LogicalItemID string `json:"logical_item_id"`
	ManifestID    string `json:"manifest_id"`
	TreeObjectID  string `json:"tree_object_id,omitempty"`
	ContentID     string `json:"content_id"`
	Kind          string `json:"kind"`
	HashAlg       string `json:"hash_alg"`
	FileCount     int    `json:"file_count"`
	TotalSize     uint64 `json:"total_size"`
	SourceURL     string `json:"source_url"`
	SyncedRecords int    `json:"synced_records"`
	Verified      bool   `json:"verified"`
}

// GenerateKeyFile creates a fresh Genesis Publisher Keyset (sequence 0) under
// policy ("hybrid_required", "pq_only", or "classical_witness") with dual
// BLAKE3 + SHA3-256 pre-commitments to an offline SLH-DSA-SHA2-128s cold key.
func GenerateKeyFile(policy crypto.Policy, now time.Time) (*KeyFile, []manifest.Signer, error) {
	if policy == "" {
		policy = crypto.PolicyHybridRequired
	}
	if now.IsZero() {
		now = time.Now()
	}

	var entries []keyset.KeyEntry
	var ksSigners []keyset.KeySigner
	var mSigners []manifest.Signer
	kf := &KeyFile{
		Policy:    policy,
		KeysetSeq: 0,
	}

	needEd := false
	needPQ := false
	switch policy {
	case crypto.PolicyHybridRequired:
		needEd = true
		needPQ = true
	case crypto.PolicyPQOnly:
		needPQ = true
	case crypto.PolicyClassicalWitness:
		needEd = true
	default:
		return nil, nil, fmt.Errorf("oap/workflow: unsupported keygen policy %q (expected hybrid_required, pq_only, or classical_witness)", policy)
	}

	if needEd {
		edPub, edPriv, err := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
		if err != nil {
			return nil, nil, err
		}
		const edID = "pub-ed-0"
		entries = append(entries, keyset.KeyEntry{
			KeyID:  edID,
			Alg:    crypto.SigEd25519,
			Usage:  keyUsageAll,
			PubKey: hex.EncodeToString(edPub),
		})
		ksSigners = append(ksSigners, keyset.KeySigner{KeyID: edID, Alg: crypto.SigEd25519, PrivKey: edPriv})
		mSigners = append(mSigners, manifest.Signer{KeyID: edID, Alg: crypto.SigEd25519, PrivKey: edPriv})
		kf.EdKeyID = edID
		kf.EdPrivHex = hex.EncodeToString(edPriv)
	}

	if needPQ {
		pqPub, pqPriv, err := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
		if err != nil {
			return nil, nil, err
		}
		const pqID = "pub-pq-0"
		entries = append(entries, keyset.KeyEntry{
			KeyID:  pqID,
			Alg:    crypto.SigMLDSA65,
			Usage:  keyUsageAll,
			PubKey: hex.EncodeToString(pqPub),
		})
		ksSigners = append(ksSigners, keyset.KeySigner{KeyID: pqID, Alg: crypto.SigMLDSA65, PrivKey: pqPriv})
		mSigners = append(mSigners, manifest.Signer{KeyID: pqID, Alg: crypto.SigMLDSA65, PrivKey: pqPriv})
		kf.PQKeyID = pqID
		kf.PQPrivHex = hex.EncodeToString(pqPriv)
	}

	coldPub, coldPriv, err := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	if err != nil {
		return nil, nil, err
	}
	coldB3, coldS3, err := crypto.ComputeRecoveryCommitments(coldPub)
	if err != nil {
		return nil, nil, err
	}
	kf.ColdPubHex = hex.EncodeToString(coldPub)
	kf.ColdPrivHex = hex.EncodeToString(coldPriv)

	ksJCS, err := keyset.SignGenesis(&keyset.Descriptor{
		Policy:    policy,
		CreatedAt: now.Unix(),
		Keys:      entries,
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  coldB3,
			SHA3256: coldS3,
		},
	}, ksSigners...)
	if err != nil {
		return nil, nil, err
	}
	desc, err := keyset.VerifyGenesis(ksJCS)
	if err != nil {
		return nil, nil, err
	}

	kf.PublisherID = desc.PublisherID
	kf.AuthorityID = desc.PublisherID
	kf.KeysetJCS = string(ksJCS)
	return kf, mSigners, nil
}

// SaveKeyFile writes kf to path with 0600 permissions, refusing to overwrite an
// existing keyfile unless force is true.
func SaveKeyFile(path string, kf *KeyFile, force bool) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	encoded, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// LoadKeyFile reads and validates a publisher or authority keyfile from path.
func LoadKeyFile(path string) (*KeyFile, []manifest.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var kf KeyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, nil, err
	}
	if kf.KeysetJCS == "" {
		return nil, nil, errors.New("oap/workflow: keyfile missing keyset_jcs")
	}
	var desc keyset.Descriptor
	if kf.KeysetSeq == 0 {
		verified, err := keyset.VerifyGenesis([]byte(kf.KeysetJCS))
		if err != nil {
			return nil, nil, fmt.Errorf("oap/workflow: invalid genesis keyset in %s: %w", path, err)
		}
		desc = *verified
	} else {
		if err := json.Unmarshal([]byte(kf.KeysetJCS), &desc); err != nil {
			return nil, nil, err
		}
	}
	if kf.PublisherID == "" {
		if kf.AuthorityID != "" {
			kf.PublisherID = kf.AuthorityID
		} else {
			kf.PublisherID = desc.PublisherID
		}
	}
	if kf.AuthorityID == "" {
		kf.AuthorityID = kf.PublisherID
	}
	if kf.PublisherID != desc.PublisherID {
		return nil, nil, fmt.Errorf("oap/workflow: keyfile publisher_id %s != keyset %s", kf.PublisherID, desc.PublisherID)
	}
	if kf.Policy == "" {
		kf.Policy = desc.Policy
	}

	var signers []manifest.Signer
	if kf.EdPrivHex != "" {
		edPriv, err := hex.DecodeString(kf.EdPrivHex)
		if err != nil {
			return nil, nil, err
		}
		edID := kf.EdKeyID
		if edID == "" {
			edID = "pub-ed-0"
		}
		signers = append(signers, manifest.Signer{KeyID: edID, Alg: crypto.SigEd25519, PrivKey: edPriv})
	}
	if kf.PQPrivHex != "" {
		pqPriv, err := hex.DecodeString(kf.PQPrivHex)
		if err != nil {
			return nil, nil, err
		}
		pqID := kf.PQKeyID
		if pqID == "" {
			pqID = "pub-pq-0"
		}
		signers = append(signers, manifest.Signer{KeyID: pqID, Alg: crypto.SigMLDSA65, PrivKey: pqPriv})
	}
	if len(signers) == 0 {
		return nil, nil, fmt.Errorf("oap/workflow: keyfile %s contains no usable private keys", path)
	}
	return &kf, signers, nil
}

// LoadOrCreateKeyFile loads path if present, or generates and saves a new
// keyfile under defaultPolicy with 0600 permissions if absent.
func LoadOrCreateKeyFile(path string, defaultPolicy crypto.Policy, now time.Time) (*KeyFile, []manifest.Signer, bool, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultKeyPath
	}
	kf, signers, err := LoadKeyFile(path)
	if err == nil {
		return kf, signers, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, nil, false, err
	}
	kf, signers, err = GenerateKeyFile(defaultPolicy, now)
	if err != nil {
		return nil, nil, false, err
	}
	if err := SaveKeyFile(path, kf, false); err != nil {
		return nil, nil, false, err
	}
	return kf, signers, true, nil
}

// Publish hashes a local regular file ("blob") or directory ("tree"), signs and
// ingests all topological OAP Core records (keyset -> optional detached tree ->
// manifest -> publish/new_version lifecycle event -> location announcement)
// into store, optionally writes a Canonical Packing v1.1 hybrid .torrent file,
// and registers the local path so `oap serve` serves verified bytes immediately.
func Publish(ctx context.Context, store *sqlite.Store, opts PublishOptions) (*PublishResult, error) {
	if store == nil {
		return nil, errors.New("oap/workflow: nil sqlite store")
	}
	if strings.TrimSpace(opts.SourcePath) == "" {
		return nil, errors.New("oap/workflow: source file or directory path is required")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	alg := opts.HashAlg
	if alg == "" {
		alg = crypto.HashBLAKE3
	}
	if _, err := crypto.NewHasher(alg); err != nil {
		return nil, err
	}

	absSource, err := filepath.Abs(opts.SourcePath)
	if err != nil {
		return nil, err
	}
	realSource, err := filepath.EvalSymlinks(absSource)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(realSource)
	if err != nil {
		return nil, err
	}

	baseName := filepath.Base(absSource)
	if baseName == "." || baseName == string(filepath.Separator) || baseName == "" {
		baseName = filepath.Base(realSource)
	}

	logicalItemID := strings.TrimSpace(opts.LogicalItemID)
	if logicalItemID == "" {
		logicalItemID = "oap-item:archive:" + slugifyItemName(baseName)
	}
	if !logicalItemIDPattern.MatchString(logicalItemID) {
		return nil, fmt.Errorf("oap/workflow: invalid logical_item_id %q (must match oap-item:<namespace>:<slug>)", logicalItemID)
	}

	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = baseName
	}

	kf, signers, createdKey, err := LoadOrCreateKeyFile(opts.KeyPath, crypto.PolicyHybridRequired, now)
	if err != nil {
		return nil, err
	}

	var contentSection manifest.ContentSection
	var detachedTreeJCS []byte
	var treeRes *filetree.Result

	switch {
	case info.Mode().IsRegular():
		primaryDigest, sha256Hex, size, err := hashFileDual(realSource, alg)
		if err != nil {
			return nil, err
		}
		if size > jcs.MaxSafeUint {
			return nil, fmt.Errorf("oap/workflow: blob size %d exceeds RFC 8785 JCS safe integer ceiling", size)
		}
		contentID := fmt.Sprintf("oap:blob:%s:%s", alg, hex.EncodeToString(primaryDigest[:]))
		contentSection = manifest.ContentSection{
			ID:        contentID,
			Kind:      "blob",
			HashAlg:   alg,
			SHA256:    sha256Hex,
			TotalSize: size,
			FileCount: 1,
		}

	case info.IsDir():
		treeRes, err = filetree.WalkDirectory(realSource, alg)
		if err != nil {
			return nil, err
		}
		if treeRes.TotalSize > jcs.MaxSafeUint {
			return nil, fmt.Errorf("oap/workflow: tree total_size %d exceeds RFC 8785 JCS safe integer ceiling", treeRes.TotalSize)
		}
		threshold := DefaultDetachedThreshold
		if opts.DetachedThresholdSet {
			threshold = opts.DetachedThreshold
		}
		if treeRes.FileCount > threshold {
			dt, dtRaw, err := manifest.NewDetachedTree(treeRes)
			if err != nil {
				return nil, err
			}
			detachedTreeJCS = dtRaw
			contentSection = manifest.ContentSection{
				ID:           treeRes.ContentID,
				Kind:         "tree",
				HashAlg:      alg,
				TotalSize:    treeRes.TotalSize,
				FileCount:    treeRes.FileCount,
				TreeMode:     "detached",
				TreeObjectID: dt.TreeObjectID,
			}
		} else {
			contentSection = manifest.ContentSection{
				ID:        treeRes.ContentID,
				Kind:      "tree",
				HashAlg:   alg,
				TotalSize: treeRes.TotalSize,
				FileCount: treeRes.FileCount,
				TreeMode:  "inline",
				Entries:   treeRes.Entries,
			}
		}

	default:
		return nil, fmt.Errorf("oap/workflow: %s must be a regular file or directory", opts.SourcePath)
	}

	isTree := contentSection.Kind == "tree"
	httpsURL := strings.TrimSpace(opts.HTTPSURL)
	if httpsURL != "" {
		if isTree && !strings.HasSuffix(httpsURL, "/") {
			httpsURL += "/"
		}
		allowHTTP, allowLocal := endpointPolicyForURL(httpsURL, true)
		if _, err := httpsdist.ValidateEndpointURL(httpsURL, isTree, allowHTTP, allowLocal); err != nil {
			return nil, err
		}
	} else {
		origin := strings.TrimRight(strings.TrimSpace(opts.Origin), "/")
		if origin == "" {
			origin = DefaultOrigin
		}
		if isTree {
			httpsURL = origin + "/files/" + contentSection.ID + "/"
		} else {
			httpsURL = origin + "/files/" + contentSection.ID
		}
		allowHTTP, allowLocal := endpointPolicyForURL(httpsURL, true)
		if _, err := httpsdist.ValidateEndpointURL(httpsURL, isTree, allowHTTP, allowLocal); err != nil {
			return nil, err
		}
	}

	endpoints := []map[string]any{
		{
			"transport": "https",
			"url":       httpsURL,
		},
	}

	var packRes *btcanonical.PackResult
	var torrentPath string
	if strings.TrimSpace(opts.TorrentOut) != "" {
		var btFiles []btcanonical.FileInput
		if isTree {
			btFiles = make([]btcanonical.FileInput, 0, len(treeRes.Entries))
			for _, ent := range treeRes.Entries {
				data, err := os.ReadFile(filepath.Join(realSource, filepath.FromSlash(ent.Path)))
				if err != nil {
					return nil, err
				}
				btFiles = append(btFiles, btcanonical.FileInput{Path: ent.Path, Data: data})
			}
		} else {
			data, err := os.ReadFile(realSource)
			if err != nil {
				return nil, err
			}
			fileName := sanitizeSingleFileName(baseName)
			btFiles = []btcanonical.FileInput{{Path: fileName, Data: data}}
		}
		rootName := sanitizeTorrentRootName(baseName)
		packRes, err = btcanonical.PackInMemory(btFiles, btcanonical.PackOptions{
			RootName:   rootName,
			PadIndexed: true,
			HashAlg:    alg,
		})
		if err != nil {
			return nil, err
		}
		torrentPath = strings.TrimSpace(opts.TorrentOut)
		if dir := filepath.Dir(torrentPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return nil, err
			}
		}
		var metainfo bytes.Buffer
		metainfo.WriteString("d4:info")
		metainfo.Write(packRes.InfoBytes)
		metainfo.WriteByte('e')
		if err := os.WriteFile(torrentPath, metainfo.Bytes(), 0644); err != nil {
			return nil, err
		}
		endpoints = append(endpoints, map[string]any{
			"transport": "bittorrent",
			"btih":      packRes.InfoHashV1,
			"btmh":      packRes.InfoHashV2,
			"magnet":    packRes.MagnetURI,
			"root_name": packRes.RootName,
		})
	}

	// Check existing lifecycle chain for logicalItemID in store.
	eng, err := store.BuildLifecycleEngine(ctx)
	if err != nil {
		return nil, err
	}
	evKind := lifecycle.EventPublish
	var evSeq uint64
	var prevEvPtr *string
	if existingState, ok := eng.ResolveItem(logicalItemID); ok {
		if existingState.PublisherID != kf.PublisherID {
			return nil, fmt.Errorf("oap/workflow: logical_item_id %s is already owned by publisher %s (current key is %s)",
				logicalItemID, existingState.PublisherID, kf.PublisherID)
		}
		if existingState.Status == lifecycle.StatusTombstoned {
			return nil, fmt.Errorf("oap/workflow: logical_item_id %s is tombstoned and cannot receive new versions", logicalItemID)
		}
		evKind = lifecycle.EventNewVersion
		evSeq = existingState.HeadSequence + 1
		prevCopy := existingState.HeadEventID
		prevEvPtr = &prevCopy
	}

	createdUnix := now.Unix()

	// 1. Ingest Publisher Keyset
	if _, _, err := store.IngestVerifiedRecord(ctx, []byte(kf.KeysetJCS)); err != nil {
		return nil, fmt.Errorf("oap/workflow: ingest keyset: %w", err)
	}

	// 2. Ingest Detached Tree (when file_count > detachedThreshold)
	if len(detachedTreeJCS) > 0 {
		if _, _, err := store.IngestVerifiedRecord(ctx, detachedTreeJCS); err != nil {
			return nil, fmt.Errorf("oap/workflow: ingest detached tree: %w", err)
		}
	}

	// 3. Sign and ingest Content Manifest
	manifestJCS, err := manifest.SignManifest(&manifest.Manifest{
		PublisherID:    kf.PublisherID,
		KeysetSequence: kf.KeysetSeq,
		LogicalItemID:  logicalItemID,
		CreatedAt:      createdUnix,
		Content:        contentSection,
		Metadata: manifest.MetadataSection{
			Title:   title,
			Summary: strings.TrimSpace(opts.Summary),
			License: strings.TrimSpace(opts.License),
			Tags:    opts.Tags,
		},
	}, signers...)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: sign manifest: %w", err)
	}
	manifestID, _, err := store.IngestVerifiedRecord(ctx, manifestJCS)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: ingest manifest: %w", err)
	}

	// 4. Sign and ingest Lifecycle Event (`publish` at seq 0, or `new_version` at seq N+1)
	eventJCS, err := lifecycle.SignEvent(&lifecycle.Event{
		PublisherID:    kf.PublisherID,
		KeysetSequence: kf.KeysetSeq,
		Sequence:       evSeq,
		PrevEventID:    prevEvPtr,
		LogicalItemID:  logicalItemID,
		EventKind:      evKind,
		ManifestID:     manifestID,
		CreatedAt:      createdUnix,
	}, signers...)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: sign lifecycle event: %w", err)
	}
	eventID, _, err := store.IngestVerifiedRecord(ctx, eventJCS)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: ingest lifecycle event: %w", err)
	}

	// 5. Sign and ingest Location Announcement
	locJCS, err := manifest.SignLocation(&manifest.Location{
		ContentID:      contentSection.ID,
		ManifestID:     manifestID,
		AnnouncerID:    kf.PublisherID,
		KeysetSequence: kf.KeysetSeq,
		CreatedAt:      createdUnix,
		Endpoints:      endpoints,
	}, signers...)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: sign location: %w", err)
	}
	locationID, _, err := store.IngestVerifiedRecord(ctx, locJCS)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: ingest location: %w", err)
	}

	// 6. Register local source path for `oap serve`
	if err := store.RegisterLocalRoot(ctx, contentSection.ID, contentSection.Kind, realSource); err != nil {
		return nil, fmt.Errorf("oap/workflow: register local root: %w", err)
	}

	res := &PublishResult{
		PublisherID:    kf.PublisherID,
		KeyFileCreated: createdKey,
		LogicalItemID:  logicalItemID,
		ManifestID:     manifestID,
		TreeObjectID:   contentSection.TreeObjectID,
		EventID:        eventID,
		EventKind:      string(evKind),
		EventSequence:  evSeq,
		LocationID:     locationID,
		ContentID:      contentSection.ID,
		Kind:           contentSection.Kind,
		TreeMode:       contentSection.TreeMode,
		HashAlg:        string(alg),
		FileCount:      contentSection.FileCount,
		TotalSize:      contentSection.TotalSize,
		HTTPSURL:       httpsURL,
		Policy:         kf.Policy,
	}
	if packRes != nil {
		res.TorrentPath = torrentPath
		res.BTIH = packRes.InfoHashV1
		res.BTMH = packRes.InfoHashV2
		res.MagnetURI = packRes.MagnetURI
	}
	return res, nil
}

// Fetch syncs verified catalog records from opts.PeerOrigin (when provided),
// resolves opts.Target (manifest_id, content_id, or active logical_item_id),
// verifies publisher and announcer signatures, downloads artifact bytes from
// verified location endpoints, cryptographically verifies every file and the
// full reconstructed blob/tree ContentID, and materializes the result on disk.
func Fetch(ctx context.Context, opts FetchOptions) (*FetchResult, error) {
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return nil, errors.New("oap/workflow: target identifier is required")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	store := opts.Store
	if store == nil {
		dsn := strings.TrimSpace(opts.DBPath)
		if dsn == "" {
			dsn = ":memory:"
		}
		opened, err := sqlite.Open(ctx, dsn)
		if err != nil {
			return nil, err
		}
		defer opened.Close()
		store = opened
	}

	var hc *http.Client
	if opts.Transport != nil {
		hc = &http.Client{Transport: opts.Transport}
	}
	syncClient := &httpsync.Client{
		HTTPClient:  hc,
		BatchLimit:  500,
		RequestZstd: true,
	}

	syncedCount := 0
	peerOrigin := strings.TrimSpace(opts.PeerOrigin)
	if peerOrigin != "" {
		n, _, err := syncClient.SyncAll(ctx, peerOrigin, store)
		if err != nil {
			return nil, fmt.Errorf("oap/workflow: sync from %s: %w", peerOrigin, err)
		}
		syncedCount = n
	}

	manifestJCS, _, err := store.ResolveTargetManifestJCS(ctx, target)
	if err != nil {
		return nil, err
	}
	var peekM manifest.Manifest
	if err := json.Unmarshal(manifestJCS, &peekM); err != nil {
		return nil, err
	}
	pubKS, err := store.GetKeyset(ctx, peekM.PublisherID, peekM.KeysetSequence)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: load publisher keyset (%s, seq %d): %w", peekM.PublisherID, peekM.KeysetSequence, err)
	}
	m, err := manifest.VerifyManifest(manifestJCS, pubKS)
	if err != nil {
		return nil, fmt.Errorf("oap/workflow: manifest verification failed: %w", err)
	}

	var entries []filetree.Entry
	if m.Content.Kind == "tree" {
		if m.Content.TreeMode == "detached" {
			rawTree, err := store.GetObjectJCS(ctx, m.Content.TreeObjectID)
			if err != nil && peerOrigin != "" {
				fetched, ferr := syncClient.FetchObjectAsJCS(ctx, peerOrigin, m.Content.TreeObjectID)
				if ferr == nil {
					if _, _, ierr := store.IngestVerifiedRecord(ctx, fetched); ierr == nil {
						rawTree = fetched
						err = nil
					}
				}
			}
			if err != nil {
				return nil, fmt.Errorf("oap/workflow: load detached tree %s: %w", m.Content.TreeObjectID, err)
			}
			dt, err := manifest.VerifyDetachedTree(rawTree)
			if err != nil {
				return nil, fmt.Errorf("oap/workflow: detached tree verification failed: %w", err)
			}
			if dt.ContentID != m.Content.ID || dt.TotalSize != m.Content.TotalSize || dt.FileCount != m.Content.FileCount || dt.HashAlg != m.Content.HashAlg {
				return nil, fmt.Errorf("oap/workflow: detached tree %s metadata does not match manifest %s", dt.TreeObjectID, m.ManifestID)
			}
			entries = dt.Entries
		} else {
			entries = m.Content.Entries
		}
		if len(entries) == 0 {
			return nil, errors.New("oap/workflow: tree manifest has 0 entries")
		}
	}

	httpsURLs, nonHTTPTransports, err := collectVerifiedHTTPSEndpoints(ctx, store, m.Content.ID, now.Unix())
	if err != nil {
		return nil, err
	}
	if len(httpsURLs) == 0 {
		if len(nonHTTPTransports) > 0 {
			return nil, fmt.Errorf("oap/workflow: no active HTTPS endpoints for %s (advertised transports: %s)",
				m.Content.ID, strings.Join(nonHTTPTransports, ", "))
		}
		return nil, fmt.Errorf("oap/workflow: no verified location announcements found for %s", m.Content.ID)
	}

	switch m.Content.Kind {
	case "blob":
		destFile, err := resolveBlobOutputPath(opts.OutputPath, m.Metadata.Title, m.Content.ID)
		if err != nil {
			return nil, err
		}
		usedURL, err := fetchAndMaterializeBlob(ctx, m, httpsURLs, destFile, opts.AllowInsecureHTTP, opts.Transport, opts.Partial)
		if err != nil {
			return nil, err
		}
		return &FetchResult{
			Target:        target,
			OutputPath:    destFile,
			PublisherID:   m.PublisherID,
			LogicalItemID: m.LogicalItemID,
			ManifestID:    m.ManifestID,
			ContentID:     m.Content.ID,
			Kind:          "blob",
			HashAlg:       string(m.Content.HashAlg),
			FileCount:     1,
			TotalSize:     m.Content.TotalSize,
			SourceURL:     usedURL,
			SyncedRecords: syncedCount,
			Verified:      true,
		}, nil

	case "tree":
		destDir := resolveTreeOutputPath(opts.OutputPath, m.Metadata.Title, m.LogicalItemID)
		usedURL, err := fetchAndMaterializeTree(ctx, m, entries, httpsURLs, destDir, opts.AllowInsecureHTTP, opts.Transport)
		if err != nil {
			return nil, err
		}
		return &FetchResult{
			Target:        target,
			OutputPath:    destDir,
			PublisherID:   m.PublisherID,
			LogicalItemID: m.LogicalItemID,
			ManifestID:    m.ManifestID,
			TreeObjectID:  m.Content.TreeObjectID,
			ContentID:     m.Content.ID,
			Kind:          "tree",
			HashAlg:       string(m.Content.HashAlg),
			FileCount:     m.Content.FileCount,
			TotalSize:     m.Content.TotalSize,
			SourceURL:     usedURL,
			SyncedRecords: syncedCount,
			Verified:      true,
		}, nil

	default:
		return nil, fmt.Errorf("oap/workflow: unsupported manifest content.kind %q", m.Content.Kind)
	}
}

func collectVerifiedHTTPSEndpoints(
	ctx context.Context,
	store *sqlite.Store,
	contentID string,
	nowUnix int64,
) (urls []string, otherTransports []string, err error) {
	rawLocs, err := store.ListLocationsForContent(ctx, contentID)
	if err != nil {
		return nil, nil, err
	}
	seenURLs := map[string]bool{}
	seenOther := map[string]bool{}
	for _, rawLoc := range rawLocs {
		var peek manifest.Location
		if json.Unmarshal(rawLoc, &peek) != nil {
			continue
		}
		annKS, err := store.GetKeyset(ctx, peek.AnnouncerID, peek.KeysetSequence)
		if err != nil {
			continue
		}
		loc, err := manifest.VerifyLocation(rawLoc, annKS)
		if err != nil {
			continue
		}
		if loc.ExpiresAt > 0 && loc.ExpiresAt <= nowUnix {
			continue
		}
		for _, ep := range loc.Endpoints {
			tr, _ := ep["transport"].(string)
			if tr == "https" {
				u, _ := ep["url"].(string)
				u = strings.TrimSpace(u)
				if u != "" && !seenURLs[u] {
					seenURLs[u] = true
					urls = append(urls, u)
				}
			} else if tr != "" && !seenOther[tr] {
				seenOther[tr] = true
				otherTransports = append(otherTransports, tr)
			}
		}
	}
	return urls, otherTransports, nil
}

func fetchAndMaterializeBlob(
	ctx context.Context,
	m *manifest.Manifest,
	candidateURLs []string,
	destFile string,
	allowInsecureHTTP bool,
	transport http.RoundTripper,
	partial *httpsdist.PartialState,
) (string, error) {
	var lastErr error
	for _, epURL := range candidateURLs {
		allowHTTP, allowLocal := endpointPolicyForURL(epURL, allowInsecureHTTP)
		distClient := &httpsdist.Client{
			Transfer:          transport,
			MaxBytes:          maxBytesForDeclared(m.Content.TotalSize),
			AllowInsecureHTTP: allowHTTP,
			AllowLocalNetwork: allowLocal,
		}
		data, err := distClient.FetchVerifiedBlob(ctx, epURL, m.Content.ID, m.Content.TotalSize, partial)
		if err != nil {
			lastErr = err
			continue
		}
		if uint64(len(data)) != m.Content.TotalSize {
			lastErr = fmt.Errorf("oap/workflow: blob size %d != declared %d", len(data), m.Content.TotalSize)
			continue
		}
		if m.Content.SHA256 != "" {
			s256 := sha256.Sum256(data)
			if hex.EncodeToString(s256[:]) != m.Content.SHA256 {
				lastErr = fmt.Errorf("oap/workflow: blob secondary sha256 mismatch")
				continue
			}
		}
		if err := writeFileAtomically(destFile, data, 0644); err != nil {
			return "", err
		}
		// Final on-disk readback verification before declaring success.
		gotDigest, _, gotSize, err := hashFileDual(destFile, m.Content.HashAlg)
		if err != nil {
			_ = os.Remove(destFile)
			return "", err
		}
		gotBlobID := fmt.Sprintf("oap:blob:%s:%s", m.Content.HashAlg, hex.EncodeToString(gotDigest[:]))
		if gotBlobID != m.Content.ID || gotSize != m.Content.TotalSize {
			_ = os.Remove(destFile)
			return "", fmt.Errorf("oap/workflow: on-disk blob verification mismatch (%s != %s)", gotBlobID, m.Content.ID)
		}
		return epURL, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no candidate mirror succeeded")
	}
	return "", fmt.Errorf("oap/workflow: fetch blob %s failed across %d endpoint(s): %w", m.Content.ID, len(candidateURLs), lastErr)
}

func fetchAndMaterializeTree(
	ctx context.Context,
	m *manifest.Manifest,
	entries []filetree.Entry,
	candidateBaseURLs []string,
	destDir string,
	allowInsecureHTTP bool,
	transport http.RoundTripper,
) (string, error) {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", err
	}

	destExists := false
	if st, err := os.Stat(absDest); err == nil {
		if !st.IsDir() {
			return "", fmt.Errorf("oap/workflow: destination %s exists and is not a directory", absDest)
		}
		destExists = true
	} else if !os.IsNotExist(err) {
		return "", err
	}

	workDir := absDest
	var stagingDir string
	if !destExists {
		parent := filepath.Dir(absDest)
		if err := os.MkdirAll(parent, 0755); err != nil {
			return "", err
		}
		stagingDir, err = os.MkdirTemp(parent, ".oap-fetch-*")
		if err != nil {
			return "", err
		}
		defer func() {
			if stagingDir != "" {
				_ = os.RemoveAll(stagingDir)
			}
		}()
		workDir = stagingDir
	}

	var primaryBaseURL string
	for _, entry := range entries {
		if err := filetree.ValidateRelativePath(entry.Path); err != nil {
			return "", err
		}
		targetFile := filepath.Join(workDir, filepath.FromSlash(entry.Path))

		// Resume optimization: skip re-downloading if targetFile already exists on disk and hashes identically.
		if destExists {
			if st, err := os.Lstat(targetFile); err == nil && st.Mode().IsRegular() && uint64(st.Size()) == entry.Size {
				if digest, _, sz, herr := hashFileDual(targetFile, m.Content.HashAlg); herr == nil &&
					sz == entry.Size &&
					crypto.FormatDigest(m.Content.HashAlg, digest) == entry.Hash {
					continue
				}
			}
		}

		expectedBlobID := "oap:blob:" + entry.Hash
		var fileData []byte
		var fileOK bool
		var lastErr error

		for _, rawBase := range candidateBaseURLs {
			baseURL := rawBase
			if !strings.HasSuffix(baseURL, "/") {
				baseURL += "/"
			}
			allowHTTP, allowLocal := endpointPolicyForURL(baseURL, allowInsecureHTTP)
			fileURL, err := httpsdist.ResolveTreeFileURL(baseURL, entry.Path, allowHTTP, allowLocal)
			if err != nil {
				lastErr = err
				continue
			}
			distClient := &httpsdist.Client{
				Transfer:          transport,
				MaxBytes:          maxBytesForDeclared(entry.Size),
				AllowInsecureHTTP: allowHTTP,
				AllowLocalNetwork: allowLocal,
			}
			data, err := distClient.FetchVerifiedBlob(ctx, fileURL, expectedBlobID, entry.Size, nil)
			if err != nil {
				lastErr = err
				continue
			}
			if uint64(len(data)) != entry.Size {
				lastErr = fmt.Errorf("oap/workflow: entry %s size %d != declared %d", entry.Path, len(data), entry.Size)
				continue
			}
			if entry.SHA256 != "" {
				s256 := sha256.Sum256(data)
				if hex.EncodeToString(s256[:]) != entry.SHA256 {
					lastErr = fmt.Errorf("oap/workflow: entry %s secondary sha256 mismatch", entry.Path)
					continue
				}
			}
			fileData = data
			fileOK = true
			if primaryBaseURL == "" {
				primaryBaseURL = baseURL
			}
			break
		}
		if !fileOK {
			if lastErr == nil {
				lastErr = errors.New("no mirror succeeded")
			}
			return "", fmt.Errorf("oap/workflow: fetch %s failed: %w", entry.Path, lastErr)
		}
		if err := writeFileAtomically(targetFile, fileData, 0644); err != nil {
			return "", err
		}
	}

	if !destExists {
		// Full directory WalkDirectory Merkle verification before atomic rename!
		rebuilt, err := filetree.WalkDirectory(workDir, m.Content.HashAlg)
		if err != nil {
			return "", err
		}
		if rebuilt.ContentID != m.Content.ID || rebuilt.TotalSize != m.Content.TotalSize || rebuilt.FileCount != m.Content.FileCount {
			return "", fmt.Errorf("oap/workflow: reconstructed tree %s != manifest %s", rebuilt.ContentID, m.Content.ID)
		}
		if err := os.Rename(stagingDir, absDest); err != nil {
			return "", err
		}
		stagingDir = "" // Disarm cleanup defer
	} else {
		// Re-hash every manifest entry from disk and verify exact Merkle root match.
		diskEntries := make([]filetree.Entry, 0, len(entries))
		for _, entry := range entries {
			p := filepath.Join(absDest, filepath.FromSlash(entry.Path))
			digest, _, sz, err := hashFileDual(p, m.Content.HashAlg)
			if err != nil {
				return "", err
			}
			diskEntries = append(diskEntries, filetree.Entry{
				Path: entry.Path,
				Size: sz,
				Hash: crypto.FormatDigest(m.Content.HashAlg, digest),
			})
		}
		rebuilt, err := filetree.BuildTree(m.Content.HashAlg, diskEntries)
		if err != nil {
			return "", err
		}
		if rebuilt.ContentID != m.Content.ID || rebuilt.TotalSize != m.Content.TotalSize || rebuilt.FileCount != m.Content.FileCount {
			return "", fmt.Errorf("oap/workflow: on-disk tree %s != manifest %s", rebuilt.ContentID, m.Content.ID)
		}
	}

	if primaryBaseURL == "" && len(candidateBaseURLs) > 0 {
		primaryBaseURL = candidateBaseURLs[0]
	}
	return primaryBaseURL, nil
}

// endpointPolicyForURL permits local loopback dev endpoints (localhost,
// 127.0.0.1, ::1) over HTTP while enforcing strict HTTPS and blocking private
// LAN / cloud-metadata SSRF IPs on non-loopback hosts unless allowInsecureHTTP
// is explicitly set.
func endpointPolicyForURL(rawURL string, allowInsecureHTTP bool) (allowHTTP bool, allowLocal bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return allowInsecureHTTP, false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true, true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true, true
	}
	return allowInsecureHTTP, false
}

func maxBytesForDeclared(declared uint64) int64 {
	const floor = 512 * 1024 * 1024
	if declared > uint64(floor) && declared <= jcs.MaxSafeUint {
		return int64(declared)
	}
	return floor
}

func hashFileDual(path string, alg crypto.HashAlg) (primary [32]byte, sha256Hex string, size uint64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return primary, "", 0, err
	}
	defer f.Close()

	hPrimary, err := crypto.NewHasher(alg)
	if err != nil {
		return primary, "", 0, err
	}
	hSHA := sha256.New()
	n, err := io.Copy(io.MultiWriter(hPrimary, hSHA), f)
	if err != nil {
		return primary, "", 0, err
	}
	copy(primary[:], hPrimary.Sum(nil))
	return primary, hex.EncodeToString(hSHA.Sum(nil)), uint64(n), nil
}

func writeFileAtomically(destPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oap-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func resolveBlobOutputPath(outputFlag, title, contentID string) (string, error) {
	safeDefault := sanitizeSingleFileName(title)
	if safeDefault == "artifact" && len(contentID) >= 16 {
		safeDefault = "oap-blob-" + contentID[len(contentID)-12:] + ".bin"
	}
	out := strings.TrimSpace(outputFlag)
	if out == "" {
		return filepath.Abs(safeDefault)
	}
	absOut, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if st, err := os.Stat(absOut); err == nil && st.IsDir() {
		return filepath.Join(absOut, safeDefault), nil
	}
	return absOut, nil
}

func resolveTreeOutputPath(outputFlag, title, logicalItemID string) string {
	out := strings.TrimSpace(outputFlag)
	if out != "" {
		return out
	}
	if idx := strings.LastIndexByte(logicalItemID, ':'); idx >= 0 && idx+1 < len(logicalItemID) {
		slug := sanitizeSingleFileName(strings.ReplaceAll(logicalItemID[idx+1:], "/", "-"))
		if slug != "" && slug != "artifact" {
			return slug
		}
	}
	return sanitizeSingleFileName(title)
}

func slugifyItemName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	res := strings.Trim(b.String(), "-._")
	if res == "" {
		return "artifact"
	}
	return res
}

func sanitizeSingleFileName(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	base = strings.ReplaceAll(base, "/", "_")
	base = strings.ReplaceAll(base, "\\", "_")
	if base == "" || base == "." || base == ".." {
		return "artifact"
	}
	return base
}

func sanitizeTorrentRootName(name string) string {
	s := sanitizeSingleFileName(name)
	if s == "" || strings.Contains(s, "/") {
		return "oap-archive"
	}
	return s
}
