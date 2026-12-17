package nostrface

import (
	"encoding/json"
	"fmt"

	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/manifest"
)

// MigrationOutcome classifies each legacy kind:2003 event processed under
// oap.nostrface@0.1 (drafts/v0.6/nostrface.md §2).
type MigrationOutcome struct {
	EventID           string   `json:"event_id"`
	Status            string   `json:"status"` // "imported" | "unresolved_hashes" | "quarantined"
	PublisherID       string   `json:"publisher_id,omitempty"`
	LogicalItemID     string   `json:"logical_item_id,omitempty"`
	ManifestID        string   `json:"manifest_id,omitempty"`
	ContentID         string   `json:"content_id,omitempty"`
	MissingFileHashes []string `json:"missing_file_hashes,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// MigrationBatch holds topologically ordered JCS records synthesized from
// verified kind:2003 events plus per-event classification outcomes.
type MigrationBatch struct {
	Records            [][]byte           `json:"-"`
	Outcomes           []MigrationOutcome `json:"outcomes"`
	ImportedCount      int                `json:"imported_count"`
	UnresolvedCount    int                `json:"unresolved_count"`
	QuarantinedCount   int                `json:"quarantined_count"`
}

// RecordIngester is satisfied by *sqlite.Store.
type RecordIngester interface {
	IngestVerifiedRecord(rawRecordJSON []byte) (objectID string, cursor int64, err error)
}

// SynthesizeBridgedRecords converts a verified kind:2003 event with complete
// per-file SHA-256 hashes into a topologically ordered pair of JCS records:
//  1. Deterministic classical_witness Genesis Keyset (type: "keyset")
//  2. Detached FileTree (type: "tree")
//  3. Bridged Manifest (type: "manifest", sig_mode: "bridged_nostr_nip01")
//     embedding the exact verbatim NIP-01 event in provenance.nostr_event so
//     any independent node can verify the author's BIP-340 Schnorr signature.
func SynthesizeBridgedRecords(ev *NostrEvent) (recordsJCS [][]byte, outcome MigrationOutcome) {
	if ev == nil {
		return nil, MigrationOutcome{Status: "quarantined", Error: "nil event"}
	}
	outcome.EventID = ev.ID

	res, err := BridgeKind2003(ev, nil)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}
	outcome.PublisherID = res.PublisherID
	outcome.LogicalItemID = res.LogicalItemID

	if res.Tree == nil || len(res.MissingFileHashes) > 0 {
		outcome.Status = "unresolved_hashes"
		outcome.MissingFileHashes = res.MissingFileHashes
		return nil, outcome
	}

	dt, treeJCS, err := manifest.NewDetachedTree(res.Tree)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = fmt.Sprintf("detached tree: %v", err)
		return nil, outcome
	}

	extIDs := map[string]string{
		"nostr_event_id": ev.ID,
	}
	if res.InfoHashV1 != "" {
		extIDs["btih"] = res.InfoHashV1
	}
	if res.InfoHashV2 != "" {
		extIDs["btmh"] = res.InfoHashV2
	}

	// Marshal & unmarshal ev into a generic map so JCS handles integer types cleanly.
	rawEvBytes, err := json.Marshal(ev)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}
	var evMap map[string]any
	if err := json.Unmarshal(rawEvBytes, &evMap); err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}

	m := manifest.Manifest{
		OAPVersion:     "0.5",
		Type:           "manifest",
		PublisherID:    res.PublisherID,
		KeysetSequence: 0,
		LogicalItemID:  res.LogicalItemID,
		CreatedAt:      ev.CreatedAt,
		Content: manifest.ContentSection{
			ID:           res.Tree.ContentID,
			Kind:         "tree",
			HashAlg:      res.Tree.HashAlg,
			TotalSize:    res.Tree.TotalSize,
			FileCount:    res.Tree.FileCount,
			TreeMode:     "detached",
			TreeObjectID: dt.TreeObjectID,
		},
		Metadata: manifest.MetadataSection{
			Title:       res.Title,
			Summary:     ev.Content,
			ExternalIDs: extIDs,
		},
		Provenance: map[string]any{
			"bridge_profile":    "oap.nostrface@0.1",
			"bridge_source":     "nostr:kind:2003:" + ev.ID,
			"verification_tier": "classical_verified",
			"nostr_event":       evMap,
		},
		SigMode: "bridged_nostr_nip01",
	}
	if res.UpstreamRevision != "" {
		m.Provenance["upstream_revision"] = res.UpstreamRevision
	}

	unsignedBytes, err := json.Marshal(m)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}
	mID, err := manifest.ComputeManifestID(unsignedBytes)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}
	m.ManifestID = mID

	withIDBytes, err := json.Marshal(m)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}
	manifestJCS, err := jcs.Canonicalize(withIDBytes)
	if err != nil {
		outcome.Status = "quarantined"
		outcome.Error = err.Error()
		return nil, outcome
	}

	outcome.Status = "imported"
	outcome.ManifestID = mID
	outcome.ContentID = res.Tree.ContentID
	return [][]byte{res.GenesisKeysetJCS, treeJCS, manifestJCS}, outcome
}

// MigrateEvents processes a slice of legacy NIP-35 kind:2003 events under
// oap.nostrface@0.1, returning topologically ordered deduplicated JCS records
// and per-event import/unresolved/quarantined classification.
func MigrateEvents(events []NostrEvent) *MigrationBatch {
	batch := &MigrationBatch{
		Outcomes: make([]MigrationOutcome, 0, len(events)),
	}
	seenKeyset := map[string]bool{}
	seenObject := map[string]bool{}

	for i := range events {
		recs, out := SynthesizeBridgedRecords(&events[i])
		batch.Outcomes = append(batch.Outcomes, out)
		switch out.Status {
		case "imported":
			batch.ImportedCount++
			if !seenKeyset[out.PublisherID] {
				seenKeyset[out.PublisherID] = true
				batch.Records = append(batch.Records, recs[0])
			}
			treeKey := string(recs[1])
			if !seenObject[treeKey] {
				seenObject[treeKey] = true
				batch.Records = append(batch.Records, recs[1])
			}
			if !seenObject[out.ManifestID] {
				seenObject[out.ManifestID] = true
				batch.Records = append(batch.Records, recs[2])
			}
		case "unresolved_hashes":
			batch.UnresolvedCount++
		default:
			batch.QuarantinedCount++
		}
	}
	return batch
}
