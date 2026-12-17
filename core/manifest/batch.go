package manifest

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
)

const (
	batchLeafDomainPrefix = "OAP-BATCH-LEAF-v0.5\x00"
	batchNodeDomainPrefix = "OAP-BATCH-NODE-v0.5\x00"
)

var (
	ErrInvalidBatch      = errors.New("oap/manifest: invalid witness-aggregated batch")
	ErrBatchProofInvalid = errors.New("oap/manifest: Merkle inclusion proof failed batch verification")
)

// BatchHeader is the single post-quantum signed envelope authenticating N
// same-publisher manifests/events in Batch Witness Aggregation mode.
type BatchHeader struct {
	OAPVersion      string             `json:"oap_version"`
	Type            string             `json:"type"` // "batch"
	PublisherID     string             `json:"publisher_id"`
	KeysetSequence  uint64             `json:"keyset_sequence"`
	CreatedAt       int64              `json:"created_at"`
	ItemCount       int                `json:"item_count"`
	BatchMerkleRoot string             `json:"batch_merkle_root"` // 64-char blake3 hex
	Signatures      []keyset.Signature `json:"signatures,omitempty"`
}

// MerkleStep encodes one sibling hash along a binary Merkle inclusion branch.
type MerkleStep struct {
	Position string `json:"pos"`  // "left" (sibling is on the left) | "right" (sibling is on the right)
	HashHex  string `json:"hash"` // 64-char lowercase blake3 hex
}

// BatchProof allows any individual sig_mode="batch_aggregated" record extracted
// from a batch to be verified standalone offline without the rest of the batch.
type BatchProof struct {
	BatchHeader BatchHeader  `json:"batch_header"`
	LeafIndex   int          `json:"leaf_index"`
	Branch      []MerkleStep `json:"branch"`
}

// BatchMemberInput supplies one unsigned manifest or event to aggregate.
type BatchMemberInput struct {
	RecordType string // "manifest" | "event"
	RawJSON    []byte
}

// BuildWitnessAggregatedBatch signs N same-publisher manifests/events with ONE
// hybrid post-quantum signature on the BatchHeader and returns each member's
// canonical JCS JSON injected with `"sig_mode": "batch_aggregated"` and its
// standalone `batch_proof` Merkle inclusion branch.
func BuildWitnessAggregatedBatch(
	publisherID string,
	keysetSequence uint64,
	createdAt int64,
	members []BatchMemberInput,
	signers ...Signer,
) (*BatchHeader, [][]byte, error) {
	if len(members) == 0 || publisherID == "" {
		return nil, nil, ErrInvalidBatch
	}

	preparedMaps := make([]map[string]any, len(members))
	leaves := make([][32]byte, len(members))

	for i, m := range members {
		var obj map[string]any
		if err := json.Unmarshal(m.RawJSON, &obj); err != nil {
			return nil, nil, err
		}
		obj["oap_version"] = "0.5"
		obj["type"] = m.RecordType
		obj["publisher_id"] = publisherID
		obj["keyset_sequence"] = keysetSequence
		delete(obj, "signatures")
		delete(obj, "batch_proof")
		obj["sig_mode"] = "batch_aggregated"

		if m.RecordType == "manifest" {
			tmp, err := json.Marshal(obj)
			if err != nil {
				return nil, nil, err
			}
			id, err := ComputeManifestID(tmp)
			if err != nil {
				return nil, nil, err
			}
			obj["manifest_id"] = id
		}

		serialized, err := json.Marshal(obj)
		if err != nil {
			return nil, nil, err
		}
		sigIn, err := jcs.SigningInput(m.RecordType, serialized)
		if err != nil {
			return nil, nil, err
		}
		leafPre := make([]byte, len(batchLeafDomainPrefix)+len(sigIn))
		copy(leafPre, batchLeafDomainPrefix)
		copy(leafPre[len(batchLeafDomainPrefix):], sigIn)
		leaves[i], _ = crypto.Hash(crypto.HashBLAKE3, leafPre)
		preparedMaps[i] = obj
	}

	root, branches := buildBatchMerkleTreeWithProofs(leaves)

	hdr := BatchHeader{
		OAPVersion:      "0.5",
		Type:            "batch",
		PublisherID:     publisherID,
		KeysetSequence:  keysetSequence,
		CreatedAt:       createdAt,
		ItemCount:       len(members),
		BatchMerkleRoot: hex.EncodeToString(root[:]),
	}
	hdrUnsigned, err := json.Marshal(hdr)
	if err != nil {
		return nil, nil, err
	}
	hdrSigIn, err := jcs.SigningInput("batch", hdrUnsigned)
	if err != nil {
		return nil, nil, err
	}
	sigs, err := signPreimage(hdrSigIn, signers)
	if err != nil {
		return nil, nil, err
	}
	hdr.Signatures = sigs

	outRecords := make([][]byte, len(members))
	for i, obj := range preparedMaps {
		obj["batch_proof"] = BatchProof{
			BatchHeader: hdr,
			LeafIndex:   i,
			Branch:      branches[i],
		}
		raw, err := json.Marshal(obj)
		if err != nil {
			return nil, nil, err
		}
		canon, err := jcs.Canonicalize(raw)
		if err != nil {
			return nil, nil, err
		}
		outRecords[i] = canon
	}
	return &hdr, outRecords, nil
}

// VerifyRecordBatchProof verifies a standalone sig_mode="batch_aggregated"
// record against its Merkle inclusion branch and the BatchHeader's post-quantum
// keyset signatures.
func VerifyRecordBatchProof(
	recordType string,
	rawRecordJSON []byte,
	proof *BatchProof,
	ks *keyset.Descriptor,
) error {
	if proof == nil || ks == nil {
		return ErrBatchProofInvalid
	}
	hdr := proof.BatchHeader
	if hdr.OAPVersion != "0.5" || hdr.Type != "batch" || hdr.ItemCount <= 0 {
		return ErrBatchProofInvalid
	}
	if hdr.PublisherID != ks.PublisherID || hdr.KeysetSequence != ks.Sequence {
		return fmt.Errorf("%w: batch header keyset mismatch", ErrBatchProofInvalid)
	}

	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if err := keyset.VerifyRecordSignatures(ks, "batch", hdrBytes); err != nil {
		return fmt.Errorf("%w: batch header signature invalid: %v", ErrBatchProofInvalid, err)
	}

	wantRoot, err := crypto.ParseLowerHex32(hdr.BatchMerkleRoot)
	if err != nil {
		return ErrBatchProofInvalid
	}

	sigIn, err := jcs.SigningInput(recordType, rawRecordJSON)
	if err != nil {
		return err
	}
	leafPre := make([]byte, len(batchLeafDomainPrefix)+len(sigIn))
	copy(leafPre, batchLeafDomainPrefix)
	copy(leafPre[len(batchLeafDomainPrefix):], sigIn)
	cur, _ := crypto.Hash(crypto.HashBLAKE3, leafPre)

	var nodeBuf [len(batchNodeDomainPrefix) + 64]byte
	copy(nodeBuf[:len(batchNodeDomainPrefix)], batchNodeDomainPrefix)

	for _, step := range proof.Branch {
		sib, err := crypto.ParseLowerHex32(step.HashHex)
		if err != nil {
			return ErrBatchProofInvalid
		}
		switch step.Position {
		case "left":
			copy(nodeBuf[len(batchNodeDomainPrefix):len(batchNodeDomainPrefix)+32], sib[:])
			copy(nodeBuf[len(batchNodeDomainPrefix)+32:], cur[:])
		case "right":
			copy(nodeBuf[len(batchNodeDomainPrefix):len(batchNodeDomainPrefix)+32], cur[:])
			copy(nodeBuf[len(batchNodeDomainPrefix)+32:], sib[:])
		default:
			return ErrBatchProofInvalid
		}
		cur, _ = crypto.Hash(crypto.HashBLAKE3, nodeBuf[:])
	}

	if cur != wantRoot {
		return ErrBatchProofInvalid
	}
	return nil
}

func buildBatchMerkleTreeWithProofs(leaves [][32]byte) ([32]byte, [][]MerkleStep) {
	n := len(leaves)
	branches := make([][]MerkleStep, n)
	// Track which original leaf indices belong to each subtree node at the current level.
	type trackedNode struct {
		hash    [32]byte
		members []int
	}
	cur := make([]trackedNode, n)
	for i := 0; i < n; i++ {
		cur[i] = trackedNode{hash: leaves[i], members: []int{i}}
	}

	var nodeBuf [len(batchNodeDomainPrefix) + 64]byte
	copy(nodeBuf[:len(batchNodeDomainPrefix)], batchNodeDomainPrefix)

	for len(cur) > 1 {
		next := make([]trackedNode, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				left := cur[i]
				right := cur[i+1]
				rightHex := hex.EncodeToString(right.hash[:])
				leftHex := hex.EncodeToString(left.hash[:])
				for _, idx := range left.members {
					branches[idx] = append(branches[idx], MerkleStep{Position: "right", HashHex: rightHex})
				}
				for _, idx := range right.members {
					branches[idx] = append(branches[idx], MerkleStep{Position: "left", HashHex: leftHex})
				}
				copy(nodeBuf[len(batchNodeDomainPrefix):len(batchNodeDomainPrefix)+32], left.hash[:])
				copy(nodeBuf[len(batchNodeDomainPrefix)+32:], right.hash[:])
				parentHash, _ := crypto.Hash(crypto.HashBLAKE3, nodeBuf[:])
				combined := make([]int, 0, len(left.members)+len(right.members))
				combined = append(combined, left.members...)
				combined = append(combined, right.members...)
				next = append(next, trackedNode{hash: parentHash, members: combined})
			} else {
				// Odd node promoted unchanged without sibling step.
				next = append(next, cur[i])
			}
		}
		cur = next
	}
	return cur[0].hash, branches
}
