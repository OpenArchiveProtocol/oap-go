// Package lifecycle implements OAP v0.5 Publication Lifecycle Events
// (publish, update, new_version, supersede, revoke, tombstone, rotate_keys)
// and a deterministic, order-independent state machine supporting quarantine
// buffering, equivocation tie-breaking, and mechanical lowest-base-sequence
// cold SLH-DSA-SHA2-128s recovery with competing-reveal tie-breaking.
package lifecycle

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/manifest"
)

const eventIDDomainPrefix = "OAP-EVENT-ID-v0.5\x00"

type EventKind string

const (
	EventPublish    EventKind = "publish"
	EventUpdate     EventKind = "update"
	EventNewVersion EventKind = "new_version"
	EventSupersede  EventKind = "supersede"
	EventRevoke     EventKind = "revoke"
	EventTombstone  EventKind = "tombstone"
	EventRotateKeys EventKind = "rotate_keys"
)

type VerificationTier int

const (
	TierClassicalVerified VerificationTier = 1
	TierPQCheckpointed    VerificationTier = 2
	TierHybridOrNativePQ  VerificationTier = 3
)

var (
	ErrInvalidEvent        = errors.New("oap/lifecycle: invalid lifecycle event")
	ErrEventIDMismatch     = errors.New("oap/lifecycle: deterministic event_id mismatch")
	ErrQuarantineFull      = errors.New("oap/lifecycle: out-of-order quarantine buffer full")
	ErrUnknownTargetKeyset = errors.New("oap/lifecycle: base keyset for cold recovery not found")
)

// Event models an OAP v0.5 Publication Lifecycle Event.
type Event struct {
	OAPVersion             string               `json:"oap_version"`
	Type                   string               `json:"type"`
	EventID                string               `json:"event_id,omitempty"`
	PublisherID            string               `json:"publisher_id"`
	KeysetSequence         uint64               `json:"keyset_sequence"`
	Sequence               uint64               `json:"sequence"`
	PrevEventID            *string              `json:"prev_event_id"`
	LogicalItemID          string               `json:"logical_item_id,omitempty"`
	EventKind              EventKind            `json:"event_kind"`
	ManifestID             string               `json:"manifest_id,omitempty"`
	SupersededManifestID   string               `json:"superseded_manifest_id,omitempty"`
	NewKeysetSequence      uint64               `json:"new_keyset_sequence,omitempty"`
	RevealedRecoveryPubKey string               `json:"revealed_recovery_pubkey,omitempty"`
	Reason                 string               `json:"reason,omitempty"`
	CreatedAt              int64                `json:"created_at"`
	SigMode                string               `json:"sig_mode,omitempty"`
	BatchProof             *manifest.BatchProof `json:"batch_proof,omitempty"`
	Signatures             []keyset.Signature   `json:"signatures,omitempty"`
}

// ComputeEventID derives "oap-event:blake3:<hex>" omitting event_id, signatures,
// sig_mode, and batch_proof.
func ComputeEventID(rawJSON []byte) (string, error) {
	canon, err := jcs.StripFieldsAndCanonicalize(rawJSON, "event_id", "signatures", "sig_mode", "batch_proof")
	if err != nil {
		return "", err
	}
	preimage := append([]byte(eventIDDomainPrefix), canon...)
	sum, err := crypto.Hash(crypto.HashBLAKE3, preimage)
	if err != nil {
		return "", err
	}
	return "oap-event:blake3:" + hex.EncodeToString(sum[:]), nil
}

// SignEvent populates OAPVersion, Type, EventID, and Signatures, returning canonical JCS bytes.
func SignEvent(ev *Event, signers ...manifest.Signer) ([]byte, error) {
	cp := *ev
	cp.OAPVersion = "0.5"
	cp.Type = "event"
	cp.Signatures = nil
	cp.BatchProof = nil

	unsigned, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	id, err := ComputeEventID(unsigned)
	if err != nil {
		return nil, err
	}
	cp.EventID = id
	withID, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	sigIn, err := jcs.SigningInput("event", withID)
	if err != nil {
		return nil, err
	}
	sigs := make([]keyset.Signature, 0, len(signers))
	for _, s := range signers {
		rawSig, err := crypto.Sign(s.Alg, s.PrivKey, sigIn)
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, keyset.Signature{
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

// VerifyEvent checks strict JCS compliance, deterministic event_id, causal
// sequence==0 invariant (prev_event_id == nil iff sequence == 0), and keyset signatures.
func VerifyEvent(rawJSON []byte, ks *keyset.Descriptor) (*Event, error) {
	if _, err := jcs.Canonicalize(rawJSON); err != nil {
		return nil, err
	}
	var ev Event
	if err := json.Unmarshal(rawJSON, &ev); err != nil {
		return nil, err
	}
	if ev.OAPVersion != "0.5" || ev.Type != "event" {
		return nil, ErrInvalidEvent
	}
	if (ev.Sequence == 0 && ev.PrevEventID != nil) || (ev.Sequence > 0 && ev.PrevEventID == nil) {
		return nil, fmt.Errorf("%w: sequence %d inconsistent with prev_event_id", ErrInvalidEvent, ev.Sequence)
	}
	wantID, err := ComputeEventID(rawJSON)
	if err != nil {
		return nil, err
	}
	if ev.EventID != wantID {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrEventIDMismatch, ev.EventID, wantID)
	}
	if ks != nil {
		if ev.PublisherID != ks.PublisherID || ev.KeysetSequence != ks.Sequence {
			return nil, fmt.Errorf("%w: keyset sequence mismatch", ErrInvalidEvent)
		}
		if ev.SigMode == "batch_aggregated" {
			if err := manifest.VerifyRecordBatchProof("event", rawJSON, ev.BatchProof, ks); err != nil {
				return nil, err
			}
		} else {
			if err := keyset.VerifyRecordSignatures(ks, "event", rawJSON); err != nil {
				return nil, err
			}
		}
	}
	return &ev, nil
}

// ItemStatus represents the resolved state of a logical_item_id.
type ItemStatus string

const (
	StatusActive     ItemStatus = "active"
	StatusRevoked    ItemStatus = "revoked"
	StatusTombstoned ItemStatus = "tombstoned"
)

// ItemState holds the deterministic converged state for a logical_item_id.
type ItemState struct {
	LogicalItemID        string
	PublisherID          string
	Status               ItemStatus
	ActiveManifestID     string
	VersionHistory       []string // Ordered manifest_ids across publish/new_version/supersede
	HeadEventID          string
	HeadSequence         uint64
	HeadTier             VerificationTier
	HeadCheckpointSeq    uint64 // 0 if not yet finalized in a checkpoint
	EquivocationDetected bool
}

type appliedEventRecord struct {
	ev            *Event
	rawJSON       []byte
	keysetDigest  string
	tier          VerificationTier
	checkpointSeq uint64
}

type quarantinedEvent struct {
	rawJSON       []byte
	checkpointSeq uint64
}

type coldRecoveryRecord struct {
	keysetDigest  string
	checkpointSeq uint64
}

// Engine resolves out-of-order OAP keysets and lifecycle events deterministically.
type Engine struct {
	maxQuarantine int
	// publisher_id -> sequence -> verified keyset descriptor
	keysets map[string]map[uint64]*keyset.Descriptor
	// publisher_id -> sequence -> canonical JCS bytes of active keyset
	keysetJCS map[string]map[uint64][]byte
	// publisher_id -> sequence -> winning cold SLH-DSA recovery metadata
	coldRecovered map[string]map[uint64]coldRecoveryRecord
	// publisher_id -> true if competing cold-recovery reveals occurred at identical base sequence
	publisherEquivocated map[string]bool
	// logical_item_id -> sequence -> winning appliedEventRecord
	itemStreams map[string]map[uint64]appliedEventRecord
	// logical_item_id -> true if conflicting valid events at same sequence were seen
	equivocated map[string]bool
	quarantine  []quarantinedEvent
}

// NewEngine creates a lifecycle resolution engine with bounded quarantine capacity.
func NewEngine(maxQuarantine int) *Engine {
	if maxQuarantine <= 0 {
		maxQuarantine = 4096
	}
	return &Engine{
		maxQuarantine:        maxQuarantine,
		keysets:              make(map[string]map[uint64]*keyset.Descriptor),
		keysetJCS:            make(map[string]map[uint64][]byte),
		coldRecovered:        make(map[string]map[uint64]coldRecoveryRecord),
		publisherEquivocated: make(map[string]bool),
		itemStreams:          make(map[string]map[uint64]appliedEventRecord),
		equivocated:          make(map[string]bool),
	}
}

// IsPublisherEquivocated reports whether two distinct valid cold-recovery
// reveals competed at the same base keyset sequence for publisherID.
func (e *Engine) IsPublisherEquivocated(publisherID string) bool {
	return e.publisherEquivocated[publisherID]
}

// ActiveKeyset returns the currently active verified keyset for (publisherID, sequence), if present.
func (e *Engine) ActiveKeyset(publisherID string, sequence uint64) (*keyset.Descriptor, bool) {
	pm := e.keysets[publisherID]
	if pm == nil || pm[sequence] == nil {
		return nil, false
	}
	return pm[sequence], true
}

func tierForPolicy(p crypto.Policy, checkpointSeq uint64) VerificationTier {
	switch p {
	case crypto.PolicyHybridRequired, crypto.PolicyPQOnly:
		return TierHybridOrNativePQ
	default:
		if checkpointSeq > 0 {
			return TierPQCheckpointed
		}
		return TierClassicalVerified
	}
}

// IngestKeyset validates and registers a Genesis (sequence == 0) or hot-rotated
// Keyset Descriptor (sequence > 0, enforcing Trusted-Genesis Binding and Strict
// No-Downgrade against sequence - 1), then drains quarantined events.
func (e *Engine) IngestKeyset(rawKeysetJSON []byte) (*keyset.Descriptor, error) {
	canon, err := jcs.Canonicalize(rawKeysetJSON)
	if err != nil {
		return nil, err
	}
	var desc keyset.Descriptor
	if err := json.Unmarshal(canon, &desc); err != nil {
		return nil, err
	}
	if desc.Sequence == 0 {
		verified, err := keyset.VerifyGenesis(canon)
		if err != nil {
			return nil, err
		}
		if e.keysets[verified.PublisherID] == nil {
			e.keysets[verified.PublisherID] = make(map[uint64]*keyset.Descriptor)
			e.keysetJCS[verified.PublisherID] = make(map[uint64][]byte)
		}
		e.keysets[verified.PublisherID][0] = verified
		e.keysetJCS[verified.PublisherID][0] = canon
		e.drainQuarantine()
		return verified, nil
	}

	pubMap := e.keysets[desc.PublisherID]
	if pubMap == nil || pubMap[desc.Sequence-1] == nil {
		return nil, fmt.Errorf("oap/lifecycle: prerequisite keyset sequence %d missing for %s", desc.Sequence-1, desc.PublisherID)
	}
	// If this sequence was already established via a cold SLH-DSA recovery, ignore competing hot keysets.
	if _, isCold := e.coldRecovered[desc.PublisherID][desc.Sequence]; isCold {
		return pubMap[desc.Sequence], nil
	}
	prev := pubMap[desc.Sequence-1]
	if desc.PrevKeysetDigest != nil && *desc.PrevKeysetDigest != "" {
		wantPrev, err := keyset.ComputeKeysetDigest(e.keysetJCS[desc.PublisherID][desc.Sequence-1])
		if err != nil {
			return nil, err
		}
		if *desc.PrevKeysetDigest != wantPrev {
			// Attached to an evicted hot/cold predecessor fork; ignore cleanly.
			if pubMap[desc.Sequence] != nil {
				return pubMap[desc.Sequence], nil
			}
			return nil, fmt.Errorf("%w: prev_keyset_digest %s != %s", keyset.ErrInvalidRotation, *desc.PrevKeysetDigest, wantPrev)
		}
	}
	if err := crypto.ValidatePolicyRotation(prev.Policy, desc.Policy); err != nil {
		return nil, err
	}
	if err := keyset.VerifyRecordSignatures(&desc, "keyset", canon); err != nil {
		return nil, err
	}
	pubMap[desc.Sequence] = &desc
	e.keysetJCS[desc.PublisherID][desc.Sequence] = canon
	e.drainQuarantine()
	return &desc, nil
}

// IngestColdRecovery executes OAP Core v0.5/v0.6 Section 8.2 Rule 1 with
// finalizedCheckpointSeq == 0.
func (e *Engine) IngestColdRecovery(rawRotateEventJSON []byte, rawReplacementKeysetJSON []byte) (*keyset.Descriptor, error) {
	return e.IngestColdRecoveryAtCheckpoint(rawRotateEventJSON, rawReplacementKeysetJSON, 0)
}

// IngestColdRecoveryAtCheckpoint executes OAP Core Section 8.2 Rule 1
// (Mechanical Lowest-Base-Sequence Cold Recovery Precedence):
//  1. Validates a rotate_keys event targeting base_keyset_sequence S (revealing
//     the offline slh-dsa-sha2-128s public key pre-committed in keyset[S]).
//  2. Verifies the SLH-DSA signature on rotate_keys and Strict No-Downgrade on
//     replacement keyset S+1.
//  3. If another distinct valid cold reveal already targeted the SAME base
//     sequence S, flags publisher equivocation and breaks ties deterministically
//     by earliest finalizedCheckpointSeq (non-zero lower wins) and then lowest
//     ComputeKeysetDigest(replacement_keyset).
//  4. Evicts all hot-rotated keysets >= S+1, all cold reveals rooted at S' > S,
//     and all events signed under evicted keysets.
func (e *Engine) IngestColdRecoveryAtCheckpoint(
	rawRotateEventJSON []byte,
	rawReplacementKeysetJSON []byte,
	finalizedCheckpointSeq uint64,
) (*keyset.Descriptor, error) {
	if _, err := jcs.Canonicalize(rawRotateEventJSON); err != nil {
		return nil, err
	}
	canonReplacement, err := jcs.Canonicalize(rawReplacementKeysetJSON)
	if err != nil {
		return nil, err
	}
	var rotEv Event
	if err := json.Unmarshal(rawRotateEventJSON, &rotEv); err != nil {
		return nil, err
	}
	if rotEv.EventKind != EventRotateKeys || rotEv.RevealedRecoveryPubKey == "" {
		return nil, fmt.Errorf("%w: expected rotate_keys with revealed_recovery_pubkey", ErrInvalidEvent)
	}
	wantEvID, err := ComputeEventID(rawRotateEventJSON)
	if err != nil {
		return nil, err
	}
	if rotEv.EventID != wantEvID {
		return nil, ErrEventIDMismatch
	}

	pubMap := e.keysets[rotEv.PublisherID]
	baseKS := pubMap[rotEv.KeysetSequence]
	if baseKS == nil || baseKS.NextRecoveryCommitments == nil {
		return nil, ErrUnknownTargetKeyset
	}

	recPubBytes, err := hex.DecodeString(rotEv.RevealedRecoveryPubKey)
	if err != nil {
		return nil, err
	}
	if err := crypto.VerifyRecoveryCommitments(
		recPubBytes,
		baseKS.NextRecoveryCommitments.BLAKE3,
		baseKS.NextRecoveryCommitments.SHA3256,
	); err != nil {
		return nil, err
	}

	// Verify SLH-DSA-SHA2-128s cold recovery signature over the rotate_keys event.
	rotSigIn, err := jcs.SigningInput("event", rawRotateEventJSON)
	if err != nil {
		return nil, err
	}
	verifiedColdSig := false
	for _, s := range rotEv.Signatures {
		if s.Alg == crypto.SigSLHDSASHA2_128s {
			sigBytes, err := hex.DecodeString(s.Sig)
			if err != nil {
				continue
			}
			if err := crypto.Verify(crypto.SigSLHDSASHA2_128s, recPubBytes, rotSigIn, sigBytes); err == nil {
				verifiedColdSig = true
				break
			}
		}
	}
	if !verifiedColdSig {
		return nil, fmt.Errorf("%w: missing valid slh-dsa-sha2-128s recovery signature", ErrInvalidEvent)
	}

	var newKS keyset.Descriptor
	if err := json.Unmarshal(canonReplacement, &newKS); err != nil {
		return nil, err
	}
	targetSeq := baseKS.Sequence + 1
	if newKS.PublisherID != baseKS.PublisherID || newKS.Sequence != targetSeq || rotEv.NewKeysetSequence != targetSeq {
		return nil, fmt.Errorf("%w: recovery keyset sequence must equal %d", ErrInvalidEvent, targetSeq)
	}
	if newKS.PrevKeysetDigest != nil && *newKS.PrevKeysetDigest != "" {
		wantPrev, err := keyset.ComputeKeysetDigest(e.keysetJCS[baseKS.PublisherID][baseKS.Sequence])
		if err != nil {
			return nil, err
		}
		if *newKS.PrevKeysetDigest != wantPrev {
			return nil, fmt.Errorf("%w: prev_keyset_digest %s != %s", keyset.ErrInvalidRotation, *newKS.PrevKeysetDigest, wantPrev)
		}
	}
	if err := crypto.ValidatePolicyRotation(baseKS.Policy, newKS.Policy); err != nil {
		return nil, err
	}
	if err := keyset.VerifyRecordSignatures(&newKS, "keyset", canonReplacement); err != nil {
		return nil, err
	}

	newDigest, err := keyset.ComputeKeysetDigest(canonReplacement)
	if err != nil {
		return nil, err
	}

	if e.coldRecovered[baseKS.PublisherID] == nil {
		e.coldRecovered[baseKS.PublisherID] = make(map[uint64]coldRecoveryRecord)
	}
	if inc, alreadyCold := e.coldRecovered[baseKS.PublisherID][targetSeq]; alreadyCold {
		if inc.keysetDigest == newDigest {
			if inc.checkpointSeq == 0 && finalizedCheckpointSeq > 0 {
				inc.checkpointSeq = finalizedCheckpointSeq
				e.coldRecovered[baseKS.PublisherID][targetSeq] = inc
			}
			return pubMap[targetSeq], nil
		}
		// Competing distinct cold-recovery reveal at the SAME base_keyset_sequence S!
		e.publisherEquivocated[baseKS.PublisherID] = true
		if !coldRevealWins(finalizedCheckpointSeq, newDigest, inc.checkpointSeq, inc.keysetDigest) {
			return pubMap[targetSeq], nil
		}
	}

	// Evict all hot/cold keysets at sequence >= targetSeq (including any attacker
	// cold reveals rooted at S' >= targetSeq) and purge events signed under them!
	for seq := range pubMap {
		if seq >= targetSeq {
			delete(pubMap, seq)
			delete(e.keysetJCS[baseKS.PublisherID], seq)
		}
	}
	for seq := range e.coldRecovered[baseKS.PublisherID] {
		if seq > targetSeq {
			delete(e.coldRecovered[baseKS.PublisherID], seq)
		}
	}
	for itemID, seqMap := range e.itemStreams {
		var purgeFrom *uint64
		for seq, rec := range seqMap {
			if rec.ev.PublisherID == baseKS.PublisherID && rec.ev.KeysetSequence >= targetSeq {
				if purgeFrom == nil || seq < *purgeFrom {
					s := seq
					purgeFrom = &s
				}
			}
		}
		if purgeFrom != nil {
			for seq := range seqMap {
				if seq >= *purgeFrom {
					delete(seqMap, seq)
				}
			}
			if len(seqMap) == 0 {
				delete(e.itemStreams, itemID)
			}
		}
	}

	pubMap[targetSeq] = &newKS
	e.keysetJCS[baseKS.PublisherID][targetSeq] = canonReplacement
	e.coldRecovered[baseKS.PublisherID][targetSeq] = coldRecoveryRecord{
		keysetDigest:  newDigest,
		checkpointSeq: finalizedCheckpointSeq,
	}
	e.drainQuarantine()
	return &newKS, nil
}

func coldRevealWins(candChk uint64, candDigest string, incChk uint64, incDigest string) bool {
	if candChk != incChk {
		if candChk > 0 && incChk == 0 {
			return true
		}
		if candChk == 0 && incChk > 0 {
			return false
		}
		return candChk < incChk
	}
	return candDigest < incDigest
}

// IngestEvent validates or quarantines a lifecycle event, resolving causal
// sequences and equivocations deterministically regardless of arrival order.
// Returns (appliedNow == true) if applied immediately, or (false, nil) if
// placed in quarantine awaiting causal prerequisites.
func (e *Engine) IngestEvent(rawEventJSON []byte, finalizedCheckpointSeq uint64) (bool, error) {
	if _, err := jcs.Canonicalize(rawEventJSON); err != nil {
		return false, err
	}
	var peek Event
	if err := json.Unmarshal(rawEventJSON, &peek); err != nil {
		return false, err
	}
	if peek.OAPVersion != "0.5" || peek.Type != "event" || peek.LogicalItemID == "" {
		return false, ErrInvalidEvent
	}

	applied, quarantineNeeded, err := e.tryApplyEvent(rawEventJSON, finalizedCheckpointSeq)
	if err != nil {
		return false, err
	}
	if quarantineNeeded {
		if len(e.quarantine) >= e.maxQuarantine {
			return false, ErrQuarantineFull
		}
		cp := append([]byte(nil), rawEventJSON...)
		e.quarantine = append(e.quarantine, quarantinedEvent{rawJSON: cp, checkpointSeq: finalizedCheckpointSeq})
		return false, nil
	}
	if applied {
		e.drainQuarantine()
	}
	return applied, nil
}

func (e *Engine) tryApplyEvent(rawEventJSON []byte, checkpointSeq uint64) (applied bool, needQuarantine bool, err error) {
	var peek Event
	if err := json.Unmarshal(rawEventJSON, &peek); err != nil {
		return false, false, err
	}
	pubMap := e.keysets[peek.PublisherID]
	if pubMap == nil || pubMap[peek.KeysetSequence] == nil {
		return false, true, nil
	}
	ks := pubMap[peek.KeysetSequence]

	ev, err := VerifyEvent(rawEventJSON, ks)
	if err != nil {
		// If signature fails because a losing hot/cold keyset at KeysetSequence was
		// superseded by a winning cold recovery, drop without poisoning the stream.
		if _, isCold := e.coldRecovered[peek.PublisherID][peek.KeysetSequence]; isCold {
			return false, false, nil
		}
		return false, false, err
	}

	stream := e.itemStreams[ev.LogicalItemID]
	if ev.Sequence > 0 {
		if stream == nil {
			return false, true, nil
		}
		prevRec, ok := stream[ev.Sequence-1]
		if !ok {
			return false, true, nil
		}
		if prevRec.ev.PublisherID != ev.PublisherID {
			return false, false, fmt.Errorf("%w: cross-publisher hijack on %s", ErrInvalidEvent, ev.LogicalItemID)
		}
		if ev.PrevEventID == nil || *ev.PrevEventID != prevRec.ev.EventID {
			// Attached to a losing equivocated fork; drop cleanly.
			return false, false, nil
		}
	}

	ksDigest, _ := keyset.ComputeKeysetDigest(e.keysetJCS[ev.PublisherID][ev.KeysetSequence])
	incoming := appliedEventRecord{
		ev:            ev,
		rawJSON:       append([]byte(nil), rawEventJSON...),
		keysetDigest:  ksDigest,
		tier:          tierForPolicy(ks.Policy, checkpointSeq),
		checkpointSeq: checkpointSeq,
	}

	if stream == nil {
		stream = make(map[uint64]appliedEventRecord)
		e.itemStreams[ev.LogicalItemID] = stream
	}

	if existing, exists := stream[ev.Sequence]; exists {
		if existing.ev.EventID == ev.EventID {
			if existing.checkpointSeq == 0 && checkpointSeq > 0 {
				incoming.tier = tierForPolicy(ks.Policy, checkpointSeq)
				stream[ev.Sequence] = incoming
			}
			return false, false, nil
		}
		e.equivocated[ev.LogicalItemID] = true
		if winsEquivocationTieBreak(incoming, existing) {
			stream[ev.Sequence] = incoming
			for s := range stream {
				if s > ev.Sequence {
					delete(stream, s)
				}
			}
			return true, false, nil
		}
		return false, false, nil
	}

	stream[ev.Sequence] = incoming
	return true, false, nil
}

// winsEquivocationTieBreak implements OAP Core Section 8.2 Rule 3:
//  1. Higher verification tier (hybrid_pq/pq_native > pq_checkpointed > classical_verified)
//  2. Earlier finalized checkpoint sequence (non-zero lower wins)
//  3. Lexicographically lower event_id string
func winsEquivocationTieBreak(candidate, incumbent appliedEventRecord) bool {
	if candidate.tier != incumbent.tier {
		return candidate.tier > incumbent.tier
	}
	if candidate.checkpointSeq != incumbent.checkpointSeq {
		if candidate.checkpointSeq > 0 && incumbent.checkpointSeq == 0 {
			return true
		}
		if candidate.checkpointSeq == 0 && incumbent.checkpointSeq > 0 {
			return false
		}
		return candidate.checkpointSeq < incumbent.checkpointSeq
	}
	return candidate.ev.EventID < incumbent.ev.EventID
}

func (e *Engine) drainQuarantine() {
	for len(e.quarantine) > 0 {
		progressed := false
		remaining := make([]quarantinedEvent, 0, len(e.quarantine))
		for _, q := range e.quarantine {
			applied, stillQuarantined, err := e.tryApplyEvent(q.rawJSON, q.checkpointSeq)
			if err != nil {
				continue
			}
			if applied {
				progressed = true
				continue
			}
			if stillQuarantined {
				remaining = append(remaining, q)
			}
		}
		e.quarantine = remaining
		if !progressed {
			break
		}
	}
}

// ResolveItem computes the current converged ItemState for logicalItemID.
func (e *Engine) ResolveItem(logicalItemID string) (*ItemState, bool) {
	stream := e.itemStreams[logicalItemID]
	if len(stream) == 0 {
		return nil, false
	}
	seqs := make([]uint64, 0, len(stream))
	for s := range stream {
		seqs = append(seqs, s)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	state := &ItemState{
		LogicalItemID:        logicalItemID,
		EquivocationDetected: e.equivocated[logicalItemID],
	}

	var expected uint64
	for _, s := range seqs {
		if s != expected {
			break
		}
		expected++
		rec := stream[s]
		ev := rec.ev
		state.PublisherID = ev.PublisherID
		if e.publisherEquivocated[ev.PublisherID] {
			state.EquivocationDetected = true
		}
		state.HeadEventID = ev.EventID
		state.HeadSequence = ev.Sequence
		state.HeadTier = rec.tier
		state.HeadCheckpointSeq = rec.checkpointSeq

		switch ev.EventKind {
		case EventPublish:
			state.Status = StatusActive
			state.ActiveManifestID = ev.ManifestID
			state.VersionHistory = []string{ev.ManifestID}
		case EventUpdate:
			if state.Status != StatusTombstoned {
				state.Status = StatusActive
				state.ActiveManifestID = ev.ManifestID
			}
		case EventNewVersion:
			state.Status = StatusActive
			state.ActiveManifestID = ev.ManifestID
			state.VersionHistory = append(state.VersionHistory, ev.ManifestID)
		case EventSupersede:
			state.Status = StatusActive
			state.ActiveManifestID = ev.ManifestID
			replaced := false
			for i, old := range state.VersionHistory {
				if old == ev.SupersededManifestID {
					state.VersionHistory[i] = ev.ManifestID
					replaced = true
				}
			}
			if !replaced {
				state.VersionHistory = append(state.VersionHistory, ev.ManifestID)
			}
		case EventRevoke:
			state.Status = StatusRevoked
		case EventTombstone:
			state.Status = StatusTombstoned
			state.ActiveManifestID = ""
		}
	}
	return state, true
}
