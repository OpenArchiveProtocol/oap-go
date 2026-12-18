package lifecycle

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/jcs"
	"openarchiveprotocol.org/oap/core/keyset"
	"openarchiveprotocol.org/oap/core/manifest"
)

type testIdentity struct {
	ks       *keyset.Descriptor
	ksJCS    []byte
	signers  []manifest.Signer
	recPub   []byte
	recPriv  []byte
}

func newTestIdentity(t *testing.T) testIdentity {
	t.Helper()
	edPub, edPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub, pqPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	recPub, recPriv, _ := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	recB3, recS3, _ := crypto.ComputeRecoveryCommitments(recPub)

	desc := keyset.Descriptor{
		OAPVersion: "0.5",
		Type:       "keyset",
		Sequence:   0,
		Policy:     crypto.PolicyHybridRequired,
		CreatedAt:  1797500000,
		Keys: []keyset.KeyEntry{
			{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(edPub)},
			{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(pqPub)},
		},
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  recB3,
			SHA3256: recS3,
		},
	}
	raw, _ := json.Marshal(desc)
	pubID, _ := keyset.ComputeGenesisPublisherID(raw)
	desc.PublisherID = pubID
	withID, _ := json.Marshal(desc)
	sigIn, _ := jcs.SigningInput("keyset", withID)
	edSig, _ := crypto.Sign(crypto.SigEd25519, edPriv, sigIn)
	pqSig, _ := crypto.Sign(crypto.SigMLDSA65, pqPriv, sigIn)
	desc.Signatures = []keyset.Signature{
		{KeyID: "k-ed-0", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(edSig)},
		{KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(pqSig)},
	}
	signedRaw, _ := json.Marshal(desc)
	ksJCS, _ := jcs.Canonicalize(signedRaw)
	verified, err := keyset.VerifyGenesis(ksJCS)
	if err != nil {
		t.Fatal(err)
	}
	return testIdentity{
		ks:      verified,
		ksJCS:   ksJCS,
		signers: []manifest.Signer{{KeyID: "k-ed-0", Alg: crypto.SigEd25519, PrivKey: edPriv}, {KeyID: "k-pq-0", Alg: crypto.SigMLDSA65, PrivKey: pqPriv}},
		recPub:  recPub,
		recPriv: recPriv,
	}
}

func TestOutOfOrderQuarantineAndEquivocationConvergence(t *testing.T) {
	id := newTestIdentity(t)
	itemID := "oap-item:ai:acme/model"
	m1 := "oap-manifest:blake3:1111111111111111111111111111111111111111111111111111111111111111"
	m2 := "oap-manifest:blake3:2222222222222222222222222222222222222222222222222222222222222222"
	mFork := "oap-manifest:blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

	ev0Bytes, err := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 0,
		Sequence:       0,
		PrevEventID:    nil,
		LogicalItemID:  itemID,
		EventKind:      EventPublish,
		ManifestID:     m1,
		CreatedAt:      1797500100,
	}, id.signers...)
	if err != nil {
		t.Fatal(err)
	}
	ev0, _ := VerifyEvent(ev0Bytes, id.ks)

	// Two equivocating seq=1 events signed by the same publisher!
	ev1ABytes, err := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 0,
		Sequence:       1,
		PrevEventID:    &ev0.EventID,
		LogicalItemID:  itemID,
		EventKind:      EventNewVersion,
		ManifestID:     m2,
		CreatedAt:      1797500200,
	}, id.signers...)
	if err != nil {
		t.Fatal(err)
	}
	ev1A, _ := VerifyEvent(ev1ABytes, id.ks)

	ev1BBytes, err := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 0,
		Sequence:       1,
		PrevEventID:    &ev0.EventID,
		LogicalItemID:  itemID,
		EventKind:      EventNewVersion,
		ManifestID:     mFork,
		CreatedAt:      1797500201,
	}, id.signers...)
	if err != nil {
		t.Fatal(err)
	}
	ev1B, _ := VerifyEvent(ev1BBytes, id.ks)

	// Engine A: receives ev1B, then ev1A, then ev0, and keyset LAST (100% reverse order!)
	engA := NewEngine(64)
	if applied, err := engA.IngestEvent(ev1BBytes, 0); err != nil || applied {
		t.Fatalf("expected quarantine for ev1B before keyset, got applied=%v err=%v", applied, err)
	}
	_, _ = engA.IngestEvent(ev1ABytes, 0)
	_, _ = engA.IngestEvent(ev0Bytes, 0)
	if _, err := engA.IngestKeyset(id.ksJCS); err != nil {
		t.Fatalf("IngestKeyset: %v", err)
	}

	// Engine B: receives keyset -> ev0 -> ev1A -> ev1B (normal forward order)
	engB := NewEngine(64)
	_, _ = engB.IngestKeyset(id.ksJCS)
	_, _ = engB.IngestEvent(ev0Bytes, 0)
	_, _ = engB.IngestEvent(ev1ABytes, 0)
	_, _ = engB.IngestEvent(ev1BBytes, 0)

	stA, okA := engA.ResolveItem(itemID)
	stB, okB := engB.ResolveItem(itemID)
	if !okA || !okB {
		t.Fatalf("expected resolved item on both engines")
	}
	if stA.HeadEventID != stB.HeadEventID || stA.ActiveManifestID != stB.ActiveManifestID {
		t.Fatalf("order-dependent divergence! A=%+v vs B=%+v", stA, stB)
	}
	if !stA.EquivocationDetected {
		t.Fatalf("expected EquivocationDetected=true")
	}
	wantWinner := ev1A.EventID
	if ev1B.EventID < wantWinner {
		wantWinner = ev1B.EventID
	}
	if stA.HeadEventID != wantWinner {
		t.Fatalf("equivocation tie-breaker picked %s, want lowest hex %s", stA.HeadEventID, wantWinner)
	}
}

func TestColdSLHDSARecoveryOverridesCompromisedHotRotation(t *testing.T) {
	id := newTestIdentity(t)
	eng := NewEngine(64)
	if _, err := eng.IngestKeyset(id.ksJCS); err != nil {
		t.Fatal(err)
	}

	// Attacker steals hot keys (seq 0) and rotates to attacker hot keyset (seq 1),
	// then tombstones the publisher's item!
	attEdPub, attEdPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	attPQPub, attPQPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	attSigners := []manifest.Signer{
		{KeyID: "att-ed", Alg: crypto.SigEd25519, PrivKey: attEdPriv},
		{KeyID: "att-pq", Alg: crypto.SigMLDSA65, PrivKey: attPQPriv},
	}
	attKS := keyset.Descriptor{
		OAPVersion:  "0.5",
		Type:        "keyset",
		PublisherID: id.ks.PublisherID,
		Sequence:    1,
		Policy:      crypto.PolicyHybridRequired,
		CreatedAt:   1797500500,
		Keys: []keyset.KeyEntry{
			{KeyID: "att-ed", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_event"}, PubKey: hex.EncodeToString(attEdPub)},
			{KeyID: "att-pq", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_event"}, PubKey: hex.EncodeToString(attPQPub)},
		},
	}
	attUnsigned, _ := json.Marshal(attKS)
	attSigIn, _ := jcs.SigningInput("keyset", attUnsigned)
	s1, _ := crypto.Sign(crypto.SigEd25519, attEdPriv, attSigIn)
	s2, _ := crypto.Sign(crypto.SigMLDSA65, attPQPriv, attSigIn)
	attKS.Signatures = []keyset.Signature{
		{KeyID: "att-ed", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(s1)},
		{KeyID: "att-pq", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(s2)},
	}
	attKSJCS, _ := json.Marshal(attKS)
	attKSJCS, _ = jcs.Canonicalize(attKSJCS)
	if _, err := eng.IngestKeyset(attKSJCS); err != nil {
		t.Fatalf("attacker hot rotation should initially verify: %v", err)
	}

	itemID := "oap-item:lib:press/book-1"
	mGood := "oap-manifest:blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ev0Bytes, _ := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 0,
		Sequence:       0,
		LogicalItemID:  itemID,
		EventKind:      EventPublish,
		ManifestID:     mGood,
		CreatedAt:      1797500100,
	}, id.signers...)
	ev0, _ := VerifyEvent(ev0Bytes, id.ks)
	_, _ = eng.IngestEvent(ev0Bytes, 0)

	// Attacker tombstones item using seq=1 hot keyset
	attTombBytes, _ := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 1,
		Sequence:       1,
		PrevEventID:    &ev0.EventID,
		LogicalItemID:  itemID,
		EventKind:      EventTombstone,
		CreatedAt:      1797500600,
	}, attSigners...)
	_, _ = eng.IngestEvent(attTombBytes, 0)

	stBefore, _ := eng.ResolveItem(itemID)
	if stBefore.Status != StatusTombstoned {
		t.Fatalf("expected tombstoned before recovery, got %s", stBefore.Status)
	}

	// Legitimate owner reveals offline SLH-DSA-SHA2-128s recovery key committed in seq=0!
	recEdPub, recEdPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	recPQPub, recPQPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	nextRecPub, _, _ := crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	nextB3, nextS3, _ := crypto.ComputeRecoveryCommitments(nextRecPub)

	recoveredKS := keyset.Descriptor{
		OAPVersion:  "0.5",
		Type:        "keyset",
		PublisherID: id.ks.PublisherID,
		Sequence:    1,
		Policy:      crypto.PolicyHybridRequired,
		CreatedAt:   1797500700,
		Keys: []keyset.KeyEntry{
			{KeyID: "rec-ed-1", Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(recEdPub)},
			{KeyID: "rec-pq-1", Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(recPQPub)},
		},
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  nextB3,
			SHA3256: nextS3,
		},
	}
	recKSUnsigned, _ := json.Marshal(recoveredKS)
	recKSSigIn, _ := jcs.SigningInput("keyset", recKSUnsigned)
	rs1, _ := crypto.Sign(crypto.SigEd25519, recEdPriv, recKSSigIn)
	rs2, _ := crypto.Sign(crypto.SigMLDSA65, recPQPriv, recKSSigIn)
	recoveredKS.Signatures = []keyset.Signature{
		{KeyID: "rec-ed-1", Alg: crypto.SigEd25519, Sig: hex.EncodeToString(rs1)},
		{KeyID: "rec-pq-1", Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(rs2)},
	}
	recKSJCS, _ := json.Marshal(recoveredKS)
	recKSJCS, _ = jcs.Canonicalize(recKSJCS)

	rotBytes, err := SignEvent(&Event{
		PublisherID:            id.ks.PublisherID,
		KeysetSequence:         0,
		Sequence:               0,
		EventKind:              EventRotateKeys,
		NewKeysetSequence:      1,
		RevealedRecoveryPubKey: hex.EncodeToString(id.recPub),
		CreatedAt:              1797500700,
	}, manifest.Signer{KeyID: "cold-slh-0", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: id.recPriv})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := eng.IngestColdRecovery(rotBytes, recKSJCS); err != nil {
		t.Fatalf("IngestColdRecovery failed: %v", err)
	}

	// Attacker's seq=1 tombstone MUST be rolled back, restoring active mGood!
	stAfter, ok := eng.ResolveItem(itemID)
	if !ok || stAfter.Status != StatusActive || stAfter.ActiveManifestID != mGood {
		t.Fatalf("cold recovery failed to evict attacker tombstone: %+v", stAfter)
	}
}

func buildSignedHybridKeyset(
	t *testing.T,
	pubID string,
	seq uint64,
	createdAt int64,
) (ksJCS []byte, signers []manifest.Signer, recPub []byte, recPriv []byte) {
	t.Helper()
	edPub, edPriv, _ := crypto.GenerateKeyPair(crypto.SigEd25519, nil)
	pqPub, pqPriv, _ := crypto.GenerateKeyPair(crypto.SigMLDSA65, nil)
	recPub, recPriv, _ = crypto.GenerateKeyPair(crypto.SigSLHDSASHA2_128s, nil)
	recB3, recS3, _ := crypto.ComputeRecoveryCommitments(recPub)

	edID := "ed-rot"
	pqID := "pq-rot"
	ks := keyset.Descriptor{
		OAPVersion:  "0.5",
		Type:        "keyset",
		PublisherID: pubID,
		Sequence:    seq,
		Policy:      crypto.PolicyHybridRequired,
		CreatedAt:   createdAt,
		Keys: []keyset.KeyEntry{
			{KeyID: edID, Alg: crypto.SigEd25519, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(edPub)},
			{KeyID: pqID, Alg: crypto.SigMLDSA65, Usage: []string{"sign_keyset", "sign_manifest", "sign_event"}, PubKey: hex.EncodeToString(pqPub)},
		},
		NextRecoveryCommitments: &keyset.RecoveryCommitments{
			Alg:     crypto.SigSLHDSASHA2_128s,
			BLAKE3:  recB3,
			SHA3256: recS3,
		},
	}
	unsigned, _ := json.Marshal(ks)
	sigIn, _ := jcs.SigningInput("keyset", unsigned)
	s1, _ := crypto.Sign(crypto.SigEd25519, edPriv, sigIn)
	s2, _ := crypto.Sign(crypto.SigMLDSA65, pqPriv, sigIn)
	ks.Signatures = []keyset.Signature{
		{KeyID: edID, Alg: crypto.SigEd25519, Sig: hex.EncodeToString(s1)},
		{KeyID: pqID, Alg: crypto.SigMLDSA65, Sig: hex.EncodeToString(s2)},
	}
	raw, _ := json.Marshal(ks)
	ksJCS, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	signers = []manifest.Signer{
		{KeyID: edID, Alg: crypto.SigEd25519, PrivKey: edPriv},
		{KeyID: pqID, Alg: crypto.SigMLDSA65, PrivKey: pqPriv},
	}
	return ksJCS, signers, recPub, recPriv
}

func TestMechanicalLowestBaseSequenceAndCompetingColdReveals(t *testing.T) {
	id := newTestIdentity(t)

	// 1. Lowest base_keyset_sequence S=0 cold reveal MUST evict both an attacker's
	// hot S=0->1 rotation AND the attacker's subsequent cold S=1->2 reveal!
	attHotS1JCS, _, attRecPub1, attRecPriv1 := buildSignedHybridKeyset(t, id.ks.PublisherID, 1, 1797500500)
	attColdS2JCS, attS2Signers, _, _ := buildSignedHybridKeyset(t, id.ks.PublisherID, 2, 1797500600)
	attRotS1ToS2, err := SignEvent(&Event{
		PublisherID:            id.ks.PublisherID,
		KeysetSequence:         1,
		Sequence:               0,
		EventKind:              EventRotateKeys,
		NewKeysetSequence:      2,
		RevealedRecoveryPubKey: hex.EncodeToString(attRecPub1),
		CreatedAt:              1797500600,
	}, manifest.Signer{KeyID: "att-cold-1", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: attRecPriv1})
	if err != nil {
		t.Fatal(err)
	}

	ownerColdS1JCS, ownerS1Signers, _, _ := buildSignedHybridKeyset(t, id.ks.PublisherID, 1, 1797500700)
	ownerRotS0ToS1, err := SignEvent(&Event{
		PublisherID:            id.ks.PublisherID,
		KeysetSequence:         0,
		Sequence:               0,
		EventKind:              EventRotateKeys,
		NewKeysetSequence:      1,
		RevealedRecoveryPubKey: hex.EncodeToString(id.recPub),
		CreatedAt:              1797500700,
	}, manifest.Signer{KeyID: "owner-cold-0", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: id.recPriv})
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(64)
	_, _ = eng.IngestKeyset(id.ksJCS)
	if _, err := eng.IngestKeyset(attHotS1JCS); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.IngestColdRecovery(attRotS1ToS2, attColdS2JCS); err != nil {
		t.Fatal(err)
	}
	itemID := "oap-item:archive:contested-corpus"
	mGood := "oap-manifest:blake3:1212121212121212121212121212121212121212121212121212121212121212"
	mBad := "oap-manifest:blake3:dededededededededededededededededededededededededededededededede"
	attEv0, _ := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 2,
		Sequence:       0,
		LogicalItemID:  itemID,
		EventKind:      EventPublish,
		ManifestID:     mBad,
		CreatedAt:      1797500610,
	}, attS2Signers...)
	_, _ = eng.IngestEvent(attEv0, 0)

	// Now real owner reveals S=0's cold key: MUST evict seq=1 AND seq=2 (including attacker's cold reveal at S=1)!
	if _, err := eng.IngestColdRecovery(ownerRotS0ToS1, ownerColdS1JCS); err != nil {
		t.Fatalf("owner S=0 cold recovery failed: %v", err)
	}
	if _, stillHasS2 := eng.ActiveKeyset(id.ks.PublisherID, 2); stillHasS2 {
		t.Fatalf("attacker's S=1->2 cold keyset must be evicted by S=0 cold recovery")
	}
	if _, exists := eng.ResolveItem(itemID); exists {
		t.Fatalf("attacker's seq=2 event must be purged after S=0 cold recovery")
	}
	ownerEv0, _ := SignEvent(&Event{
		PublisherID:    id.ks.PublisherID,
		KeysetSequence: 1,
		Sequence:       0,
		LogicalItemID:  itemID,
		EventKind:      EventPublish,
		ManifestID:     mGood,
		CreatedAt:      1797500710,
	}, ownerS1Signers...)
	if applied, err := eng.IngestEvent(ownerEv0, 0); err != nil || !applied {
		t.Fatalf("owner event after recovery failed: applied=%v err=%v", applied, err)
	}
	if eng.IsPublisherEquivocated(id.ks.PublisherID) {
		t.Fatalf("S=0 cold override over S=1 must NOT flag same-base cold equivocation")
	}

	// 2. Two competing valid cold reveals at the SAME base_keyset_sequence S=0
	// must converge identically regardless of arrival order and flag equivocation!
	forkAKSJCS, _, _, _ := buildSignedHybridKeyset(t, id.ks.PublisherID, 1, 1797500800)
	forkBKSJCS, _, _, _ := buildSignedHybridKeyset(t, id.ks.PublisherID, 1, 1797500801)
	rotA, _ := SignEvent(&Event{
		PublisherID:            id.ks.PublisherID,
		KeysetSequence:         0,
		Sequence:               0,
		EventKind:              EventRotateKeys,
		NewKeysetSequence:      1,
		RevealedRecoveryPubKey: hex.EncodeToString(id.recPub),
		CreatedAt:              1797500800,
	}, manifest.Signer{KeyID: "cold-0", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: id.recPriv})
	rotB, _ := SignEvent(&Event{
		PublisherID:            id.ks.PublisherID,
		KeysetSequence:         0,
		Sequence:               0,
		EventKind:              EventRotateKeys,
		NewKeysetSequence:      1,
		RevealedRecoveryPubKey: hex.EncodeToString(id.recPub),
		CreatedAt:              1797500801,
	}, manifest.Signer{KeyID: "cold-0", Alg: crypto.SigSLHDSASHA2_128s, PrivKey: id.recPriv})

	eng1 := NewEngine(64)
	_, _ = eng1.IngestKeyset(id.ksJCS)
	_, _ = eng1.IngestColdRecovery(rotA, forkAKSJCS)
	_, _ = eng1.IngestColdRecovery(rotB, forkBKSJCS)

	eng2 := NewEngine(64)
	_, _ = eng2.IngestKeyset(id.ksJCS)
	_, _ = eng2.IngestColdRecovery(rotB, forkBKSJCS)
	_, _ = eng2.IngestColdRecovery(rotA, forkAKSJCS)

	ks1, ok1 := eng1.ActiveKeyset(id.ks.PublisherID, 1)
	ks2, ok2 := eng2.ActiveKeyset(id.ks.PublisherID, 1)
	if !ok1 || !ok2 || ks1.Keys[0].PubKey != ks2.Keys[0].PubKey {
		t.Fatalf("competing cold reveals diverged across arrival order: %+v vs %+v", ks1, ks2)
	}
	if !eng1.IsPublisherEquivocated(id.ks.PublisherID) || !eng2.IsPublisherEquivocated(id.ks.PublisherID) {
		t.Fatalf("expected IsPublisherEquivocated=true on competing S=0 cold reveals")
	}
}
