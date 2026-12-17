package nostrface

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
)

func TestOpenFaceKind2003ZeroDownloadBridge(t *testing.T) {
	// OpenFace v0.4.3 NIP-35 kind:2003 syndication fixture carrying
	// btih: 74315edc8eadb7c1473b4d10134190175f932a36 and
	// btmh: d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815.
	pub, priv, err := crypto.GenerateKeyPair(crypto.SigSecp256k1Schnorr, nil)
	if err != nil {
		t.Fatal(err)
	}
	npub, err := EncodeNIP19Npub(pub)
	if err != nil || !strings.HasPrefix(npub, "npub1") {
		t.Fatalf("EncodeNIP19Npub failed: %v (%s)", err, npub)
	}

	const (
		v1  = "74315edc8eadb7c1473b4d10134190175f932a36"
		v2  = "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815"
		rev = "3ef64303abd0e81681d257437fc35d1ab0d49519"
	)
	pr := strings.Repeat("aa", 32)
	sha := strings.Repeat("bb", 32)

	ev := &NostrEvent{
		PubKey:    hex.EncodeToString(pub),
		CreatedAt: 1797500000,
		Kind:      KindTorrent,
		Tags: [][]string{
			{"x", v1},
			{"btmh", "1220" + v2},
			{"title", "unsloth/Qwen4-35B-A3B-GGUF"},
			{"size", "123456"},
			{"d", "model:unsloth/Qwen4-35B-A3B-GGUF::" + rev},
			{"openface_repo", "model", "unsloth/Qwen4-35B-A3B-GGUF", "", rev},
			{"file", "Qwen4-Q4_K_M.gguf", "123456", pr, sha},
		},
		Content: "OpenFace syndicated model",
	}

	commitBytes, err := serializeNIP01Commitment(ev)
	if err != nil {
		t.Fatal(err)
	}
	idSum := sha256.Sum256(commitBytes)
	ev.ID = hex.EncodeToString(idSum[:])

	// Sign raw 32-byte NIP-01 event ID directly using btcec schnorr via crypto
	// Note: crypto.Sign(SigSecp256k1Schnorr) hashes msg with SHA256, and
	// NIP-01 ID is SHA256(commitBytes), so signing commitBytes yields a valid
	// signature over idSum!
	sigBytes, err := crypto.Sign(crypto.SigSecp256k1Schnorr, priv, commitBytes)
	if err != nil {
		t.Fatal(err)
	}
	ev.Sig = hex.EncodeToString(sigBytes)

	bridged, err := BridgeKind2003(ev, nil)
	if err != nil {
		t.Fatalf("BridgeKind2003 failed: %v", err)
	}
	if bridged.InfoHashV1 != v1 || bridged.InfoHashV2 != v2 {
		t.Fatalf("infohash mismatch: v1=%s v2=%s", bridged.InfoHashV1, bridged.InfoHashV2)
	}
	if bridged.CanonicalRootName != "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0" {
		t.Fatalf("CanonicalRootName = %q", bridged.CanonicalRootName)
	}
	if bridged.Tree == nil || !strings.HasPrefix(bridged.Tree.ContentID, "oap:tree:sha256:") {
		t.Fatalf("expected zero-download oap:tree:sha256 ContentID, got %+v", bridged.Tree)
	}
	if bridged.Tree.Entries[0].BTMHPiecesRoot != pr {
		t.Fatalf("expected btmh_pieces_root preserved from 5-element OpenFace file tag")
	}
}

func TestNativeNostrFaceITagsAndCompactedGuard(t *testing.T) {
	pub, priv, err := crypto.GenerateKeyPair(crypto.SigSecp256k1Schnorr, nil)
	if err != nil {
		t.Fatal(err)
	}
	const (
		v1       = "74315edc8eadb7c1473b4d10134190175f932a36"
		v2       = "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815"
		goldenID = "oap:tree:sha256:af27def061b9446adbaf37af63fd72649c1fa5d07f0281c66899efd315445f6b"
	)

	signEv := func(ev *NostrEvent) *NostrEvent {
		t.Helper()
		cb, err := serializeNIP01Commitment(ev)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(cb)
		ev.ID = hex.EncodeToString(sum[:])
		sig, err := crypto.Sign(crypto.SigSecp256k1Schnorr, priv, cb)
		if err != nil {
			t.Fatal(err)
		}
		ev.Sig = hex.EncodeToString(sig)
		return ev
	}

	// 1. Native NostrFace kind:2003 with ["i", "btmh:1220<hex>"] and compacted inline files + explicit ["i", "oap:..."]
	compactedEv := signEv(&NostrEvent{
		PubKey:    hex.EncodeToString(pub),
		CreatedAt: 1797500000,
		Kind:      KindTorrent,
		Tags: [][]string{
			{"title", "org/compacted-dataset"},
			{"d", "org/compacted-dataset"},
			{"x", v1},
			{"i", "btmh:1220" + v2},
			{"i", goldenID},
			{"size", "16390"},
			{"file", "a.txt", "5"},
			{"sha256", "a.txt", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
		},
		Content: "Compacted dataset",
	})
	b1, err := BridgeKind2003(compactedEv, nil)
	if err != nil {
		t.Fatalf("BridgeKind2003 compacted failed: %v", err)
	}
	if b1.InfoHashV2 != v2 {
		t.Fatalf("InfoHashV2 = %q, want %q", b1.InfoHashV2, v2)
	}
	if b1.OAPContentID != goldenID {
		t.Fatalf("OAPContentID = %q, want %q", b1.OAPContentID, goldenID)
	}
	if b1.Tree != nil {
		t.Fatalf("expected nil partial Tree when inline files are truncated")
	}

	// 2. Legacy truncated event without explicit ["i", "oap:..."] leaves OAPContentID unresolved
	legacyTruncEv := signEv(&NostrEvent{
		PubKey:    hex.EncodeToString(pub),
		CreatedAt: 1797500000,
		Kind:      KindTorrent,
		Tags: [][]string{
			{"title", "org/legacy-truncated"},
			{"d", "org/legacy-truncated"},
			{"x", v1},
			{"i", "btmh:1220" + v2},
			{"size", "16390"},
			{"file", "a.txt", "5"},
			{"sha256", "a.txt", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
		},
	})
	b2, err := BridgeKind2003(legacyTruncEv, nil)
	if err != nil {
		t.Fatalf("BridgeKind2003 legacyTrunc failed: %v", err)
	}
	if b2.Tree != nil || b2.OAPContentID != "" {
		t.Fatalf("expected unresolved OAPContentID on legacy truncated event, got %q", b2.OAPContentID)
	}
}
