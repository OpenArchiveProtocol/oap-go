package btcanonical

import (
	"bytes"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
)

func TestCanonicalPackingV11OfflineGoldenVector(t *testing.T) {
	// Shared Canonical Packing Standard v1/v1.1 offline golden vector:
	// component-wise sorting places "a/b" BEFORE "a.txt", indexed BEP-47 pads
	// (.pad/1-245759, .pad/2-262139), 256 KiB piece length, 442-byte info dict.
	res, err := PackInMemory([]FileInput{
		{Path: "a.txt", Data: []byte("hello")},
		{Path: "a/b", Data: bytes.Repeat([]byte("x"), 16385)},
	}, PackOptions{
		RootName:    "golden",
		PieceLength: 256 * 1024,
		PadLastFile: true,
		PadIndexed:  true,
		HashAlg:     crypto.HashBLAKE3,
	})
	if err != nil {
		t.Fatalf("PackInMemory: %v", err)
	}
	if len(res.InfoBytes) != 442 {
		t.Fatalf("InfoBytes len = %d, want 442", len(res.InfoBytes))
	}
	if res.InfoHashV1 != "d43217e5af66216a8e48ce8c10d05fd9d2aa1909" {
		t.Fatalf("InfoHashV1 = %s, want d43217e5af66216a8e48ce8c10d05fd9d2aa1909", res.InfoHashV1)
	}
	if res.InfoHashV2 != "d32a8c1e6387e894af6f1edea849b007500cd690e549a847f52abc1355b2df98" {
		t.Fatalf("InfoHashV2 = %s, want d32a8c1e6387e894af6f1edea849b007500cd690e549a847f52abc1355b2df98", res.InfoHashV2)
	}
	if res.Tree.Entries[0].Path != "a/b" || res.Tree.Entries[1].Path != "a.txt" {
		t.Fatalf("unexpected OAP FileTree ordering: %+v", res.Tree.Entries)
	}
	if res.Tree.Entries[0].BTMHPiecesRoot == "" || res.Tree.Entries[1].BTMHPiecesRoot == "" {
		t.Fatalf("expected BEP-52 btmh_pieces_root on non-empty entries")
	}
}

func TestCanonicalPackingV11Exact477ByteVector(t *testing.T) {
	// Exact 477-byte Canonical Packing Standard v1.1 conformance vector shared
	// across open-weights (hf-archiver.mjs), OpenFace v0.4.3+, and OAP v0.5.
	res, err := PackInMemory([]FileInput{
		{Path: "a.txt", Data: []byte("hello")},
		{Path: "a/b", Data: bytes.Repeat([]byte("x"), 16385)},
	}, PackOptions{
		RootName:    "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
		PieceLength: 256 * 1024,
		PadLastFile: true,
		PadIndexed:  true,
		HashAlg:     crypto.HashSHA256,
	})
	if err != nil {
		t.Fatalf("PackInMemory: %v", err)
	}
	if len(res.InfoBytes) != 477 {
		t.Fatalf("InfoBytes len = %d, want 477", len(res.InfoBytes))
	}
	if res.InfoHashV1 != "74315edc8eadb7c1473b4d10134190175f932a36" {
		t.Fatalf("InfoHashV1 = %s, want 74315edc8eadb7c1473b4d10134190175f932a36", res.InfoHashV1)
	}
	if res.InfoHashV2 != "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815" {
		t.Fatalf("InfoHashV2 = %s, want d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815", res.InfoHashV2)
	}
	const wantTreeID = "oap:tree:sha256:af27def061b9446adbaf37af63fd72649c1fa5d07f0281c66899efd315445f6b"
	if res.Tree.ContentID != wantTreeID {
		t.Fatalf("Tree.ContentID = %s, want %s", res.Tree.ContentID, wantTreeID)
	}
}

func TestPieceLengthLadderBoundaries(t *testing.T) {
	const KiB = 1024
	const MiB = 1024 * 1024
	cases := []struct {
		total uint64
		want  int
	}{
		{0, 256 * KiB},
		{524_288_000, 256 * KiB},
		{524_288_001, 512 * KiB},
		{67_108_864_000, 32 * MiB},
		{67_108_864_001, 64 * MiB},
		{3_825_205_248_000, 64 * MiB},
		{3_825_205_248_001, 128 * MiB},
	}
	for _, tc := range cases {
		if got := PirateFacePieceLength(tc.total); got != tc.want {
			t.Errorf("PirateFacePieceLength(%d) = %d, want %d", tc.total, got, tc.want)
		}
	}
}
