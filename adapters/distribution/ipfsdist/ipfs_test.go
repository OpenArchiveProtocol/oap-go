package ipfsdist

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestCIDv1ValidationAndCIDv0Conversion(t *testing.T) {
	// Golden vector from spec/drafts/v0.6/vectors.json ("archive\n")
	raw := []byte("archive\n")
	cid := RawCIDv1(raw)
	const wantGolden = "bafkreibxdylm5gafdi7kplz6v34lq7ljamyvj623wm62gsowchypvydb2y"
	if cid.Canonical != wantGolden {
		t.Fatalf("RawCIDv1 = %s, want %s", cid.Canonical, wantGolden)
	}

	parsed, err := ParseCanonicalCIDv1(wantGolden)
	if err != nil || parsed.Codec != CodecRaw {
		t.Fatalf("ParseCanonicalCIDv1 failed: %v", err)
	}

	// Uppercase / non-canonical base32 must be rejected
	if _, err := ParseCanonicalCIDv1("BAFKREIBXDYLM5GAFDI7KPLZ6V34LQ7LJAMYVJ623WM62GSOWCHYPVYDB2Y"); err == nil {
		t.Fatal("expected uppercase CID rejection")
	}

	// dag-cbor (0x71) CIDv1 must be rejected with ErrForbiddenDAGCBOR
	forbid := EncodeCIDv1(CodecDAGCBOR, sha256.Sum256(raw))
	if _, err := ParseCanonicalCIDv1(forbid.Canonical); !errors.Is(err, ErrForbiddenDAGCBOR) {
		t.Fatalf("expected ErrForbiddenDAGCBOR, got %v", err)
	}

	// CIDv0 ("Qm...") lossless conversion to lowercase base32 CIDv1 with dag-pb (0x70)
	// Well-known empty directory CIDv0: QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn
	v1FromV0, err := CIDv0ToCIDv1("QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn")
	if err != nil {
		t.Fatalf("CIDv0ToCIDv1 failed: %v", err)
	}
	if v1FromV0.Codec != CodecDAGPB {
		t.Fatalf("expected CodecDAGPB (0x70), got 0x%x", v1FromV0.Codec)
	}
	if _, err := ParseCanonicalCIDv1(v1FromV0.Canonical); err != nil {
		t.Fatalf("converted CIDv1 failed ParseCanonicalCIDv1: %v", err)
	}
}

func TestValidateEndpointAndPinExpiry(t *testing.T) {
	cid := RawCIDv1([]byte("archive\n")).Canonical

	// Pinned without future expires_at must fail
	if _, _, err := ValidateEndpoint(Endpoint{
		Transport: "ipfs",
		CID:       cid,
		Pinned:    true,
	}, 0, 1797500000, ""); !errors.Is(err, ErrPinMissingExp) {
		t.Fatalf("expected ErrPinMissingExp on missing expires_at, got %v", err)
	}

	// Unsafe path segments must fail
	for _, badSeg := range []string{"", ".", "..", "a/b", `a\b`, "bad\x00seg"} {
		if _, _, err := ValidateEndpoint(Endpoint{
			Transport: "ipfs",
			CID:       cid,
			Path:      []string{badSeg},
		}, 1800000000, 1797500000, ""); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for %q, got %v", badSeg, err)
		}
	}

	uri, gw, err := ValidateEndpoint(Endpoint{
		Transport: "ipfs",
		CID:       cid,
		Path:      []string{"weights", "shard 01.bin"},
		Pinned:    true,
	}, 1800000000, 1797500000, "http://gateway.local")
	if err != nil {
		t.Fatalf("ValidateEndpoint failed: %v", err)
	}
	if uri != "ipfs://"+cid+"/weights/shard%2001.bin" {
		t.Fatalf("unexpected ipfsURI: %s", uri)
	}
	if gw != "http://gateway.local/ipfs/"+cid+"/weights/shard%2001.bin" {
		t.Fatalf("unexpected gatewayURL: %s", gw)
	}
}

func TestCARv1CheckpointSingleRawAndChunkedUnixFS(t *testing.T) {
	// 1. Small <= 256 KiB checkpoint -> single raw (0x55) block CARv1
	smallCBOR := bytes.Repeat([]byte{0xa3, 0x66, 0x68, 0x65, 0x61, 0x64, 0x65, 0x72}, 128)
	carSmall, rootSmall, err := EncodeCheckpointCARv1(smallCBOR)
	if err != nil {
		t.Fatalf("EncodeCheckpointCARv1(small): %v", err)
	}
	parsedSmall, err := ParseCanonicalCIDv1(rootSmall)
	if err != nil || parsedSmall.Codec != CodecRaw {
		t.Fatalf("expected raw root CID for <=256KiB checkpoint, got %v (err=%v)", parsedSmall, err)
	}
	restoredSmall, err := DecodeCheckpointCARv1(carSmall, rootSmall, 1<<20)
	if err != nil || !bytes.Equal(restoredSmall, smallCBOR) {
		t.Fatalf("DecodeCheckpointCARv1(small) mismatch: err=%v", err)
	}

	// 2. Large > 256 KiB checkpoint -> unixfs-v1-2025 DAG-PB root (0x70) + 256 KiB raw leaves
	largeCBOR := make([]byte, 600*1024+77) // 3 chunks (256 KiB, 256 KiB, 88 KiB + 77 B)
	for i := range largeCBOR {
		largeCBOR[i] = byte((i*31 + 17) & 0xff)
	}
	carLarge, rootLarge, err := EncodeCheckpointCARv1(largeCBOR)
	if err != nil {
		t.Fatalf("EncodeCheckpointCARv1(large): %v", err)
	}
	parsedLarge, err := ParseCanonicalCIDv1(rootLarge)
	if err != nil || parsedLarge.Codec != CodecDAGPB {
		t.Fatalf("expected dag-pb root CID for >256KiB checkpoint, got %v (err=%v)", parsedLarge, err)
	}
	restoredLarge, err := DecodeCheckpointCARv1(carLarge, rootLarge, 2<<20)
	if err != nil || !bytes.Equal(restoredLarge, largeCBOR) {
		t.Fatalf("DecodeCheckpointCARv1(large) failed to reconstruct exact bytes: err=%v", err)
	}

	// 3. Enforce maxOutputBytes bound
	if _, err := DecodeCheckpointCARv1(carLarge, rootLarge, 100*1024); err == nil {
		t.Fatal("expected size limit error when maxOutputBytes < checkpoint size")
	}

	// 4. Corrupting a byte inside CARv1 block must fail SHA-256 multihash verification
	corrupted := append([]byte(nil), carLarge...)
	corrupted[len(corrupted)-11] ^= 0xff
	if _, err := DecodeCheckpointCARv1(corrupted, rootLarge, 2<<20); err == nil {
		t.Fatal("expected block digest mismatch on corrupted CARv1")
	}
}
