package cbor

import (
	"bytes"
	"testing"

	"openarchiveprotocol.org/oap/core/jcs"
)

func TestDeterministicCBORRoundTripToJCS(t *testing.T) {
	doc := []byte(`{
		"oap_version": "0.5",
		"type": "manifest",
		"created_at": 1797500000,
		"keyset_sequence": 0,
		"content": {
			"kind": "tree",
			"total_size": 4829104128,
			"file_count": 2,
			"entries": [
				{"path": ".gitattributes", "size": 152, "hash": "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
				{"path": "weights/model.safetensors", "size": 4829103976, "hash": "blake3:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}
			]
		}
	}`)
	wantJCS, err := jcs.Canonicalize(doc)
	if err != nil {
		t.Fatalf("jcs.Canonicalize: %v", err)
	}
	cborBytes, err := FromJSON(doc)
	if err != nil {
		t.Fatalf("FromJSON: %v", err)
	}
	restoredJCS, err := ToCanonicalJCS(cborBytes)
	if err != nil {
		t.Fatalf("ToCanonicalJCS: %v", err)
	}
	if !bytes.Equal(wantJCS, restoredJCS) {
		t.Fatalf("JCS round-trip mismatch:\n got: %s\nwant: %s", restoredJCS, wantJCS)
	}
}
