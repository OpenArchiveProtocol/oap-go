package jcs

import (
	"bytes"
	"errors"
	"testing"
)

func TestCanonicalizeSortingAndIntegers(t *testing.T) {
	input := []byte(`{
		"z": [3, -0, 0, 9007199254740991],
		"a": "hello\/world\n\u0001",
		"m": {"b": true, "a": null}
	}`)
	got, err := Canonicalize(input)
	if err != nil {
		t.Fatalf("Canonicalize unexpected error: %v", err)
	}
	want := `{"a":"hello/world\n\u0001","m":{"a":null,"b":true},"z":[3,0,0,9007199254740991]}`
	if string(got) != want {
		t.Fatalf("Canonicalize mismatch:\n got: %s\nwant: %s", string(got), want)
	}
}

func TestRFC8785UTF16KeyOrder(t *testing.T) {
	// RFC 8785 Section 3.2.3: U+E000 (UTF-16: 0xE000) vs U+10000 (UTF-16: 0xD800 0xDC00).
	// In UTF-8 bytes, U+E000 (EE 80 80) < U+10000 (F0 90 80 80),
	// whereas in RFC 8785 UTF-16 code units, 0xD800 < 0xE000 so U+10000 MUST come first!
	input := []byte("{\"\uE000\":1,\"\U00010000\":2}")
	got, err := Canonicalize(input)
	if err != nil {
		t.Fatalf("Canonicalize failed: %v", err)
	}
	want := "{\"\U00010000\":2,\"\uE000\":1}"
	if string(got) != want {
		t.Fatalf("RFC 8785 UTF-16 key order failed:\n got: %x\nwant: %x", got, []byte(want))
	}
}

func TestRejectFloatsAndExponents(t *testing.T) {
	cases := []string{
		`{"v": 1.0}`,
		`{"v": 0.5}`,
		`{"v": 1e5}`,
		`{"v": 2E-3}`,
	}
	for _, tc := range cases {
		if _, err := Canonicalize([]byte(tc)); !errors.Is(err, ErrFloatForbidden) {
			t.Errorf("input %s: expected ErrFloatForbidden, got %v", tc, err)
		}
	}
}

func TestRejectDuplicateKeys(t *testing.T) {
	cases := []string{
		`{"a":1,"a":2}`,
		`{"nested":{"k":1,"x":2,"k":3}}`,
		`{"a":1,"\u0061":2}`, // escaped duplicate of "a"
	}
	for _, tc := range cases {
		if _, err := Canonicalize([]byte(tc)); !errors.Is(err, ErrDuplicateKey) {
			t.Errorf("input %s: expected ErrDuplicateKey, got %v", tc, err)
		}
	}
}

func TestRejectLoneSurrogates(t *testing.T) {
	cases := []string{
		`{"s":"\uD800"}`,
		`{"s":"\uDEAD"}`,
		`{"s":"\uD800\u0041"}`,
	}
	for _, tc := range cases {
		if _, err := Canonicalize([]byte(tc)); !errors.Is(err, ErrLoneSurrogate) {
			t.Errorf("input %s: expected ErrLoneSurrogate, got %v", tc, err)
		}
	}
}

func TestSigningInputDomainSeparation(t *testing.T) {
	manifestJSON := []byte(`{
		"type": "manifest",
		"oap_version": "0.5",
		"created_at": 1797500000,
		"signatures": [{"key_id":"k1","alg":"ed25519","sig":"deadbeef"}],
		"batch_proof": {"root":"abcd"}
	}`)
	got, err := SigningInput("manifest", manifestJSON)
	if err != nil {
		t.Fatalf("SigningInput failed: %v", err)
	}
	want := append(
		[]byte("OAP-MANIFEST-v0.5\x00"),
		[]byte(`{"created_at":1797500000,"oap_version":"0.5","type":"manifest"}`)...,
	)
	if !bytes.Equal(got, want) {
		t.Fatalf("SigningInput mismatch:\n got: %q\nwant: %q", got, want)
	}
}
