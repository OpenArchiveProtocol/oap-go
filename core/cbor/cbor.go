// Package cbor implements lossless RFC 8949 Deterministic CBOR
// ("application/oap+cbor") encoding and decoding that round-trips identically
// back to OAP's strict integer-only RFC 8785 JCS representation.
package cbor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"

	fxamackercbor "github.com/fxamacker/cbor/v2"
	"openarchiveprotocol.org/oap/core/jcs"
)

var (
	ErrFloatForbidden = errors.New("oap/cbor: floating-point values are forbidden in OAP v0.5")

	codecOnce sync.Once
	encMode   fxamackercbor.EncMode
	decMode   fxamackercbor.DecMode
	codecErr  error
)

func initModes() error {
	codecOnce.Do(func() {
		encOpts := fxamackercbor.CoreDetEncOptions()
		encMode, codecErr = encOpts.EncMode()
		if codecErr != nil {
			return
		}
		decOpts := fxamackercbor.DecOptions{
			DupMapKey:      fxamackercbor.DupMapKeyEnforcedAPF,
			UTF8:           fxamackercbor.UTF8RejectInvalid,
			DefaultMapType: reflect.TypeOf(map[string]any(nil)),
		}
		decMode, codecErr = decOpts.DecMode()
	})
	return codecErr
}

// FromJSON validates rawJSON via OAP's strict RFC 8785 JCS parser and encodes
// the resulting data model into RFC 8949 Core Deterministic CBOR bytes.
func FromJSON(rawJSON []byte) ([]byte, error) {
	if err := initModes(); err != nil {
		return nil, err
	}
	canonicalJSON, err := jcs.Canonicalize(rawJSON)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(canonicalJSON))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	normalized, err := normalizeJSONNumbers(raw)
	if err != nil {
		return nil, err
	}
	return encMode.Marshal(normalized)
}

// ToCanonicalJCS decodes Deterministic CBOR bytes (rejecting duplicate map
// keys, invalid UTF-8, and any CBOR float items) and restores exact RFC 8785
// JCS UTF-8 bytes.
func ToCanonicalJCS(cborBytes []byte) ([]byte, error) {
	if err := initModes(); err != nil {
		return nil, err
	}
	var decoded any
	if err := decMode.Unmarshal(cborBytes, &decoded); err != nil {
		return nil, err
	}
	clean, err := rejectCBORFloats(decoded)
	if err != nil {
		return nil, err
	}
	intermediateJSON, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(intermediateJSON)
}

func normalizeJSONNumbers(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		if i64, err := x.Int64(); err == nil {
			return i64, nil
		}
		var u64 uint64
		if _, err := fmt.Sscan(x.String(), &u64); err == nil {
			return u64, nil
		}
		return nil, jcs.ErrIntegerOverflow
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			nv, err := normalizeJSONNumbers(val)
			if err != nil {
				return nil, err
			}
			out[k] = nv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			nv, err := normalizeJSONNumbers(val)
			if err != nil {
				return nil, err
			}
			out[i] = nv
		}
		return out, nil
	default:
		return v, nil
	}
}

func rejectCBORFloats(v any) (any, error) {
	switch x := v.(type) {
	case float32, float64:
		if f, ok := x.(float64); ok && (math.IsNaN(f) || math.IsInf(f, 0)) {
			return nil, ErrFloatForbidden
		}
		return nil, ErrFloatForbidden
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			cv, err := rejectCBORFloats(val)
			if err != nil {
				return nil, err
			}
			out[k] = cv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			cv, err := rejectCBORFloats(val)
			if err != nil {
				return nil, err
			}
			out[i] = cv
		}
		return out, nil
	default:
		return v, nil
	}
}
