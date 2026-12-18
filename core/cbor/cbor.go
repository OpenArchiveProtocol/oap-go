// Package cbor implements lossless RFC 8949 Section 4.2 Core Deterministic CBOR
// ("application/oap+cbor") encoding and strict decoding that round-trips
// identically back to OAP's integer-only RFC 8785 JCS representation.
package cbor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"unicode/utf8"

	fxamackercbor "github.com/fxamacker/cbor/v2"
	"openarchiveprotocol.org/oap/core/jcs"
)

var (
	ErrFloatForbidden       = errors.New("oap/cbor: floating-point values are forbidden in OAP v0.5")
	ErrByteStringForbidden  = errors.New("oap/cbor: CBOR byte strings (bstr) are forbidden in OAP core records")
	ErrTagForbidden         = errors.New("oap/cbor: CBOR semantic tags are forbidden in OAP core records")
	ErrNonDeterministicCBOR = errors.New("oap/cbor: input violates RFC 8949 Section 4.2 Core Deterministic CBOR")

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

// FromJSON validates rawJSON via OAP's strict RFC 8785 JCS parser (enforcing
// [-(2^53-1), 2^53-1] integer bounds) and encodes the resulting data model into
// RFC 8949 Core Deterministic CBOR bytes.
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

// ToCanonicalJCS strictly validates cborBytes under RFC 8949 Section 4.2 Core
// Deterministic CBOR rules (rejecting non-shortest integers/lengths, indefinite
// containers, unsorted or duplicate map keys, byte strings, tags, floats,
// integers outside [-(2^53-1), 2^53-1], and trailing bytes) and restores exact
// RFC 8785 JCS UTF-8 bytes.
func ToCanonicalJCS(cborBytes []byte) ([]byte, error) {
	if err := initModes(); err != nil {
		return nil, err
	}
	if err := validateCoreDeterministicCBOR(cborBytes); err != nil {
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

func validateCoreDeterministicCBOR(b []byte) error {
	pos, err := scanDetItem(b, 0)
	if err != nil {
		return err
	}
	if pos != len(b) {
		return fmt.Errorf("%w: trailing %d byte(s)", ErrNonDeterministicCBOR, len(b)-pos)
	}
	return nil
}

func readDetArg(b []byte, pos int, ai byte) (uint64, int, error) {
	switch {
	case ai < 24:
		return uint64(ai), pos, nil
	case ai == 24:
		if pos+1 > len(b) {
			return 0, pos, ErrNonDeterministicCBOR
		}
		v := uint64(b[pos])
		if v < 24 {
			return 0, pos, fmt.Errorf("%w: non-shortest 1-byte argument %d", ErrNonDeterministicCBOR, v)
		}
		return v, pos + 1, nil
	case ai == 25:
		if pos+2 > len(b) {
			return 0, pos, ErrNonDeterministicCBOR
		}
		v := uint64(binary.BigEndian.Uint16(b[pos : pos+2]))
		if v <= 0xFF {
			return 0, pos, fmt.Errorf("%w: non-shortest 2-byte argument %d", ErrNonDeterministicCBOR, v)
		}
		return v, pos + 2, nil
	case ai == 26:
		if pos+4 > len(b) {
			return 0, pos, ErrNonDeterministicCBOR
		}
		v := uint64(binary.BigEndian.Uint32(b[pos : pos+4]))
		if v <= 0xFFFF {
			return 0, pos, fmt.Errorf("%w: non-shortest 4-byte argument %d", ErrNonDeterministicCBOR, v)
		}
		return v, pos + 4, nil
	case ai == 27:
		if pos+8 > len(b) {
			return 0, pos, ErrNonDeterministicCBOR
		}
		v := binary.BigEndian.Uint64(b[pos : pos+8])
		if v <= 0xFFFFFFFF {
			return 0, pos, fmt.Errorf("%w: non-shortest 8-byte argument %d", ErrNonDeterministicCBOR, v)
		}
		return v, pos + 8, nil
	default:
		return 0, pos, fmt.Errorf("%w: indefinite or reserved additional info %d", ErrNonDeterministicCBOR, ai)
	}
}

func scanDetItem(b []byte, pos int) (int, error) {
	if pos >= len(b) {
		return pos, ErrNonDeterministicCBOR
	}
	ib := b[pos]
	pos++
	major := ib >> 5
	ai := ib & 0x1F

	switch major {
	case 0: // unsigned int
		val, nextPos, err := readDetArg(b, pos, ai)
		if err != nil {
			return pos, err
		}
		if val > jcs.MaxSafeUint {
			return pos, fmt.Errorf("%w: uint %d", jcs.ErrIntegerOverflow, val)
		}
		return nextPos, nil

	case 1: // negative int (-1 - arg)
		arg, nextPos, err := readDetArg(b, pos, ai)
		if err != nil {
			return pos, err
		}
		if arg > jcs.MaxSafeUint-1 {
			return pos, fmt.Errorf("%w: nint -1-%d", jcs.ErrIntegerOverflow, arg)
		}
		return nextPos, nil

	case 2: // byte string (bstr)
		return pos, ErrByteStringForbidden

	case 3: // UTF-8 text string (tstr)
		ln, nextPos, err := readDetArg(b, pos, ai)
		if err != nil {
			return pos, err
		}
		if ln > uint64(len(b)-nextPos) {
			return pos, ErrNonDeterministicCBOR
		}
		end := nextPos + int(ln)
		if !utf8.Valid(b[nextPos:end]) {
			return pos, jcs.ErrInvalidUTF8
		}
		return end, nil

	case 4: // array
		cnt, curPos, err := readDetArg(b, pos, ai)
		if err != nil {
			return pos, err
		}
		if cnt > uint64(len(b)-curPos) {
			return pos, ErrNonDeterministicCBOR
		}
		for i := uint64(0); i < cnt; i++ {
			curPos, err = scanDetItem(b, curPos)
			if err != nil {
				return curPos, err
			}
		}
		return curPos, nil

	case 5: // map
		cnt, curPos, err := readDetArg(b, pos, ai)
		if err != nil {
			return pos, err
		}
		if cnt > uint64(len(b)-curPos) {
			return pos, ErrNonDeterministicCBOR
		}
		var prevKeyBytes []byte
		for i := uint64(0); i < cnt; i++ {
			if curPos >= len(b) || (b[curPos]>>5) != 3 {
				return curPos, fmt.Errorf("%w: map keys must be UTF-8 tstr", ErrNonDeterministicCBOR)
			}
			kStart := curPos
			kEnd, err := scanDetItem(b, kStart)
			if err != nil {
				return kStart, err
			}
			curKeyBytes := b[kStart:kEnd]
			if prevKeyBytes != nil {
				cmp := bytes.Compare(prevKeyBytes, curKeyBytes)
				if cmp == 0 {
					return kStart, jcs.ErrDuplicateKey
				}
				if cmp > 0 {
					return kStart, fmt.Errorf("%w: unsorted CBOR map keys", ErrNonDeterministicCBOR)
				}
			}
			prevKeyBytes = curKeyBytes
			curPos, err = scanDetItem(b, kEnd)
			if err != nil {
				return curPos, err
			}
		}
		return curPos, nil

	case 6: // semantic tag
		return pos, ErrTagForbidden

	case 7: // simple / float
		switch ai {
		case 20, 21, 22: // false, true, null
			return pos, nil
		case 25, 26, 27: // float16, float32, float64
			return pos, ErrFloatForbidden
		default:
			return pos, fmt.Errorf("%w: simple value %d forbidden", ErrNonDeterministicCBOR, ai)
		}

	default:
		return pos, ErrNonDeterministicCBOR
	}
}

func normalizeJSONNumbers(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		if i64, err := x.Int64(); err == nil {
			if i64 < jcs.MinSafeInt || i64 > jcs.MaxSafeInt {
				return nil, jcs.ErrIntegerOverflow
			}
			return i64, nil
		}
		var u64 uint64
		if _, err := fmt.Sscan(x.String(), &u64); err == nil && u64 <= jcs.MaxSafeUint {
			return int64(u64), nil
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
