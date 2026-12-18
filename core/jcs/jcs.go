// Package jcs implements strict integer-only RFC 8785 JSON Canonicalization
// Scheme (JCS) serialization, duplicate-key rejection, IEEE-754 safe integer
// bounds enforcement, and OAP v0.5 domain-separated signing preimage construction.
package jcs

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MinSafeInt is -(2^53 - 1), the minimum exact IEEE-754 integer permitted in OAP core records.
	MinSafeInt int64 = -9007199254740991
	// MaxSafeInt is 2^53 - 1, the maximum exact IEEE-754 integer permitted in OAP core records.
	MaxSafeInt int64 = 9007199254740991
	// MaxSafeUint is 2^53 - 1 as uint64.
	MaxSafeUint uint64 = 9007199254740991
)

var (
	ErrInvalidUTF8     = errors.New("jcs: input is not valid UTF-8")
	ErrTrailingData    = errors.New("jcs: unexpected trailing data after JSON value")
	ErrUnexpectedEOF   = errors.New("jcs: unexpected end of JSON input")
	ErrFloatForbidden  = errors.New("jcs: floating-point numbers are forbidden in OAP v0.5")
	ErrIntegerOverflow = errors.New("jcs: integer exceeds IEEE-754 safe bounds [-(2^53-1), 2^53-1]")
	ErrDuplicateKey    = errors.New("jcs: duplicate object key")
	ErrLoneSurrogate   = errors.New("jcs: unpaired UTF-16 surrogate in JSON string")
	ErrExpectedObject  = errors.New("jcs: top-level JSON value must be an object")
	ErrEmptyRecordType = errors.New("jcs: empty OAP record type")
)

type valueKind uint8

const (
	kindNull valueKind = iota
	kindBool
	kindInt
	kindUint
	kindString
	kindArray
	kindObject
)

// Value represents a validated, duplicate-free, integer-only JSON value.
type Value struct {
	kind    valueKind
	boolVal bool
	intVal  int64
	uintVal uint64
	strVal  string
	arrVal  []Value
	objVal  []Member
}

// Member represents a key-value entry in a JSON object.
type Member struct {
	Key   string
	Value Value
}

// Canonicalize parses rawJSON under OAP's strict profile (valid UTF-8, no
// duplicate keys at any object depth, no floating-point numbers, integers
// strictly within [-(2^53-1), 2^53-1], no lone UTF-16 surrogates) and emits
// deterministic RFC 8785 JCS UTF-8 bytes.
func Canonicalize(rawJSON []byte) ([]byte, error) {
	v, err := Parse(rawJSON)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeCanonical(&buf, v)
	return buf.Bytes(), nil
}

// StripFieldsAndCanonicalize parses a top-level JSON object, removes any
// specified top-level field names (for example "signatures", "manifest_id",
// or "batch_proof"), and returns canonical RFC 8785 JCS bytes.
func StripFieldsAndCanonicalize(rawJSON []byte, omitTopLevel ...string) ([]byte, error) {
	v, err := Parse(rawJSON)
	if err != nil {
		return nil, err
	}
	if v.kind != kindObject {
		return nil, ErrExpectedObject
	}
	if len(omitTopLevel) > 0 {
		skip := make(map[string]struct{}, len(omitTopLevel))
		for _, k := range omitTopLevel {
			skip[k] = struct{}{}
		}
		filtered := make([]Member, 0, len(v.objVal))
		for _, m := range v.objVal {
			if _, omitted := skip[m.Key]; !omitted {
				filtered = append(filtered, m)
			}
		}
		v.objVal = filtered
	}
	var buf bytes.Buffer
	writeCanonical(&buf, v)
	return buf.Bytes(), nil
}

// SigningInput constructs the authoritative OAP v0.5 signing preimage:
//
//	"OAP-" || UPPER(recordType) || "-v0.5\x00" || JCS(object_without_signatures_and_batch_proof)
func SigningInput(recordType string, rawJSON []byte) ([]byte, error) {
	rt := strings.TrimSpace(recordType)
	if rt == "" {
		return nil, ErrEmptyRecordType
	}
	canonicalBytes, err := StripFieldsAndCanonicalize(rawJSON, "signatures", "batch_proof")
	if err != nil {
		return nil, err
	}
	prefix := "OAP-" + strings.ToUpper(rt) + "-v0.5\x00"
	out := make([]byte, len(prefix)+len(canonicalBytes))
	copy(out, prefix)
	copy(out[len(prefix):], canonicalBytes)
	return out, nil
}

// Parse validates and parses rawJSON into an integer-only Value tree.
func Parse(rawJSON []byte) (Value, error) {
	if !utf8.Valid(rawJSON) {
		return Value{}, ErrInvalidUTF8
	}
	p := &parser{data: rawJSON}
	p.skipWS()
	v, err := p.parseValue()
	if err != nil {
		return Value{}, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return Value{}, fmt.Errorf("%w at byte %d", ErrTrailingData, p.pos)
	}
	return v, nil
}

type parser struct {
	data []byte
	pos  int
}

func (p *parser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseValue() (Value, error) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return Value{}, ErrUnexpectedEOF
	}
	switch p.data[p.pos] {
	case 'n':
		if bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			p.pos += 4
			return Value{kind: kindNull}, nil
		}
		return Value{}, fmt.Errorf("jcs: invalid literal at byte %d", p.pos)
	case 't':
		if bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			p.pos += 4
			return Value{kind: kindBool, boolVal: true}, nil
		}
		return Value{}, fmt.Errorf("jcs: invalid literal at byte %d", p.pos)
	case 'f':
		if bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			p.pos += 5
			return Value{kind: kindBool, boolVal: false}, nil
		}
		return Value{}, fmt.Errorf("jcs: invalid literal at byte %d", p.pos)
	case '"':
		s, err := p.parseString()
		if err != nil {
			return Value{}, err
		}
		return Value{kind: kindString, strVal: s}, nil
	case '[':
		return p.parseArray()
	case '{':
		return p.parseObject()
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			return p.parseNumber()
		}
		return Value{}, fmt.Errorf("jcs: unexpected character %q at byte %d", p.data[p.pos], p.pos)
	}
}

func (p *parser) parseString() (string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", fmt.Errorf("jcs: expected '\"' at byte %d", p.pos)
	}
	p.pos++ // consume opening '"'
	var buf bytes.Buffer
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			p.pos++
			return buf.String(), nil
		}
		if b < 0x20 {
			return "", fmt.Errorf("jcs: unescaped control byte 0x%02x at byte %d", b, p.pos)
		}
		if b != '\\' {
			r, width := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && width == 1 {
				return "", ErrInvalidUTF8
			}
			buf.Write(p.data[p.pos : p.pos+width])
			p.pos += width
			continue
		}
		// Escape sequence
		p.pos++
		if p.pos >= len(p.data) {
			return "", ErrUnexpectedEOF
		}
		esc := p.data[p.pos]
		p.pos++
		switch esc {
		case '"', '\\', '/':
			buf.WriteByte(esc)
		case 'b':
			buf.WriteByte('\b')
		case 'f':
			buf.WriteByte('\f')
		case 'n':
			buf.WriteByte('\n')
		case 'r':
			buf.WriteByte('\r')
		case 't':
			buf.WriteByte('\t')
		case 'u':
			u1, err := p.readHex4()
			if err != nil {
				return "", err
			}
			if u1 >= 0xD800 && u1 <= 0xDBFF {
				// High surrogate must be immediately followed by \uDC00..\uDFFF
				if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
					return "", ErrLoneSurrogate
				}
				p.pos += 2
				u2, err := p.readHex4()
				if err != nil {
					return "", err
				}
				if u2 < 0xDC00 || u2 > 0xDFFF {
					return "", ErrLoneSurrogate
				}
				r := utf16.DecodeRune(rune(u1), rune(u2))
				buf.WriteRune(r)
			} else if u1 >= 0xDC00 && u1 <= 0xDFFF {
				return "", ErrLoneSurrogate
			} else {
				buf.WriteRune(rune(u1))
			}
		default:
			return "", fmt.Errorf("jcs: invalid escape \\%c at byte %d", esc, p.pos-1)
		}
	}
	return "", ErrUnexpectedEOF
}

func (p *parser) readHex4() (uint16, error) {
	if p.pos+4 > len(p.data) {
		return 0, ErrUnexpectedEOF
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var nib uint16
		switch {
		case c >= '0' && c <= '9':
			nib = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nib = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nib = uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("jcs: invalid hex digit %q in \\u escape", c)
		}
		val = (val << 4) | nib
	}
	p.pos += 4
	return val, nil
}

func (p *parser) parseNumber() (Value, error) {
	start := p.pos
	neg := false
	if p.data[p.pos] == '-' {
		neg = true
		p.pos++
		if p.pos >= len(p.data) {
			return Value{}, ErrUnexpectedEOF
		}
	}
	if p.data[p.pos] < '0' || p.data[p.pos] > '9' {
		return Value{}, fmt.Errorf("jcs: invalid number at byte %d", start)
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return Value{}, fmt.Errorf("jcs: leading zero in number at byte %d", start)
		}
	} else {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	// Check for decimal fraction or exponent — strictly forbidden in OAP v0.5 JCS!
	if p.pos < len(p.data) && (p.data[p.pos] == '.' || p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		return Value{}, fmt.Errorf("%w at byte %d", ErrFloatForbidden, start)
	}
	raw := string(p.data[start:p.pos])
	if raw == "-0" {
		return Value{kind: kindInt, intVal: 0}, nil
	}
	if neg {
		iv, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || iv < MinSafeInt {
			return Value{}, fmt.Errorf("%w: %s", ErrIntegerOverflow, raw)
		}
		return Value{kind: kindInt, intVal: iv}, nil
	}
	uv, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || uv > MaxSafeUint {
		return Value{}, fmt.Errorf("%w: %s", ErrIntegerOverflow, raw)
	}
	return Value{kind: kindUint, uintVal: uv}, nil
}

func (p *parser) parseArray() (Value, error) {
	p.pos++ // '['
	p.skipWS()
	if p.pos >= len(p.data) {
		return Value{}, ErrUnexpectedEOF
	}
	if p.data[p.pos] == ']' {
		p.pos++
		return Value{kind: kindArray, arrVal: nil}, nil
	}
	var items []Value
	for {
		elem, err := p.parseValue()
		if err != nil {
			return Value{}, err
		}
		items = append(items, elem)
		p.skipWS()
		if p.pos >= len(p.data) {
			return Value{}, ErrUnexpectedEOF
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return Value{kind: kindArray, arrVal: items}, nil
		default:
			return Value{}, fmt.Errorf("jcs: expected ',' or ']' at byte %d", p.pos)
		}
	}
}

func (p *parser) parseObject() (Value, error) {
	p.pos++ // '{'
	p.skipWS()
	if p.pos >= len(p.data) {
		return Value{}, ErrUnexpectedEOF
	}
	if p.data[p.pos] == '}' {
		p.pos++
		return Value{kind: kindObject, objVal: nil}, nil
	}
	seen := make(map[string]struct{})
	var members []Member
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return Value{}, fmt.Errorf("jcs: expected object key string at byte %d", p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return Value{}, err
		}
		if _, dup := seen[key]; dup {
			return Value{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		seen[key] = struct{}{}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return Value{}, fmt.Errorf("jcs: expected ':' after object key %q", key)
		}
		p.pos++
		val, err := p.parseValue()
		if err != nil {
			return Value{}, err
		}
		members = append(members, Member{Key: key, Value: val})
		p.skipWS()
		if p.pos >= len(p.data) {
			return Value{}, ErrUnexpectedEOF
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return Value{kind: kindObject, objVal: members}, nil
		default:
			return Value{}, fmt.Errorf("jcs: expected ',' or '}' at byte %d", p.pos)
		}
	}
}

func writeCanonical(buf *bytes.Buffer, v Value) {
	switch v.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if v.boolVal {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindInt:
		buf.WriteString(strconv.FormatInt(v.intVal, 10))
	case kindUint:
		buf.WriteString(strconv.FormatUint(v.uintVal, 10))
	case kindString:
		writeCanonicalString(buf, v.strVal)
	case kindArray:
		buf.WriteByte('[')
		for i, elem := range v.arrVal {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonical(buf, elem)
		}
		buf.WriteByte(']')
	case kindObject:
		sorted := make([]Member, len(v.objVal))
		copy(sorted, v.objVal)
		sort.Slice(sorted, func(i, j int) bool {
			return compareUTF16Units(sorted[i].Key, sorted[j].Key) < 0
		})
		buf.WriteByte('{')
		for i, m := range sorted {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, m.Key)
			buf.WriteByte(':')
			writeCanonical(buf, m.Value)
		}
		buf.WriteByte('}')
	}
}

// writeCanonicalString formats s per RFC 8785 Section 3.2.2.2:
//   - 0x08 -> \b, 0x09 -> \t, 0x0A -> \n, 0x0C -> \f, 0x0D -> \r
//   - other 0x00..0x1F -> \u00xx (lowercase hex)
//   - '"' -> \", '\\' -> \\
//   - '/' and all Unicode scalar values >= 0x20 emitted as literal UTF-8
func writeCanonicalString(buf *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x80 {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\t':
				buf.WriteString(`\t`)
			case '\n':
				buf.WriteString(`\n`)
			case '\f':
				buf.WriteString(`\f`)
			case '\r':
				buf.WriteString(`\r`)
			default:
				if b < 0x20 {
					buf.WriteString(`\u00`)
					buf.WriteByte(hexDigits[b>>4])
					buf.WriteByte(hexDigits[b&0x0f])
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		buf.WriteRune(r)
		i += w
	}
	buf.WriteByte('"')
}

// compareUTF16Units compares two valid UTF-8 strings by their UTF-16 code unit
// sequences as required by RFC 8785 Section 3.2.3.
func compareUTF16Units(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}
