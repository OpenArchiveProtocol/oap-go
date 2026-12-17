// Package ipfsdist implements the OAP v0.6 IPFS distribution and CARv1
// checkpoint transport profile (oap.ipfs@1.0): canonical lowercase base32 CIDv1
// validation/encoding (SHA2-256 with raw 0x55 and dag-pb 0x70 codecs), CIDv0 to
// CIDv1 lossless conversion, safe path percent-encoding, pin expiration checks,
// and single-root CARv1 checkpoint archive construction & reconstruction
// (forbidding dag-cbor 0x71 re-encoding).
package ipfsdist

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
)

const (
	CodecRaw     uint64 = 0x55
	CodecDAGPB   uint64 = 0x70
	CodecDAGCBOR uint64 = 0x71
	MultihashSHA256     = 0x12
	SHA256Len           = 32

	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

var (
	b32LowerNoPad = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

	ErrInvalidCID      = errors.New("oap/ipfs: invalid or unsupported CIDv1 (must be canonical lowercase base32 raw/dag-pb sha2-256)")
	ErrInvalidPath     = errors.New("oap/ipfs: unsafe path component in IPFS endpoint")
	ErrPinMissingExp   = errors.New("oap/ipfs: pinned IPFS location announcement requires future expires_at")
	ErrInvalidCAR      = errors.New("oap/ipfs: invalid or unsafe CARv1 checkpoint archive")
	ErrForbiddenDAGCBOR = errors.New("oap/ipfs: IPLD dag-cbor (0x71) is forbidden for OAP checkpoint CARv1 transport")
)

// ParsedCID holds the decoded fields of a validated CIDv1.
type ParsedCID struct {
	Codec    uint64
	Digest32 [32]byte
	RawBytes []byte // [0x01, codec, 0x12, 0x20, <32-byte digest>]
	Canonical string
}

// RawCIDv1 computes the canonical lowercase base32 CIDv1 ("bafkrei...") for data
// using the raw codec (0x55) and SHA2-256 multihash (0x12 0x20).
func RawCIDv1(data []byte) ParsedCID {
	sum := sha256.Sum256(data)
	return EncodeCIDv1(CodecRaw, sum)
}

// EncodeCIDv1 formats a SHA2-256 digest under codec (0x55 raw or 0x70 dag-pb)
// into a canonical lowercase base32 CIDv1.
func EncodeCIDv1(codec uint64, digest [32]byte) ParsedCID {
	raw := make([]byte, 0, 36)
	raw = appendUvarint(raw, 1)
	raw = appendUvarint(raw, codec)
	raw = appendUvarint(raw, MultihashSHA256)
	raw = appendUvarint(raw, SHA256Len)
	raw = append(raw, digest[:]...)
	canon := "b" + b32LowerNoPad.EncodeToString(raw)
	return ParsedCID{
		Codec:     codec,
		Digest32:  digest,
		RawBytes:  raw,
		Canonical: canon,
	}
}

// ParseCanonicalCIDv1 decodes and validates a canonical lowercase base32 CIDv1,
// requiring version 1, codec 0x55 (raw) or 0x70 (dag-pb), SHA2-256 multihash,
// and exact 32-byte digest length.
func ParseCanonicalCIDv1(cidStr string) (*ParsedCID, error) {
	if len(cidStr) < 10 || cidStr[0] != 'b' || cidStr != strings.ToLower(cidStr) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCID, cidStr)
	}
	raw, err := b32LowerNoPad.DecodeString(cidStr[1:])
	if err != nil {
		return nil, fmt.Errorf("%w: base32 decode: %v", ErrInvalidCID, err)
	}
	parsed, err := parseRawCIDBytes(raw)
	if err != nil {
		return nil, err
	}
	// Enforce canonical round-trip string representation.
	if parsed.Canonical != cidStr {
		return nil, fmt.Errorf("%w: non-canonical base32 encoding %q != %q", ErrInvalidCID, cidStr, parsed.Canonical)
	}
	return parsed, nil
}

// CIDv0ToCIDv1 converts a 46-char Base58BTC CIDv0 ("Qm...") into its equivalent
// canonical lowercase base32 CIDv1 with DAG-PB (0x70) codec and original SHA2-256 multihash.
func CIDv0ToCIDv1(cidv0 string) (*ParsedCID, error) {
	if len(cidv0) != 46 || !strings.HasPrefix(cidv0, "Qm") {
		return nil, fmt.Errorf("%w: invalid CIDv0 %q", ErrInvalidCID, cidv0)
	}
	mh, err := decodeBase58(cidv0)
	if err != nil || len(mh) != 34 || mh[0] != MultihashSHA256 || mh[1] != SHA256Len {
		return nil, fmt.Errorf("%w: invalid CIDv0 multihash %q", ErrInvalidCID, cidv0)
	}
	var sum [32]byte
	copy(sum[:], mh[2:34])
	out := EncodeCIDv1(CodecDAGPB, sum)
	return &out, nil
}

func parseRawCIDBytes(raw []byte) (*ParsedCID, error) {
	r := bytes.NewReader(raw)
	ver, err := binary.ReadUvarint(r)
	if err != nil || ver != 1 {
		return nil, fmt.Errorf("%w: version %d", ErrInvalidCID, ver)
	}
	codec, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, ErrInvalidCID
	}
	if codec == CodecDAGCBOR {
		return nil, ErrForbiddenDAGCBOR
	}
	if codec != CodecRaw && codec != CodecDAGPB {
		return nil, fmt.Errorf("%w: unsupported codec 0x%x", ErrInvalidCID, codec)
	}
	mhCode, err := binary.ReadUvarint(r)
	if err != nil || mhCode != MultihashSHA256 {
		return nil, fmt.Errorf("%w: unsupported multihash 0x%x", ErrInvalidCID, mhCode)
	}
	mhLen, err := binary.ReadUvarint(r)
	if err != nil || mhLen != SHA256Len || r.Len() != SHA256Len {
		return nil, fmt.Errorf("%w: multihash length mismatch", ErrInvalidCID)
	}
	var digest [32]byte
	_, _ = r.Read(digest[:])
	enc := EncodeCIDv1(codec, digest)
	return &enc, nil
}

// Endpoint describes an oap.ipfs@1.0 location endpoint.
type Endpoint struct {
	Transport string   `json:"transport"` // "ipfs"
	CID       string   `json:"cid"`
	Path      []string `json:"path,omitempty"`
	Pinned    bool     `json:"pinned,omitempty"`
}

// ValidateEndpoint checks an oap.ipfs@1.0 endpoint and its parent location's
// expiresAt against nowUnix, returning canonical ipfs:// and gateway URLs.
func ValidateEndpoint(ep Endpoint, expiresAt int64, nowUnix int64, gatewayBase string) (ipfsURI string, gatewayURL string, err error) {
	if ep.Transport != "ipfs" {
		return "", "", fmt.Errorf("oap/ipfs: transport %q != ipfs", ep.Transport)
	}
	if _, err := ParseCanonicalCIDv1(ep.CID); err != nil {
		return "", "", err
	}
	if ep.Pinned && (expiresAt <= 0 || expiresAt <= nowUnix) {
		return "", "", ErrPinMissingExp
	}
	if expiresAt > 0 && expiresAt <= nowUnix {
		return "", "", ErrPinMissingExp
	}

	encodedSegs := make([]string, len(ep.Path))
	for i, seg := range ep.Path {
		if seg == "" || seg == "." || seg == ".." ||
			strings.IndexByte(seg, 0x00) >= 0 ||
			strings.Contains(seg, "/") ||
			strings.Contains(seg, "\\") {
			return "", "", fmt.Errorf("%w: %q", ErrInvalidPath, seg)
		}
		encodedSegs[i] = url.PathEscape(seg)
	}

	suffix := ""
	if len(encodedSegs) > 0 {
		suffix = "/" + strings.Join(encodedSegs, "/")
	}
	ipfsURI = "ipfs://" + ep.CID + suffix
	if gatewayBase != "" {
		gw := strings.TrimRight(gatewayBase, "/")
		gatewayURL = gw + "/ipfs/" + ep.CID + suffix
	}
	return ipfsURI, gatewayURL, nil
}

// ---------------------------------------------------------------------------
// CARv1 Checkpoint Transport (raw 0x55 single block or unixfs-v1-2025 DAG-PB)
// ---------------------------------------------------------------------------

const unixfsChunkSize = 256 * 1024

// EncodeCheckpointCARv1 packages uncompressed checkpoint.oap.cbor bytes into a
// deterministic single-root CARv1 archive. Bundles <= 256 KiB are stored as a
// single raw block (0x55); larger bundles use a unixfs-v1-2025 DAG-PB file root
// linking raw 256 KiB leaf blocks (with optional mode/mtime omitted).
func EncodeCheckpointCARv1(checkpointCBOR []byte) (carBytes []byte, rootCID string, err error) {
	type carBlock struct {
		cid  ParsedCID
		data []byte
	}
	var blocks []carBlock
	var root ParsedCID

	if len(checkpointCBOR) <= unixfsChunkSize {
		root = RawCIDv1(checkpointCBOR)
		blocks = append(blocks, carBlock{cid: root, data: checkpointCBOR})
	} else {
		var pbNode bytes.Buffer
		var blockSizes []uint64
		for off := 0; off < len(checkpointCBOR); off += unixfsChunkSize {
			end := off + unixfsChunkSize
			if end > len(checkpointCBOR) {
				end = len(checkpointCBOR)
			}
			chunk := checkpointCBOR[off:end]
			leafCID := RawCIDv1(chunk)
			blocks = append(blocks, carBlock{cid: leafCID, data: chunk})
			blockSizes = append(blockSizes, uint64(len(chunk)))

			// PBLink: field 1 Hash (bytes), field 2 Name (""), field 3 Tsize (varint)
			var linkBuf bytes.Buffer
			linkBuf.WriteByte(0x0a)
			writePBVarint(&linkBuf, uint64(len(leafCID.RawBytes)))
			linkBuf.Write(leafCID.RawBytes)
			linkBuf.WriteByte(0x12)
			linkBuf.WriteByte(0x00)
			linkBuf.WriteByte(0x18)
			writePBVarint(&linkBuf, uint64(len(chunk)))

			// PBNode field 2 (Links): tag 0x12
			pbNode.WriteByte(0x12)
			writePBVarint(&pbNode, uint64(linkBuf.Len()))
			pbNode.Write(linkBuf.Bytes())
		}
		// UnixFS Data message: Type=File(2), filesize=total, blocksizes=each
		var ufs bytes.Buffer
		ufs.WriteByte(0x08) // field 1: Type = 2 (File)
		ufs.WriteByte(0x02)
		ufs.WriteByte(0x18) // field 3: filesize
		writePBVarint(&ufs, uint64(len(checkpointCBOR)))
		for _, bsz := range blockSizes {
			ufs.WriteByte(0x20) // field 4: blocksizes
			writePBVarint(&ufs, bsz)
		}
		// PBNode field 1 (Data): tag 0x0a (note: in canonical DAG-PB wire format,
		// Links (field 2) come BEFORE Data (field 1)!)
		pbNode.WriteByte(0x0a)
		writePBVarint(&pbNode, uint64(ufs.Len()))
		pbNode.Write(ufs.Bytes())

		rootBytes := pbNode.Bytes()
		root = EncodeCIDv1(CodecDAGPB, sha256.Sum256(rootBytes))
		// Prepend root block first
		blocks = append([]carBlock{{cid: root, data: rootBytes}}, blocks...)
	}

	// CARv1 Header in DAG-CBOR: {"roots": [Tag(42, 0x00 || root.RawBytes)], "version": 1}
	// Key sorting in DAG-CBOR (RFC 7049 length-first): "roots" (len 5) < "version" (len 7).
	cidTagPayload := append([]byte{0x00}, root.RawBytes...)
	var hdr bytes.Buffer
	hdr.WriteByte(0xa2)                   // map(2)
	hdr.Write([]byte{0x65})               // text(5)
	hdr.WriteString("roots")
	hdr.WriteByte(0x81)                   // array(1)
	hdr.Write([]byte{0xd8, 0x2a})         // tag(42)
	writeCBORBytes(&hdr, cidTagPayload)
	hdr.Write([]byte{0x67})               // text(7)
	hdr.WriteString("version")
	hdr.WriteByte(0x01)                   // unsigned(1)

	var out bytes.Buffer
	writePBVarint(&out, uint64(hdr.Len()))
	out.Write(hdr.Bytes())

	for _, blk := range blocks {
		secLen := uint64(len(blk.cid.RawBytes) + len(blk.data))
		writePBVarint(&out, secLen)
		out.Write(blk.cid.RawBytes)
		out.Write(blk.data)
	}
	return out.Bytes(), root.Canonical, nil
}

// DecodeCheckpointCARv1 validates a single-root CARv1 archive against
// expectedRootCID, verifies every block hash, rejects dag-cbor (0x71),
// conflicting duplicate blocks, missing links, or size overruns, and
// reconstructs the exact uncompressed checkpoint.oap.cbor bytes.
func DecodeCheckpointCARv1(carBytes []byte, expectedRootCID string, maxOutputBytes int) ([]byte, error) {
	if maxOutputBytes <= 0 {
		maxOutputBytes = 64 * 1024 * 1024
	}
	wantRoot, err := ParseCanonicalCIDv1(expectedRootCID)
	if err != nil {
		return nil, err
	}

	r := bytes.NewReader(carBytes)
	hdrLen, err := binary.ReadUvarint(r)
	if err != nil || hdrLen == 0 || hdrLen > 65536 || uint64(r.Len()) < hdrLen {
		return nil, fmt.Errorf("%w: invalid CARv1 header length", ErrInvalidCAR)
	}
	hdrBytes := make([]byte, hdrLen)
	_, _ = r.Read(hdrBytes)

	rootCIDBytes, err := parseSingleRootCARv1Header(hdrBytes)
	if err != nil {
		return nil, err
	}
	hdrRoot, err := parseRawCIDBytes(rootCIDBytes)
	if err != nil {
		return nil, err
	}
	if hdrRoot.Canonical != wantRoot.Canonical {
		return nil, fmt.Errorf("%w: CARv1 root %s != expected %s", ErrInvalidCAR, hdrRoot.Canonical, wantRoot.Canonical)
	}

	blocksByCID := map[string][]byte{}
	parsedByCID := map[string]*ParsedCID{}

	for r.Len() > 0 {
		secLen, err := binary.ReadUvarint(r)
		if err != nil || secLen < 36 || uint64(r.Len()) < secLen {
			return nil, fmt.Errorf("%w: truncated block section", ErrInvalidCAR)
		}
		sec := make([]byte, secLen)
		_, _ = r.Read(sec)

		// CIDv1 with sha2-256 raw/dag-pb is 36 bytes: [0x01, codec(1B), 0x12, 0x20, 32B]
		cidPart := sec[:36]
		dataPart := sec[36:]
		pc, err := parseRawCIDBytes(cidPart)
		if err != nil {
			return nil, err
		}
		if sha256.Sum256(dataPart) != pc.Digest32 {
			return nil, fmt.Errorf("%w: block digest mismatch for %s", ErrInvalidCAR, pc.Canonical)
		}
		if prev, exists := blocksByCID[pc.Canonical]; exists {
			if !bytes.Equal(prev, dataPart) {
				return nil, fmt.Errorf("%w: conflicting duplicate block %s", ErrInvalidCAR, pc.Canonical)
			}
			continue
		}
		blocksByCID[pc.Canonical] = dataPart
		parsedByCID[pc.Canonical] = pc
	}

	rootData, ok := blocksByCID[wantRoot.Canonical]
	if !ok {
		return nil, fmt.Errorf("%w: root block %s missing from CARv1", ErrInvalidCAR, wantRoot.Canonical)
	}
	if wantRoot.Codec == CodecRaw {
		if len(rootData) > maxOutputBytes {
			return nil, fmt.Errorf("%w: exceeds maxOutputBytes", ErrInvalidCAR)
		}
		return rootData, nil
	}

	// Reconstruct UnixFS file from DAG-PB links.
	linkCIDs, inlineData, err := parseDAGPBFileNode(rootData)
	if err != nil {
		return nil, err
	}
	if len(linkCIDs) == 0 {
		if len(inlineData) > maxOutputBytes {
			return nil, ErrInvalidCAR
		}
		return inlineData, nil
	}
	var out bytes.Buffer
	for _, lcid := range linkCIDs {
		chunk, ok := blocksByCID[lcid]
		if !ok {
			return nil, fmt.Errorf("%w: missing linked block %s", ErrInvalidCAR, lcid)
		}
		if parsedByCID[lcid].Codec != CodecRaw {
			return nil, fmt.Errorf("%w: expected raw leaf block for %s", ErrInvalidCAR, lcid)
		}
		if out.Len()+len(chunk) > maxOutputBytes {
			return nil, fmt.Errorf("%w: reconstructed checkpoint exceeds limit", ErrInvalidCAR)
		}
		out.Write(chunk)
	}
	return out.Bytes(), nil
}

func parseSingleRootCARv1Header(hdr []byte) ([]byte, error) {
	// Parse minimal DAG-CBOR map expecting version == 1 and roots == [Tag(42, 0x00 || cid)]
	if len(hdr) < 15 || (hdr[0]&0xe0) != 0xa0 {
		return nil, fmt.Errorf("%w: malformed CBOR header map", ErrInvalidCAR)
	}
	count := int(hdr[0] & 0x1f)
	pos := 1
	var gotVersion bool
	var version uint64
	var rootCID []byte

	readLen := func(add byte) (uint64, error) {
		switch {
		case add < 24:
			return uint64(add), nil
		case add == 24:
			if pos >= len(hdr) {
				return 0, ErrInvalidCAR
			}
			v := uint64(hdr[pos])
			pos++
			return v, nil
		case add == 25:
			if pos+2 > len(hdr) {
				return 0, ErrInvalidCAR
			}
			v := uint64(binary.BigEndian.Uint16(hdr[pos : pos+2]))
			pos += 2
			return v, nil
		default:
			return 0, ErrInvalidCAR
		}
	}

	for i := 0; i < count; i++ {
		if pos >= len(hdr) || (hdr[pos]&0xe0) != 0x60 {
			return nil, ErrInvalidCAR
		}
		kLen, err := readLen(hdr[pos] & 0x1f)
		pos++
		if err != nil || pos+int(kLen) > len(hdr) {
			return nil, ErrInvalidCAR
		}
		// Fix pos offset if readLen advanced pos: let's handle clean helper below.
		_ = kLen
		break
	}

	// Clean cursor-based reader for the 2-key CARv1 header:
	pos = 1
	nextHead := func() (major byte, val uint64, err error) {
		if pos >= len(hdr) {
			return 0, 0, ErrInvalidCAR
		}
		b := hdr[pos]
		pos++
		major = b >> 5
		add := b & 0x1f
		switch {
		case add < 24:
			return major, uint64(add), nil
		case add == 24:
			if pos >= len(hdr) {
				return 0, 0, ErrInvalidCAR
			}
			v := uint64(hdr[pos])
			pos++
			return major, v, nil
		case add == 25:
			if pos+2 > len(hdr) {
				return 0, 0, ErrInvalidCAR
			}
			v := uint64(binary.BigEndian.Uint16(hdr[pos : pos+2]))
			pos += 2
			return major, v, nil
		default:
			return 0, 0, ErrInvalidCAR
		}
	}

	for i := 0; i < count; i++ {
		maj, kLen, err := nextHead()
		if err != nil || maj != 3 || pos+int(kLen) > len(hdr) {
			return nil, ErrInvalidCAR
		}
		key := string(hdr[pos : pos+int(kLen)])
		pos += int(kLen)

		switch key {
		case "version":
			vmaj, v, err := nextHead()
			if err != nil || vmaj != 0 {
				return nil, ErrInvalidCAR
			}
			gotVersion = true
			version = v
		case "roots":
			amaj, aLen, err := nextHead()
			if err != nil || amaj != 4 || aLen != 1 {
				return nil, fmt.Errorf("%w: CARv1 must contain exactly 1 root", ErrInvalidCAR)
			}
			tmaj, tNum, err := nextHead()
			if err != nil || tmaj != 6 || tNum != 42 {
				return nil, fmt.Errorf("%w: expected CBOR Tag(42) CID link", ErrInvalidCAR)
			}
			bmaj, bLen, err := nextHead()
			if err != nil || bmaj != 2 || bLen < 37 || pos+int(bLen) > len(hdr) || hdr[pos] != 0x00 {
				return nil, ErrInvalidCAR
			}
			rootCID = append([]byte(nil), hdr[pos+1:pos+int(bLen)]...)
			pos += int(bLen)
		default:
			return nil, fmt.Errorf("%w: unexpected CARv1 header key %q", ErrInvalidCAR, key)
		}
	}
	if !gotVersion || version != 1 || len(rootCID) == 0 || pos != len(hdr) {
		return nil, fmt.Errorf("%w: invalid CARv1 version or trailing header bytes", ErrInvalidCAR)
	}
	return rootCID, nil
}

func parseDAGPBFileNode(pb []byte) (linkCIDs []string, inlineData []byte, err error) {
	r := bytes.NewReader(pb)
	var ufsRaw []byte
	for r.Len() > 0 {
		tag, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, nil, ErrInvalidCAR
		}
		fieldNum := tag >> 3
		wireType := tag & 0x07
		if wireType != 2 {
			return nil, nil, ErrInvalidCAR
		}
		fLen, err := binary.ReadUvarint(r)
		if err != nil || uint64(r.Len()) < fLen {
			return nil, nil, ErrInvalidCAR
		}
		body := make([]byte, fLen)
		_, _ = r.Read(body)

		switch fieldNum {
		case 2: // Links
			lr := bytes.NewReader(body)
			var gotHash []byte
			for lr.Len() > 0 {
				ltag, err := binary.ReadUvarint(lr)
				if err != nil {
					return nil, nil, ErrInvalidCAR
				}
				lfn := ltag >> 3
				lwt := ltag & 0x07
				switch lwt {
				case 2:
					ll, err := binary.ReadUvarint(lr)
					if err != nil || uint64(lr.Len()) < ll {
						return nil, nil, ErrInvalidCAR
					}
					lb := make([]byte, ll)
					_, _ = lr.Read(lb)
					if lfn == 1 {
						gotHash = lb
					}
				case 0:
					if _, err := binary.ReadUvarint(lr); err != nil {
						return nil, nil, ErrInvalidCAR
					}
				default:
					return nil, nil, ErrInvalidCAR
				}
			}
			pc, err := parseRawCIDBytes(gotHash)
			if err != nil {
				return nil, nil, err
			}
			linkCIDs = append(linkCIDs, pc.Canonical)
		case 1: // UnixFS Data
			ufsRaw = body
		}
	}
	if len(ufsRaw) > 0 && len(linkCIDs) == 0 {
		// Extract UnixFS field 2 (Data bytes) if inline
		ur := bytes.NewReader(ufsRaw)
		for ur.Len() > 0 {
			utag, err := binary.ReadUvarint(ur)
			if err != nil {
				return nil, nil, ErrInvalidCAR
			}
			ufn := utag >> 3
			uwt := utag & 0x07
			switch uwt {
			case 0:
				if _, err := binary.ReadUvarint(ur); err != nil {
					return nil, nil, ErrInvalidCAR
				}
			case 2:
				ul, err := binary.ReadUvarint(ur)
				if err != nil || uint64(ur.Len()) < ul {
					return nil, nil, ErrInvalidCAR
				}
				ub := make([]byte, ul)
				_, _ = ur.Read(ub)
				if ufn == 2 {
					inlineData = ub
				}
			default:
				return nil, nil, ErrInvalidCAR
			}
		}
	}
	return linkCIDs, inlineData, nil
}

func appendUvarint(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func writePBVarint(buf *bytes.Buffer, v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	buf.Write(tmp[:n])
}

func writeCBORBytes(buf *bytes.Buffer, b []byte) {
	n := len(b)
	switch {
	case n < 24:
		buf.WriteByte(0x40 + byte(n))
	case n < 256:
		buf.WriteByte(0x58)
		buf.WriteByte(byte(n))
	default:
		buf.WriteByte(0x59)
		var be [2]byte
		binary.BigEndian.PutUint16(be[:], uint16(n))
		buf.Write(be[:])
	}
	buf.Write(b)
}

func decodeBase58(s string) ([]byte, error) {
	num := big.NewInt(0)
	radix := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(base58Alphabet, s[i])
		if idx < 0 {
			return nil, ErrInvalidCID
		}
		num.Mul(num, radix)
		num.Add(num, big.NewInt(int64(idx)))
	}
	var leadingZeros int
	for i := 0; i < len(s) && s[i] == '1'; i++ {
		leadingZeros++
	}
	raw := num.Bytes()
	out := make([]byte, leadingZeros+len(raw))
	copy(out[leadingZeros:], raw)
	return out, nil
}
