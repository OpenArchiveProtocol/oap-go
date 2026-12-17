// Package btcanonical implements Canonical Packing Standard v1.1 hybrid
// BitTorrent v1+v2 metainfo construction (oap.bt-canonical@1.1), computing
// deterministic btih (SHA-1), btmh (SHA-256), per-file BEP-52 16 KiB Merkle
// roots (btmh_pieces_root), and indexed virtual BEP-47 .pad/<n>-<len> layout.
package btcanonical

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"openarchiveprotocol.org/oap/core/crypto"
	"openarchiveprotocol.org/oap/core/filetree"
)

const bep52BlockSize = 16384

// FileInput supplies one in-memory file payload for canonical hybrid packing.
type FileInput struct {
	Path string
	Data []byte
}

// PackOptions configures Canonical Packing Standard v1.1 hybrid info creation.
type PackOptions struct {
	RootName    string // e.g. "<owner>--<repo>@<12-char-commit>" or "golden"
	PieceLength int    // 0 selects PirateFacePieceLength(totalBytes)
	PadLastFile bool   // PirateFace PACKING_SPEC v1 default: true; OpenFace compact: false
	PadIndexed  bool   // Canonical v1.1 indexed pads: .pad/<n>-<len>
	HashAlg     crypto.HashAlg
}

// PackResult holds both the OAP FileTree result and the Canonical Packing v1.1
// BitTorrent v1+v2 hybrid info dictionary outputs from a single pass.
type PackResult struct {
	Tree        *filetree.Result
	RootName    string
	PieceLength int
	InfoBytes   []byte
	InfoHashV1  string // 40-char lowercase hex btih
	InfoHashV2  string // 64-char lowercase hex btmh (raw SHA-256 of InfoBytes)
	MagnetURI   string
}

// PirateFacePieceLength implements the OAP v0.6 / Canonical Packing Standard
// v1.1 exact integer piece-length ladder: 256 KiB..64 MiB while totalBytes >
// 2000*P, scaling to 128/256 MiB while totalBytes > 57000*P.
func PirateFacePieceLength(totalBytes uint64) int {
	p := uint64(1 << 18) // 256 KiB
	for p < (1<<26) && totalBytes > 2000*p {
		p *= 2
	}
	for p < (1<<28) && totalBytes > 57000*p {
		p *= 2
	}
	return int(p)
}

// PackCheckpointCBOR packages uncompressed checkpoint.oap.cbor bytes into the
// canonical single-file OAP v0.6 hybrid info dictionary (name "oap-checkpoint",
// path ["checkpoint.oap.cbor"], zero .pad entries) and returns its 20-byte BTIH.
func PackCheckpointCBOR(cborBytes []byte) (*PackResult, error) {
	return PackInMemory([]FileInput{
		{Path: "checkpoint.oap.cbor", Data: cborBytes},
	}, PackOptions{
		RootName: "oap-checkpoint",
		HashAlg:  crypto.HashBLAKE3,
	})
}

// BEP52PiecesRoot computes the 16 KiB block SHA-256 Merkle root of data
// padded out to the next power-of-two leaf count with 32-byte zero leaves.
// Empty files return "" per BEP-52.
func BEP52PiecesRoot(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var leaves [][32]byte
	for off := 0; off < len(data); off += bep52BlockSize {
		end := off + bep52BlockSize
		if end > len(data) {
			end = len(data)
		}
		leaves = append(leaves, sha256.Sum256(data[off:end]))
	}
	width := 1
	for width < len(leaves) {
		width *= 2
	}
	var zero [32]byte
	for len(leaves) < width {
		leaves = append(leaves, zero)
	}
	var pair [64]byte
	for len(leaves) > 1 {
		next := make([][32]byte, 0, len(leaves)/2)
		for i := 0; i < len(leaves); i += 2 {
			copy(pair[:32], leaves[i][:])
			copy(pair[32:], leaves[i+1][:])
			next = append(next, sha256.Sum256(pair[:]))
		}
		leaves = next
	}
	return hex.EncodeToString(leaves[0][:])
}

// PackInMemory builds both an OAP v0.5 FileTree and a Canonical Packing v1.1
// 6-key hybrid BitTorrent v1+v2 info dictionary over files.
func PackInMemory(files []FileInput, opts PackOptions) (*PackResult, error) {
	if opts.RootName == "" || strings.Contains(opts.RootName, "/") {
		return nil, fmt.Errorf("btcanonical: invalid root name %q", opts.RootName)
	}
	if len(files) == 0 {
		return nil, errors.New("btcanonical: at least one file is required")
	}
	alg := opts.HashAlg
	if alg == "" {
		alg = crypto.HashBLAKE3
	}

	sorted := make([]FileInput, len(files))
	copy(sorted, files)
	for _, f := range sorted {
		if err := filetree.ValidateRelativePath(f.Path); err != nil {
			return nil, err
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		return filetree.ComparePathsComponentWise(sorted[i].Path, sorted[j].Path) < 0
	})

	var totalSize uint64
	for i := range sorted {
		if i > 0 && sorted[i].Path == sorted[i-1].Path {
			return nil, filetree.ErrDuplicatePath
		}
		totalSize += uint64(len(sorted[i].Data))
	}

	pieceLen := opts.PieceLength
	if pieceLen == 0 {
		pieceLen = PirateFacePieceLength(totalSize)
	}
	if pieceLen < bep52BlockSize || (pieceLen&(pieceLen-1)) != 0 {
		return nil, fmt.Errorf("btcanonical: piece length %d must be power of two >= 16384", pieceLen)
	}

	oapEntries := make([]filetree.Entry, 0, len(sorted))
	btTree := make(bDict)
	var v1Files bList
	var v1PieceBuf []byte
	var v1Pieces []byte
	padIndex := 0

	feedV1 := func(chunk []byte) {
		for len(chunk) > 0 {
			need := pieceLen - len(v1PieceBuf)
			take := len(chunk)
			if take > need {
				take = need
			}
			v1PieceBuf = append(v1PieceBuf, chunk[:take]...)
			chunk = chunk[take:]
			if len(v1PieceBuf) == pieceLen {
				sum := sha1.Sum(v1PieceBuf)
				v1Pieces = append(v1Pieces, sum[:]...)
				v1PieceBuf = v1PieceBuf[:0]
			}
		}
	}

	zeroPadChunk := make([]byte, minInt(pieceLen, 65536))

	for idx, f := range sorted {
		primarySum, err := crypto.Hash(alg, f.Data)
		if err != nil {
			return nil, err
		}
		shaSum := sha256.Sum256(f.Data)
		piecesRootHex := BEP52PiecesRoot(f.Data)

		entry := filetree.Entry{
			Path:           f.Path,
			Size:           uint64(len(f.Data)),
			Hash:           crypto.FormatDigest(alg, primarySum),
			BTMHPiecesRoot: piecesRootHex,
		}
		if alg != crypto.HashSHA256 {
			entry.SHA256 = hex.EncodeToString(shaSum[:])
		}
		oapEntries = append(oapEntries, entry)

		// BEP-52 file tree dictionary node
		parts := strings.Split(f.Path, "/")
		cur := btTree
		for _, seg := range parts {
			next, ok := cur[seg].(bDict)
			if !ok {
				next = make(bDict)
				cur[seg] = next
			}
			cur = next
		}
		leaf := bDict{"length": bInt(len(f.Data))}
		if piecesRootHex != "" {
			rawRoot, _ := hex.DecodeString(piecesRootHex)
			leaf["pieces root"] = bBytes(rawRoot)
		}
		cur[""] = leaf

		// Multi-file v1 layout (`forceMultiFile: true` per Canonical Packing v1/v1.1)
		pathList := make(bList, len(parts))
		for i, seg := range parts {
			pathList[i] = bBytes(seg)
		}
		v1Files = append(v1Files, bDict{
			"length": bInt(len(f.Data)),
			"path":   pathList,
		})

		feedV1(f.Data)

		isLast := idx == len(sorted)-1
		if len(sorted) > 1 && !(isLast && !opts.PadLastFile) {
			rem := len(f.Data) % pieceLen
			if rem != 0 {
				padLen := pieceLen - rem
				padIndex++
				padName := strconv.Itoa(padLen)
				if opts.PadIndexed {
					padName = fmt.Sprintf("%d-%d", padIndex, padLen)
				}
				v1Files = append(v1Files, bDict{
					"attr":   bBytes("p"),
					"length": bInt(padLen),
					"path":   bList{bBytes(".pad"), bBytes(padName)},
				})
				for left := padLen; left > 0; {
					n := len(zeroPadChunk)
					if n > left {
						n = left
					}
					feedV1(zeroPadChunk[:n])
					left -= n
				}
			}
		}
	}

	if len(v1PieceBuf) > 0 {
		sum := sha1.Sum(v1PieceBuf)
		v1Pieces = append(v1Pieces, sum[:]...)
	}

	treeRes, err := filetree.BuildTree(alg, oapEntries)
	if err != nil {
		return nil, err
	}

	// 6-key canonical hybrid info dictionary
	infoDict := bDict{
		"file tree":    btTree,
		"files":        v1Files,
		"meta version": bInt(2),
		"name":         bBytes(opts.RootName),
		"piece length": bInt(pieceLen),
		"pieces":       bBytes(v1Pieces),
	}
	var infoBuf bytes.Buffer
	encodeBencode(&infoBuf, infoDict)
	infoBytes := infoBuf.Bytes()

	v1Sum := sha1.Sum(infoBytes)
	v2Sum := sha256.Sum256(infoBytes)
	btih := hex.EncodeToString(v1Sum[:])
	btmh := hex.EncodeToString(v2Sum[:])
	magnet := fmt.Sprintf("magnet:?xt=urn:btih:%s&xt=urn:btmh:1220%s&dn=%s&xl=%d", btih, btmh, opts.RootName, totalSize)

	return &PackResult{
		Tree:        treeRes,
		RootName:    opts.RootName,
		PieceLength: pieceLen,
		InfoBytes:   infoBytes,
		InfoHashV1:  btih,
		InfoHashV2:  btmh,
		MagnetURI:   magnet,
	}, nil
}

type (
	bInt   int64
	bBytes []byte
	bList  []any
	bDict  map[string]any
)

func encodeBencode(buf *bytes.Buffer, v any) {
	switch x := v.(type) {
	case bInt:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		buf.WriteByte('e')
	case bBytes:
		buf.WriteString(strconv.Itoa(len(x)))
		buf.WriteByte(':')
		buf.Write(x)
	case bList:
		buf.WriteByte('l')
		for _, item := range x {
			encodeBencode(buf, item)
		}
		buf.WriteByte('e')
	case bDict:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // raw byte order in Go
		buf.WriteByte('d')
		for _, k := range keys {
			buf.WriteString(strconv.Itoa(len(k)))
			buf.WriteByte(':')
			buf.WriteString(k)
			encodeBencode(buf, x[k])
		}
		buf.WriteByte('e')
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
