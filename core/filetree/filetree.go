// Package filetree implements OAP v0.5 multi-file directory walking, unified
// Canonical Packing Standard v1.1 exclusion filtering, symlink root-containment
// dereferencing, component-wise raw UTF-8 byte sorting (zero Unicode
// normalization), and binary Merkle tree hashing.
package filetree

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"openarchiveprotocol.org/oap/core/crypto"
)

const (
	leafDomainPrefix = "OAP-TREE-LEAF-v0.5\x00"
	nodeDomainPrefix = "OAP-TREE-NODE-v0.5\x00"
)

var (
	ErrEmptyTree         = errors.New("oap/filetree: tree must contain at least one file")
	ErrInvalidPath       = errors.New("oap/filetree: invalid relative POSIX UTF-8 path")
	ErrDuplicatePath     = errors.New("oap/filetree: duplicate file path in tree")
	ErrSymlinkEscapes    = errors.New("oap/filetree: symlink target escapes root directory")
	ErrSymlinkCycle      = errors.New("oap/filetree: symlink directory cycle detected")
)

// Entry represents a single validated file inside an OAP FileTree.
type Entry struct {
	Path           string `json:"path"`
	Size           uint64 `json:"size"`
	Hash           string `json:"hash"`                      // "<alg>:<64-lowercase-hex>"
	SHA256         string `json:"sha256,omitempty"`          // Optional secondary SHA-256 hex for Blossom parity
	BTMHPiecesRoot string `json:"btmh_pieces_root,omitempty"` // Optional BEP-52 16 KiB Merkle root hex
	rawDigest      [32]byte
	hasRawDigest   bool
}

// Result contains the deterministic output of walking and hashing a directory.
type Result struct {
	ContentID string  // "oap:tree:<alg>:<64-lowercase-hex>"
	HashAlg   crypto.HashAlg
	Root      [32]byte
	TotalSize uint64
	FileCount int
	Entries   []Entry
}

var excludedDirNames = map[string]struct{}{
	".git":         {},
	".pad":         {},
	".huggingface": {},
	".cache":       {},
	"__pycache__":  {},
}

var excludedExactFileNames = map[string]struct{}{
	".DS_Store":   {},
	"Thumbs.db":   {},
	"desktop.ini": {},
	".env":        {},
}

var excludedFileSuffixes = []string{
	".lock",
	".tmp",
	".part",
	".partial",
	".aria2",
	".crdownload",
}

// ShouldExcludeComponent checks whether a single path segment (directory or
// regular file name) is excluded under OAP Core v0.5 Section 4.4 / Canonical
// Packing Standard v1.1. Note that ".gitattributes" is explicitly preserved.
func ShouldExcludeComponent(name string, isDir bool) bool {
	if name == ".gitattributes" && !isDir {
		return false
	}
	if _, ok := excludedDirNames[name]; ok && isDir {
		return true
	}
	// Also exclude any path component inside an excluded directory if passed whole
	if _, ok := excludedDirNames[name]; ok {
		return true
	}
	if !isDir {
		if _, ok := excludedExactFileNames[name]; ok {
			return true
		}
		if strings.HasPrefix(name, ".env.") {
			return true
		}
		for _, suffix := range excludedFileSuffixes {
			if strings.HasSuffix(name, suffix) {
				return true
			}
		}
	}
	return false
}

// ValidateRelativePath enforces OAP Core v0.5 Section 4.4 path invariants with
// zero Unicode normalization.
func ValidateRelativePath(p string) error {
	if p == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("%w: invalid UTF-8 sequence", ErrInvalidPath)
	}
	if strings.IndexByte(p, 0x00) >= 0 {
		return fmt.Errorf("%w: NUL byte forbidden", ErrInvalidPath)
	}
	if strings.IndexByte(p, '\\') >= 0 {
		return fmt.Errorf("%w: backslash separator forbidden in %q", ErrInvalidPath, p)
	}
	if p[0] == '/' || p[len(p)-1] == '/' {
		return fmt.Errorf("%w: leading or trailing slash in %q", ErrInvalidPath, p)
	}
	parts := strings.Split(p, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: forbidden segment %q in %q", ErrInvalidPath, seg, p)
		}
	}
	return nil
}

// ComparePathsComponentWise compares two relative `/` paths component by
// component using raw unsigned UTF-8 byte order (with zero Unicode
// normalization). Under this rule, "a/b" sorts strictly BEFORE "a.txt".
func ComparePathsComponentWise(a, b string) int {
	if a == b {
		return 0
	}
	for {
		var segA, restA string
		if idx := strings.IndexByte(a, '/'); idx >= 0 {
			segA, restA = a[:idx], a[idx+1:]
		} else {
			segA, restA = a, ""
		}

		var segB, restB string
		if idx := strings.IndexByte(b, '/'); idx >= 0 {
			segB, restB = b[:idx], b[idx+1:]
		} else {
			segB, restB = b, ""
		}

		if cmp := bytes.Compare([]byte(segA), []byte(segB)); cmp != 0 {
			return cmp
		}
		if restA == "" && restB == "" {
			return 0
		}
		if restA == "" {
			return -1
		}
		if restB == "" {
			return 1
		}
		a, b = restA, restB
	}
}

// WalkDirectory scans rootDir, enforces Canonical Packing Standard v1.1
// exclusions and symlink root-containment, sorts entries component-wise by raw
// UTF-8 bytes, and computes the OAP v0.5 FileTree Merkle root.
func WalkDirectory(rootDir string, alg crypto.HashAlg) (*Result, error) {
	if _, err := crypto.NewHasher(alg); err != nil {
		return nil, err
	}
	realRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return nil, err
	}
	realRoot, err = filepath.Abs(realRoot)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("oap/filetree: root %q is not a directory", rootDir)
	}

	var entries []Entry
	activeDirs := map[string]bool{realRoot: true}

	if err := walkDirRecursive(realRoot, realRoot, "", alg, activeDirs, &entries); err != nil {
		return nil, err
	}
	return BuildTree(alg, entries)
}

func walkDirRecursive(
	realRoot string,
	currentPhysicalDir string,
	logicalRelPrefix string,
	alg crypto.HashAlg,
	activeDirs map[string]bool,
	entries *[]Entry,
) error {
	dirEntries, err := os.ReadDir(currentPhysicalDir)
	if err != nil {
		return err
	}

	for _, de := range dirEntries {
		name := de.Name()
		if !utf8.ValidString(name) {
			return fmt.Errorf("%w: non-UTF8 filename", ErrInvalidPath)
		}
		logicalRel := name
		if logicalRelPrefix != "" {
			logicalRel = logicalRelPrefix + "/" + name
		}

		physicalPath := filepath.Join(currentPhysicalDir, name)
		lstat, err := os.Lstat(physicalPath)
		if err != nil {
			return err
		}

		mode := lstat.Mode()
		var targetStat os.FileInfo
		var resolvedPhysical string

		if mode&os.ModeSymlink != 0 {
			resolvedPhysical, err = filepath.EvalSymlinks(physicalPath)
			if err != nil {
				return fmt.Errorf("%w: broken symlink %q: %v", ErrSymlinkEscapes, logicalRel, err)
			}
			resolvedPhysical, err = filepath.Abs(resolvedPhysical)
			if err != nil {
				return err
			}
			if !isWithinRoot(realRoot, resolvedPhysical) {
				return fmt.Errorf("%w: %q -> %q", ErrSymlinkEscapes, logicalRel, resolvedPhysical)
			}
			targetStat, err = os.Stat(resolvedPhysical)
			if err != nil {
				return err
			}
		} else {
			resolvedPhysical = physicalPath
			targetStat = lstat
		}

		if targetStat.IsDir() {
			if ShouldExcludeComponent(name, true) {
				continue
			}
			if activeDirs[resolvedPhysical] {
				return fmt.Errorf("%w: %q", ErrSymlinkCycle, logicalRel)
			}
			activeDirs[resolvedPhysical] = true
			err := walkDirRecursive(realRoot, resolvedPhysical, logicalRel, alg, activeDirs, entries)
			delete(activeDirs, resolvedPhysical)
			if err != nil {
				return err
			}
			continue
		}

		if !targetStat.Mode().IsRegular() {
			// Skip FIFOs, sockets, and device nodes.
			continue
		}
		if ShouldExcludeComponent(name, false) {
			continue
		}

		digest, size, err := hashFileStreaming(resolvedPhysical, alg)
		if err != nil {
			return err
		}
		*entries = append(*entries, Entry{
			Path:         logicalRel,
			Size:         size,
			Hash:         crypto.FormatDigest(alg, digest),
			rawDigest:    digest,
			hasRawDigest: true,
		})
	}
	return nil
}

func isWithinRoot(realRoot, candidate string) bool {
	if candidate == realRoot {
		return true
	}
	prefix := realRoot
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(candidate, prefix)
}

func hashFileStreaming(path string, alg crypto.HashAlg) ([32]byte, uint64, error) {
	var zero [32]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, 0, err
	}
	defer f.Close()

	h, err := crypto.NewHasher(alg)
	if err != nil {
		return zero, 0, err
	}
	n, err := io.Copy(h, f)
	if err != nil {
		return zero, 0, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, uint64(n), nil
}

// BuildTree validates, sorts (component-wise raw UTF-8), deduplicates, and
// computes the OAP v0.5 binary Merkle root over a slice of file entries. It
// supports both walked local directories and zero-download bridge manifests.
func BuildTree(alg crypto.HashAlg, inEntries []Entry) (*Result, error) {
	if len(inEntries) == 0 {
		return nil, ErrEmptyTree
	}
	if _, err := crypto.NewHasher(alg); err != nil {
		return nil, err
	}

	entries := make([]Entry, len(inEntries))
	copy(entries, inEntries)

	for i := range entries {
		if err := ValidateRelativePath(entries[i].Path); err != nil {
			return nil, err
		}
		if !entries[i].hasRawDigest {
			parsedAlg, sum, err := crypto.ParseDigest(entries[i].Hash)
			if err != nil {
				return nil, fmt.Errorf("entry %q: %w", entries[i].Path, err)
			}
			if parsedAlg != alg {
				return nil, fmt.Errorf("entry %q hash alg %q != tree alg %q", entries[i].Path, parsedAlg, alg)
			}
			entries[i].rawDigest = sum
			entries[i].hasRawDigest = true
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return ComparePathsComponentWise(entries[i].Path, entries[j].Path) < 0
	})

	var totalSize uint64
	leaves := make([][32]byte, len(entries))
	for i := range entries {
		if i > 0 && entries[i].Path == entries[i-1].Path {
			return nil, fmt.Errorf("%w: %q", ErrDuplicatePath, entries[i].Path)
		}
		totalSize += entries[i].Size
		leaf, err := computeLeafHash(alg, entries[i].Path, entries[i].Size, entries[i].rawDigest)
		if err != nil {
			return nil, err
		}
		leaves[i] = leaf
	}

	root, err := computeMerkleLevel(alg, leaves)
	if err != nil {
		return nil, err
	}

	contentID := "oap:tree:" + string(alg) + ":" + hex.EncodeToString(root[:])
	return &Result{
		ContentID: contentID,
		HashAlg:   alg,
		Root:      root,
		TotalSize: totalSize,
		FileCount: len(entries),
		Entries:   entries,
	}, nil
}

func computeLeafHash(alg crypto.HashAlg, relPath string, size uint64, fileDigest [32]byte) ([32]byte, error) {
	sizeASCII := strconv.FormatUint(size, 10)
	buf := make([]byte, 0, len(leafDomainPrefix)+len(relPath)+1+len(sizeASCII)+1+32)
	buf = append(buf, leafDomainPrefix...)
	buf = append(buf, relPath...)
	buf = append(buf, 0x00)
	buf = append(buf, sizeASCII...)
	buf = append(buf, 0x00)
	buf = append(buf, fileDigest[:]...)
	return crypto.Hash(alg, buf)
}

func computeMerkleLevel(alg crypto.HashAlg, level [][32]byte) ([32]byte, error) {
	cur := make([][32]byte, len(level))
	copy(cur, level)

	var nodeBuf [len(nodeDomainPrefix) + 64]byte
	copy(nodeBuf[:len(nodeDomainPrefix)], nodeDomainPrefix)

	for len(cur) > 1 {
		nextLen := (len(cur) + 1) / 2
		next := make([][32]byte, 0, nextLen)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				copy(nodeBuf[len(nodeDomainPrefix):len(nodeDomainPrefix)+32], cur[i][:])
				copy(nodeBuf[len(nodeDomainPrefix)+32:], cur[i+1][:])
				parent, err := crypto.Hash(alg, nodeBuf[:])
				if err != nil {
					return [32]byte{}, err
				}
				next = append(next, parent)
			} else {
				// Odd trailing node promoted unchanged without duplication.
				next = append(next, cur[i])
			}
		}
		cur = next
	}
	return cur[0], nil
}
