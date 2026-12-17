package filetree

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"openarchiveprotocol.org/oap/core/crypto"
)

func TestComponentWiseRawUTF8Sorting(t *testing.T) {
	// Critical Packing Standard v1.1 invariant:
	// In flat ASCII string sorting, "a.txt" (0x2E) < "a/b" (0x2F).
	// In component-wise raw UTF-8 sorting, ["a", "b"] < ["a.txt"] because "a" < "a.txt".
	if ComparePathsComponentWise("a/b", "a.txt") >= 0 {
		t.Fatalf("expected 'a/b' to sort before 'a.txt' in component-wise order")
	}
	if ComparePathsComponentWise("a-1/z", "a/b") <= 0 {
		t.Fatalf("expected 'a/b' ('a') to sort before 'a-1/z' ('a-1')")
	}
}

func TestWalkDirectoryExclusionsGitattributesAndZeroNormalization(t *testing.T) {
	tmp := t.TempDir()

	mustWrite := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Included files (note: .gitattributes preserved, 0-byte file preserved, a/b vs a.txt)
	mustWrite(".gitattributes", []byte("*.safetensors filter=lfs diff=lfs merge=lfs -text\n"))
	mustWrite("a.txt", []byte("root-a-txt"))
	mustWrite("a/b", []byte("nested-a-b"))
	mustWrite("empty.bin", []byte{})

	// Excluded directories and files
	mustWrite(".git/config", []byte("ignored"))
	mustWrite(".pad/0-4096", make([]byte, 16))
	mustWrite(".huggingface/download.json", []byte("{}"))
	mustWrite("__pycache__/mod.pyc", []byte("pyc"))
	mustWrite(".DS_Store", []byte("mac"))
	mustWrite(".env", []byte("SECRET=1"))
	mustWrite(".env.local", []byte("SECRET=2"))
	mustWrite("weights.safetensors.part", []byte("partial"))
	mustWrite("cargo.lock", []byte("lock"))

	// Empty directory should be omitted
	if err := os.MkdirAll(filepath.Join(tmp, "empty_dir"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Internal symlink should be dereferenced cleanly
	if err := os.Symlink("a.txt", filepath.Join(tmp, "link_to_a.txt")); err != nil {
		t.Fatal(err)
	}

	res, err := WalkDirectory(tmp, crypto.HashBLAKE3)
	if err != nil {
		t.Fatalf("WalkDirectory failed: %v", err)
	}

	wantPaths := []string{
		".gitattributes",
		"a/b",
		"a.txt",
		"empty.bin",
		"link_to_a.txt",
	}
	if len(res.Entries) != len(wantPaths) {
		t.Fatalf("got %d entries (%+v), want %d", len(res.Entries), res.Entries, len(wantPaths))
	}
	for i, wp := range wantPaths {
		if res.Entries[i].Path != wp {
			t.Fatalf("entry[%d].Path = %q, want %q", i, res.Entries[i].Path, wp)
		}
	}

	// Rebuilding solely from entries (zero-download mode) must yield the exact same ContentID
	rebuilt, err := BuildTree(crypto.HashBLAKE3, res.Entries)
	if err != nil {
		t.Fatalf("BuildTree failed: %v", err)
	}
	if rebuilt.ContentID != res.ContentID {
		t.Fatalf("ContentID mismatch: walked=%s vs rebuilt=%s", res.ContentID, rebuilt.ContentID)
	}
}

func TestRejectRootEscapingSymlink(t *testing.T) {
	outer := t.TempDir()
	outsideFile := filepath.Join(outer, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	repoRoot := filepath.Join(outer, "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "readme.md"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../secret.txt", filepath.Join(repoRoot, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	if _, err := WalkDirectory(repoRoot, crypto.HashBLAKE3); !errors.Is(err, ErrSymlinkEscapes) {
		t.Fatalf("expected ErrSymlinkEscapes, got %v", err)
	}
}

func TestOddNodePromotionSingleAndThreeLeaves(t *testing.T) {
	sum0, _ := crypto.Hash(crypto.HashSHA256, []byte("f0"))
	single, err := BuildTree(crypto.HashSHA256, []Entry{
		{Path: "only.epub", Size: 2, Hash: crypto.FormatDigest(crypto.HashSHA256, sum0)},
	})
	if err != nil {
		t.Fatalf("single-leaf BuildTree: %v", err)
	}
	wantLeaf0, _ := computeLeafHash(crypto.HashSHA256, "only.epub", 2, sum0)
	if single.Root != wantLeaf0 {
		t.Fatalf("n==1 root must equal leaf_0")
	}

	// 3-leaf tree: parent(leaf0, leaf1) paired with promoted leaf2 (not duplicated!)
	entries3 := []Entry{
		{Path: "a", Size: 2, Hash: crypto.FormatDigest(crypto.HashSHA256, sum0)},
		{Path: "b", Size: 2, Hash: crypto.FormatDigest(crypto.HashSHA256, sum0)},
		{Path: "c", Size: 2, Hash: crypto.FormatDigest(crypto.HashSHA256, sum0)},
	}
	tree3, err := BuildTree(crypto.HashSHA256, entries3)
	if err != nil {
		t.Fatalf("3-leaf BuildTree: %v", err)
	}
	l0, _ := computeLeafHash(crypto.HashSHA256, "a", 2, sum0)
	l1, _ := computeLeafHash(crypto.HashSHA256, "b", 2, sum0)
	l2, _ := computeLeafHash(crypto.HashSHA256, "c", 2, sum0)
	p01, _ := crypto.Hash(crypto.HashSHA256, append(append([]byte(nodeDomainPrefix), l0[:]...), l1[:]...))
	wantRoot3, _ := crypto.Hash(crypto.HashSHA256, append(append([]byte(nodeDomainPrefix), p01[:]...), l2[:]...))
	if tree3.Root != wantRoot3 {
		t.Fatalf("3-leaf odd promotion root mismatch")
	}
}
