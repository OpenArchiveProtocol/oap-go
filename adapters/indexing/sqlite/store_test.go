package sqlite

import (
	"bytes"
	"context"
	"testing"
)

func TestSQLiteObjectAndSyncCursorRoundTrip(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer store.Close()

	jcsDoc := []byte(`{"created_at":1797500000,"oap_version":"0.5","type":"keyset"}`)
	objID := "oap-pub:blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	c1, err := store.PutObject(ctx, objID, "keyset", objID, "", jcsDoc, 1797500000)
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if c1 != 1 {
		t.Fatalf("expected cursor 1, got %d", c1)
	}

	// Idempotent re-insert returns original cursor
	c2, err := store.PutObject(ctx, objID, "keyset", objID, "", jcsDoc, 1797500000)
	if err != nil {
		t.Fatalf("PutObject duplicate: %v", err)
	}
	if c2 != c1 {
		t.Fatalf("expected idempotent cursor %d, got %d", c1, c2)
	}

	got, err := store.GetObjectJCS(ctx, objID)
	if err != nil {
		t.Fatalf("GetObjectJCS: %v", err)
	}
	if !bytes.Equal(got, jcsDoc) {
		t.Fatalf("stored JCS mismatch: got %s, want %s", got, jcsDoc)
	}
}
