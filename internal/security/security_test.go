package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("SuperSecret123!", 1000)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "pbkdf2_sha256$1000$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
	if !VerifyPassword("SuperSecret123!", hash) {
		t.Fatal("expected valid password to verify")
	}
	if VerifyPassword("WrongPassword123!", hash) {
		t.Fatal("expected wrong password to fail verification")
	}
	if _, err := HashPassword("short", 1000); err == nil {
		t.Fatal("expected short password to be rejected")
	}
}

func TestSessionTokenAndUUID(t *testing.T) {
	raw, hash, err := NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken failed: %v", err)
	}
	if len(raw) < 32 || len(hash) != 64 {
		t.Fatalf("unexpected token/hash lengths: %d / %d", len(raw), len(hash))
	}
	if HashSessionToken(raw) != hash {
		t.Fatal("HashSessionToken mismatch")
	}

	u1, err := NewUUIDv4()
	if err != nil {
		t.Fatalf("NewUUIDv4 failed: %v", err)
	}
	u2, err := NewUUIDv4()
	if err != nil {
		t.Fatalf("NewUUIDv4 failed: %v", err)
	}
	if len(u1) != 36 || u1 == u2 {
		t.Fatalf("invalid UUIDs: %q, %q", u1, u2)
	}
}

func TestReadOwnerSecretFilePermissions(t *testing.T) {
	dir := t.TempDir()
	insecure := filepath.Join(dir, "bad.secret")
	if err := os.WriteFile(insecure, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretString(insecure); err == nil {
		t.Fatal("expected 0644 secret file to be rejected")
	}

	secure := filepath.Join(dir, "good.secret")
	if err := os.WriteFile(secure, []byte("  my-secret-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSecretString(secure)
	if err != nil {
		t.Fatalf("ReadSecretString failed: %v", err)
	}
	if got != "my-secret-token" {
		t.Fatalf("got %q, want %q", got, "my-secret-token")
	}
}
