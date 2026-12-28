package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// DefaultPBKDF2Iterations is the default PBKDF2-HMAC-SHA256 work factor for user passwords.
	DefaultPBKDF2Iterations = 210_000
	passwordSaltSize        = 16
	passwordHashSize        = 32
	sessionTokenBytes       = 32
)

// HashPassword hashes a plaintext password using PBKDF2-HMAC-SHA256 with a 128-bit CSPRNG salt.
// Format: pbkdf2_sha256$<iterations>$<base64_salt>$<base64_derived_key>
func HashPassword(password string, iterations int) (string, error) {
	if len(password) < 8 || len(password) > 256 {
		return "", errors.New("security: password must be between 8 and 256 characters")
	}
	if iterations <= 0 {
		iterations = DefaultPBKDF2Iterations
	}

	salt := make([]byte, passwordSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("security: salt generation failed: %w", err)
	}

	pwBytes := []byte(password)
	defer Wipe(pwBytes)

	dk := pbkdf2HMACSHA256(pwBytes, salt, iterations, passwordHashSize)
	defer Wipe(dk)

	return fmt.Sprintf("pbkdf2_sha256$%d$%s$%s",
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies a plaintext password against a stored pbkdf2_sha256 hash in constant time.
func VerifyPassword(password, encodedHash string) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 || iterations > 5_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	expectedDK, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(expectedDK) != passwordHashSize {
		return false
	}

	pwBytes := []byte(password)
	defer Wipe(pwBytes)

	actualDK := pbkdf2HMACSHA256(pwBytes, salt, iterations, len(expectedDK))
	defer Wipe(actualDK)

	return subtle.ConstantTimeCompare(actualDK, expectedDK) == 1
}

// NewSessionToken generates a cryptographically random 256-bit opaque session token (base64url)
// and its SHA-256 hex digest for database storage.
func NewSessionToken() (rawToken, tokenHash string, err error) {
	buf := make([]byte, sessionTokenBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", fmt.Errorf("security: session token generation failed: %w", err)
	}
	defer Wipe(buf)
	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, HashSessionToken(rawToken), nil
}

// HashSessionToken returns the SHA-256 hex digest of a raw session cookie token.
func HashSessionToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// NewUUIDv4 generates a random RFC 4122 UUID v4 string using crypto/rand.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ReadOwnerSecretFile reads an owner-only (0600/0400) regular secret file up to 4096 bytes.
func ReadOwnerSecretFile(path string) ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("security: resolve secret file %q failed: %w", path, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("security: stat secret file %q failed: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("security: secret file %q must be a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("security: insecure permissions %#o on secret file %q (must be 0600 or 0400)", st.Mode().Perm(), path)
	}
	if st.Size() > 4096 {
		return nil, fmt.Errorf("security: secret file %q unexpectedly large (%d bytes)", path, st.Size())
	}
	return os.ReadFile(resolved)
}

// ReadSecretString reads and trims a secret string from a 0600/0400 file, wiping the raw buffer.
func ReadSecretString(path string) (string, error) {
	raw, err := ReadOwnerSecretFile(path)
	if err != nil {
		return "", err
	}
	defer Wipe(raw)
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", fmt.Errorf("security: secret file %q is empty", path)
	}
	return val, nil
}

// Wipe zeroes a byte slice in memory.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func pbkdf2HMACSHA256(password, salt []byte, iter, keyLen int) []byte {
	const hashLen = 32
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockIdx [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(blockIdx[:])
		u := mac.Sum(nil)
		t := make([]byte, hashLen)
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			_, _ = mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
