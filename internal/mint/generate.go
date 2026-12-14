package mint

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
)

// alphabet is alphanumeric's 62 characters.
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// rejectFrom is the first byte value alphanumeric discards: 248 = 62 × 4, so the bytes kept
// map onto the alphabet evenly (no modulo bias, F3).
const rejectFrom = 248

// Generate makes the secret's value with the operating system's secure random generator (F3).
// No output contains '$', a quote, a space or '#'. The value is the caller's to keep out of
// every log and error (invariant 3).
func Generate(s Secret) (string, error) { return generate(rand.Reader, s) }

func generate(r io.Reader, s Secret) (string, error) {
	switch s.Type {
	case TypeBase64, TypeBase64URL, TypeHex:
		if s.Size < MinSize || s.Size > MaxSize {
			return "", fmt.Errorf("size %d out of bounds", s.Size)
		}
		b := make([]byte, s.Size)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		switch s.Type {
		case TypeBase64:
			return base64.StdEncoding.EncodeToString(b), nil
		case TypeBase64URL:
			return base64.RawURLEncoding.EncodeToString(b), nil
		default:
			return hex.EncodeToString(b), nil
		}
	case TypeAlphanumeric:
		if s.Size < MinSize || s.Size > MaxSize {
			return "", fmt.Errorf("size %d out of bounds", s.Size)
		}
		return alphanumeric(r, s.Size)
	case TypeUUID:
		return uuid4(r)
	}
	return "", fmt.Errorf("unknown type")
}

// alphanumeric draws n characters uniformly from alphabet, discarding bytes ≥ rejectFrom.
func alphanumeric(r io.Reader, n int) (string, error) {
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		if _, err := io.ReadFull(r, buf[:n-len(out)]); err != nil {
			return "", err
		}
		for _, c := range buf[:n-len(out)] {
			if c < rejectFrom {
				out = append(out, alphabet[c%62])
			}
		}
	}
	return string(out), nil
}

// uuid4 makes a random version 4 UUID, lowercase 8-4-4-4-12.
func uuid4(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// NewUUID makes a random version 4 UUID, such as a request id.
func NewUUID() (string, error) { return uuid4(rand.Reader) }
