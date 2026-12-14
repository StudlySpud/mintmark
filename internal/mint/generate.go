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
// The random bytes and the encoded buffer are overwritten before it returns (F8, best effort:
// the returned string is a copy Go cannot overwrite).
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
		defer wipe(b)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		var dst []byte
		switch s.Type {
		case TypeBase64:
			dst = make([]byte, base64.StdEncoding.EncodedLen(len(b)))
			base64.StdEncoding.Encode(dst, b)
		case TypeBase64URL:
			dst = make([]byte, base64.RawURLEncoding.EncodedLen(len(b)))
			base64.RawURLEncoding.Encode(dst, b)
		default:
			dst = make([]byte, hex.EncodedLen(len(b)))
			hex.Encode(dst, b)
		}
		defer wipe(dst)
		return string(dst), nil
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
	defer wipe(buf)
	defer func() { wipe(out[:cap(out)]) }()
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
	defer wipe(b[:])
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	var d [36]byte
	defer wipe(d[:])
	hex.Encode(d[0:8], b[0:4])
	hex.Encode(d[9:13], b[4:6])
	hex.Encode(d[14:18], b[6:8])
	hex.Encode(d[19:23], b[8:10])
	hex.Encode(d[24:36], b[10:16])
	d[8], d[13], d[18], d[23] = '-', '-', '-', '-'
	return string(d[:]), nil
}

// NewUUID makes a random version 4 UUID, such as a request id.
func NewUUID() (string, error) { return uuid4(rand.Reader) }
