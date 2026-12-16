// Package tokens is the minter's API tokens (product spec 4.4): their form, the store that keeps
// only their hashes, and the constant-time check (contract token-commands.md, research R3 of
// docs/history/specs/003-serve-mint-tokens). A token is a secret: nothing here logs, returns in an error, or
// stores one; only its id and its SHA-256 are kept (F21).
package tokens

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"regexp"
)

// Parts of a token: "mmk_" + id + "_" + secret, the id "tok_" + 22 alphanumerics (131 random bits, so
// no two ids ever repeat, even across a lost store), the secret 32 random bytes in base64url
// without padding (F20).
const (
	tokenPrefix = "mmk_"
	IDPrefix    = "tok_"
	idChars     = 22
	secretBytes = 32
	secretChars = 43 // base64url of 32 bytes, unpadded
	idLen       = len(IDPrefix) + idChars
	tokenLen    = len(tokenPrefix) + idLen + 1 + secretChars
)

// Grammar is a token's exact form (contract mint-api.md, step 1).
var Grammar = regexp.MustCompile(`^mmk_tok_[A-Za-z0-9]{22}_[A-Za-z0-9_-]{43}$`)

// idGrammar is a token id's exact form.
var idGrammar = regexp.MustCompile(`^tok_[A-Za-z0-9]{22}$`)

// ValidID reports whether id has a token id's form.
func ValidID(id string) bool { return idGrammar.MatchString(id) }

// ParseToken returns the id of a token in the token grammar, or false. The secret part may itself
// hold '_', so the id is taken by position, never by splitting.
func ParseToken(token string) (id string, ok bool) {
	if len(token) != tokenLen || !Grammar.MatchString(token) {
		return "", false
	}
	return token[len(tokenPrefix) : len(tokenPrefix)+idLen], true
}

// Hash is the hex SHA-256 of the whole token string, the only form a token is stored in (F21).
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// dummyHash is compared against when a token's id is unknown, so that the time a check takes
// does not say whether the id exists (N4).
var dummyHash = Hash("not a token: compared when the id is unknown")

// compare is the constant-time comparison, a variable only so a test can count its calls.
var compare = subtle.ConstantTimeCompare

// Matches reports whether token's hash is stored, compared in constant time. stored is the
// hex hash kept for the token's id, or "" when the id is unknown: then one comparison still
// runs, against a fixed dummy hash, and the answer is false.
func Matches(token, stored string) bool {
	known := stored != ""
	if !known {
		stored = dummyHash
	}
	eq := compare([]byte(Hash(token)), []byte(stored)) == 1
	return eq && known
}

// alphanumerics are the id's characters.
const alphanumerics = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// New makes a new token from crypto/rand: its id, the token itself, and its hash. The token is
// shown to the operator once and never kept.
func New() (id, token, hash string, err error) { return newFrom(rand.Reader) }

func newFrom(r io.Reader) (id, token, hash string, err error) {
	idPart := make([]byte, 0, idChars)
	var b [1]byte
	for len(idPart) < idChars {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", "", "", err
		}
		// 248 = 4 × 62: bytes at or above it would bias the first characters, so they are
		// drawn again.
		if b[0] < 248 {
			idPart = append(idPart, alphanumerics[int(b[0])%len(alphanumerics)])
		}
	}
	secret := make([]byte, secretBytes)
	if _, err := io.ReadFull(r, secret); err != nil {
		return "", "", "", err
	}
	id = IDPrefix + string(idPart)
	token = tokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(secret)
	return id, token, Hash(token), nil
}
