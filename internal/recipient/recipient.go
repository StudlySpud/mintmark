// Package recipient parses and classifies age recipients (F29, F66, research R7).
package recipient

import (
	"errors"
	"strings"

	sopsage "github.com/getsops/sops/v3/age"
)

// Kind is the kind of an age recipient.
type Kind int

const (
	// Classic is an X25519 recipient (age1...).
	Classic Kind = iota + 1
	// PostQuantum is a hybrid ML-KEM-768 + X25519 recipient (age1pq1...).
	PostQuantum
)

func (k Kind) String() string {
	switch k {
	case Classic:
		return "classic"
	case PostQuantum:
		return "post-quantum"
	}
	return "unknown"
}

// MaxLen bounds a recipient string. A post-quantum recipient is about 1,960 characters (F29).
const MaxLen = 4096

// Parse checks that s is a native age recipient, exactly as written (nothing trimmed or
// lowered), parses it with SOPS's own age package, and returns its kind. Plugin recipients
// (age1yubikey1...) and SSH keys are refused (F29).
func Parse(s string) (Kind, error) {
	if s == "" {
		return 0, errors.New("empty recipient")
	}
	if len(s) > MaxLen {
		return 0, errors.New("recipient longer than 4096 characters")
	}
	if strings.ToLower(s) != s || strings.TrimSpace(s) != s {
		return 0, errors.New("recipient is not in canonical form (lowercase, no spaces)")
	}
	var kind Kind
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		kind = PostQuantum
	case strings.HasPrefix(s, "age1") && strings.Count(s, "1") == 1:
		kind = Classic
	case strings.HasPrefix(s, "age1"):
		return 0, errors.New("plugin recipients are not supported (F29)")
	default:
		return 0, errors.New("not an age recipient (F29)")
	}
	if _, err := sopsage.MasterKeyFromRecipient(s); err != nil {
		return 0, errors.New("malformed age recipient")
	}
	return kind, nil
}

// Short abbreviates a long recipient for messages: its first 16 and last 6 characters. A
// post-quantum recipient is about 1,960 characters.
func Short(r string) string {
	if len(r) <= 24 {
		return r
	}
	return r[:16] + "..." + r[len(r)-6:]
}
