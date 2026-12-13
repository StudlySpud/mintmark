package testkit

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"testing"
)

// Operator signature namespaces (contracts: policy, seal and approval formats).
const (
	NSPolicy = "mintmark-policy/v1"
	NSSops   = "mintmark-sops/v1"
	NSSeal   = "mintmark-seal/v1"
	NSAccept = "mintmark-accept/v1"
)

// OpSigner signs a message in a namespace and returns the armored signature: an operator key
// through ssh-keygen, or a security-key stand-in.
type OpSigner func(t testing.TB, message []byte, namespace string) []byte

// Signer signs with the key through ssh-keygen -Y sign.
func (k OperatorKey) Signer() OpSigner {
	return func(t testing.TB, message []byte, namespace string) []byte {
		t.Helper()
		return Sign(t, k.Private, message, namespace, "")
	}
}

// Signer signs with the security-key stand-in, with the given flags (SKFlagUserPresent for a
// touch) and counter 1.
func (k *SKKey) Signer(flags byte) OpSigner {
	return func(t testing.TB, message []byte, namespace string) []byte {
		t.Helper()
		return k.Sign(t, message, namespace, flags, 1)
	}
}

// OperatorSigner is the entry Mintmark writes for an operator key: principal "operator", the
// four operator namespaces (contracts/operator-signers.md).
func OperatorSigner(publicKey string) string {
	return `operator namespaces="` + NSPolicy + "," + NSSops + "," + NSSeal + "," + NSAccept + `" ` + publicKey
}

// WriteOperatorSigners writes .mintmark/operator_signers with one entry per line.
func (r *Repo) WriteOperatorSigners(entries ...string) {
	r.t.Helper()
	r.WriteFile(".mintmark/operator_signers", []byte(strings.Join(entries, "\n")+"\n"))
}

// WritePolicy writes .mintmark/policy.yaml.
func (r *Repo) WritePolicy(policy string) {
	r.t.Helper()
	r.WriteFile(".mintmark/policy.yaml", []byte(policy))
}

// SignFile writes <rel>.sig, the signature over the whole file at rel in namespace: how the
// policy (NSPolicy) and .sops.yaml (NSSops) are signed.
func SignFile(t testing.TB, r *Repo, rel string, sign OpSigner, namespace string) {
	t.Helper()
	r.WriteFile(rel+".sig", sign(t, r.ReadFile(rel), namespace))
}

// SealFields are a seal's fields. Seal fills any left empty from the file; tests set them, or
// rewrite the manifest with Rewrite, to make every malformed variant.
type SealFields struct {
	ContentSHA256 string   // default: the dotenv content hash (F65), or the whole file's
	Names         []string // default: a dotenv file's variable names, sorted; none otherwise
	NoNames       bool     // leave names out even for a dotenv file
	SealedBy      string   // default "operator", the default principal (F85)
	SealedAt      string   // default "2026-12-06T09:10:11Z"
	Namespace     string   // default NSSeal
	Rewrite       func([]byte) []byte
}

// IsDotenvName says whether a path is a dotenv secret file by Mintmark's naming (.env.sops).
func IsDotenvName(rel string) bool {
	return strings.HasSuffix(rel, ".env.sops") || strings.HasSuffix(rel, ".env")
}

// DotenvNames returns the variable names of a dotenv SOPS file, sorted by byte value: every
// KEY= line that is not SOPS metadata and not a comment.
func DotenvNames(file []byte) []string {
	var names []string
	for _, l := range strings.Split(string(file), "\n") {
		k, _, ok := strings.Cut(l, "=")
		if ok && !strings.HasPrefix(k, "sops_") && !strings.HasPrefix(l, "#") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return names
}

// SealManifest builds a seal's manifest for the file at rel, per the seal contract.
func SealManifest(f SealFields, rel string, file []byte) []byte {
	dotenv := IsDotenvName(rel)
	if f.ContentSHA256 == "" {
		if dotenv {
			f.ContentSHA256 = ContentHash(file)
		} else {
			sum := sha256.Sum256(file)
			f.ContentSHA256 = hex.EncodeToString(sum[:])
		}
	}
	if f.Names == nil && dotenv && !f.NoNames {
		f.Names = DotenvNames(file)
	}
	if f.SealedBy == "" {
		f.SealedBy = "operator"
	}
	if f.SealedAt == "" {
		f.SealedAt = "2026-12-06T09:10:11Z"
	}
	var b strings.Builder
	b.WriteString(NSSeal + "\ncontent_sha256: " + f.ContentSHA256 + "\n")
	if f.Names != nil {
		b.WriteString("names: " + strings.Join(f.Names, ",") + "\n")
	}
	b.WriteString("sealed_by: " + f.SealedBy + "\nsealed_at: " + f.SealedAt + "\n")
	m := []byte(b.String())
	if f.Rewrite != nil {
		m = f.Rewrite(m)
	}
	return m
}

// Seal writes <rel>.seal for the file at rel, signed with sign, and returns the seal's bytes.
func Seal(t testing.TB, r *Repo, rel string, sign OpSigner, f SealFields) []byte {
	t.Helper()
	ns := f.Namespace
	if ns == "" {
		ns = NSSeal
	}
	m := SealManifest(f, rel, r.ReadFile(rel))
	s := append(append(m, '\n'), sign(t, m, ns)...)
	r.WriteFile(rel+".seal", s)
	return s
}

// ApprovalFields are an approval's fields, per the approval contract. Path set means the sealed
// form; otherwise MintedFor and Name.
type ApprovalFields struct {
	MintedFor, Name, Path string
	FromSHA256, ToSHA256  string
	Reason                string // default "approved in a test"
	AcceptedBy            string // default "operator", the default principal (F85)
	AcceptedAt            string // default "2026-12-07T10:00:00Z"
	Namespace             string // default NSAccept
	Rewrite               func([]byte) []byte
}

// ApprovalManifest builds an approval's manifest.
func ApprovalManifest(f ApprovalFields) []byte {
	if f.Reason == "" {
		f.Reason = "approved in a test"
	}
	if f.AcceptedBy == "" {
		f.AcceptedBy = "operator"
	}
	if f.AcceptedAt == "" {
		f.AcceptedAt = "2026-12-07T10:00:00Z"
	}
	var b strings.Builder
	b.WriteString(NSAccept + "\n")
	if f.Path != "" {
		b.WriteString("path: " + f.Path + "\n")
	} else {
		b.WriteString("minted_for: " + f.MintedFor + "\nname: " + f.Name + "\n")
	}
	b.WriteString("from_sha256: " + f.FromSHA256 + "\nto_sha256: " + f.ToSHA256 + "\n")
	b.WriteString("reason: " + f.Reason + "\naccepted_by: " + f.AcceptedBy + "\naccepted_at: " + f.AcceptedAt + "\n")
	m := []byte(b.String())
	if f.Rewrite != nil {
		m = f.Rewrite(m)
	}
	return m
}

// Approve writes <rel>.accept, signed with sign, and returns its bytes.
func Approve(t testing.TB, r *Repo, rel string, sign OpSigner, f ApprovalFields) []byte {
	t.Helper()
	ns := f.Namespace
	if ns == "" {
		ns = NSAccept
	}
	m := ApprovalManifest(f)
	a := append(append(m, '\n'), sign(t, m, ns)...)
	r.WriteFile(rel+".accept", a)
	return a
}
