package operator

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/repopath"
	"github.com/StudlySpud/mintmark/internal/seal"
	"github.com/StudlySpud/mintmark/internal/signers"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sopsrun"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// managed is a secret file with its receipt or seal, as read: never decrypted.
type managed struct {
	rel    string
	data   []byte
	rc     *receipt.Receipt // minted (from the minted-file seal when there is one)
	seal   *seal.Seal       // sealed
	minted *seal.Minted     // minted, vouched for by the operator in place of a receipt (#28)
	dotenv *sopsfile.File   // minted, or sealed dotenv
	meta   *sopsfile.Meta   // sealed, not dotenv
}

func (m *managed) sealed() bool { return m.seal != nil }

func (m *managed) recipients() []string {
	if m.dotenv != nil {
		return m.dotenv.RecipientSet
	}
	return m.meta.RecipientSet
}

func (m *managed) hash() string {
	if m.dotenv != nil {
		return m.dotenv.ContentHash
	}
	return m.meta.ContentHash
}

// needsReseal: a sealed file that is not dotenv is sealed over the whole file, so a re-key
// changes its hash (F72); a dotenv file's seal and every receipt survive one (F65).
func (m *managed) needsReseal() bool { return m.meta != nil }

// readManaged reads a SOPS file with a receipt or a seal beside it. It returns nil, nil for a
// file with neither.
func readManaged(repo, rel string) (*managed, error) {
	abs := filepath.Join(repo, filepath.FromSlash(rel))
	data, err := readBounded(abs)
	if err != nil {
		return nil, err
	}
	m := &managed{rel: rel, data: data}
	switch {
	case exists(repo, rel+".mint"):
		rdata, err := readBounded(abs + ".mint")
		if err != nil {
			return nil, err
		}
		if m.rc, err = receipt.Parse(rdata); err != nil {
			return nil, fmt.Errorf("its receipt: %v", err)
		}
		m.dotenv, err = sopsfile.Parse(rel, data)
		return m, describe(err)
	case exists(repo, rel+".seal"):
		sdata, err := readBounded(abs + ".seal")
		if err != nil {
			return nil, err
		}
		if seal.IsMinted(sdata) { // a minted file still: moved and re-keyed as one, its seal kept
			if m.minted, err = seal.ParseMinted(sdata); err != nil {
				return nil, fmt.Errorf("its minted-file seal: %v", err)
			}
			m.rc = &receipt.Receipt{Fields: m.minted.Receipt()}
			m.dotenv, err = sopsfile.Parse(rel, data)
			return m, describe(err)
		}
		if m.seal, err = seal.Parse(sdata); err != nil {
			return nil, fmt.Errorf("its seal: %v", err)
		}
		if sopsfile.FormatFor(rel) == sopsfile.FormatDotenv {
			m.dotenv, err = sopsfile.ParseSealed(rel, data)
		} else {
			m.meta, err = sopsfile.Metadata(rel, data)
		}
		return m, describe(err)
	}
	return nil, nil
}

// describe turns a sopsfile error into its message, with the line when there is one.
func describe(err error) error {
	var se *sopsfile.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &se) && se.Line > 0:
		return fmt.Errorf("line %d: %s", se.Line, se.Msg)
	case errors.As(err, &se):
		return errors.New(se.Msg)
	}
	return err
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// reseal writes rel's seal for its current content, signed by the operator.
func (o *operator) reseal(repo, rel string) error {
	data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		return err
	}
	f := seal.Fields{SealedBy: o.name, SealedAt: time.Now().UTC().Truncate(time.Second)}
	if sopsfile.FormatFor(rel) == sopsfile.FormatDotenv {
		d, err := sopsfile.ParseSealed(rel, data)
		if err != nil {
			return describe(err)
		}
		f.ContentSHA256, f.Names = d.ContentHash, slices.Sorted(slices.Values(d.Variables))
	} else {
		m, err := sopsfile.Metadata(rel, data)
		if err != nil {
			return describe(err)
		}
		f.ContentSHA256 = m.ContentHash
	}
	manifest := seal.Emit(f)
	sig, err := o.signVerified(seal.Namespace, manifest)
	if err != nil {
		return err
	}
	return signers.WriteAtomic(filepath.Join(repo, filepath.FromSlash(rel))+".seal", seal.Assemble(manifest, sig), 0o644)
}

// signWhole writes path.sig, the operator's signature over the whole file in namespace ns.
// signData writes path.sig, a signature over data, the bytes the caller checked and wrote at
// path, never a fresh read of it.
func (o *operator) signData(path, ns string, data []byte) error {
	sig, err := o.signVerified(ns, data)
	if err != nil {
		return err
	}
	return signers.WriteAtomic(path+".sig", sig, 0o644)
}

// signedNow reports whether path.sig is a valid signature over path by one of the operator keys.
func signedNow(path, ns string, ss []sshsig.Signer) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	sig, err := os.ReadFile(path + ".sig")
	if err != nil {
		return false
	}
	_, err = verifyFile(data, sig, ns, ss)
	return err == nil
}

// sopsrunUpdateKeys runs sops updatekeys; sops finds the operator's age key itself.
var sopsrunUpdateKeys = sopsrun.UpdateKeys

// untrustedSeal says why a sealed file's seal cannot be carried forward by re-sealing it: its
// signature does not verify against the operator signers, or (when content is set) it does not
// match the file. Re-sealing such a file would vouch for content no trusted key sealed, so rekey
// and move refuse it, as sign does (FR-021).
func (m *managed) untrustedSeal(ss []sshsig.Signer, content bool) error {
	if m.seal == nil {
		return nil
	}
	if _, err := verifySeal(m.seal, ss); err != nil {
		return fmt.Errorf("its seal's signature does not verify (%v): re-sealing it would vouch for a seal\n"+
			"  no trusted key made. Inspect it; if it is right, seal it with mintmark seal %s", err, repopath.ShellQuote(m.rel))
	}
	if content && m.hash() != m.seal.ContentSHA256 {
		return fmt.Errorf("its seal does not match it: inspect it; if it is right, seal it again with mintmark seal %s", repopath.ShellQuote(m.rel))
	}
	return nil
}
