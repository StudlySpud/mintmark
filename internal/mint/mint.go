package mint

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// File is one minted secret: the encrypted file and its signed receipt, with their paths
// (section 5.3), and the content hash the log records.
type File struct {
	Name          string
	Rotation      string
	Path          string
	File          []byte
	ReceiptPath   string
	Receipt       []byte
	ContentSHA256 string
}

// Signer signs a receipt manifest in the receipt namespace and returns the armored signature.
type Signer func(ctx context.Context, manifest []byte) ([]byte, error)

// Minting is everything a mint needs besides the request: the loaded trust, who asks, who
// signs.
type Minting struct {
	Trust       *policy.Loaded
	Requester   string // the token's name
	RequesterID string // the token's id
	MintedBy    string // the minter's name
	RequestID   string
	Now         time.Time
	Sign        Signer
}

// Path is the file path for a secret: the policy's path template filled in (section 5.3).
func Path(p *policy.Policy, host, service, name string) string {
	return strings.NewReplacer("{host}", host, "{service}", service, "{name}", name).Replace(p.PathTemplate)
}

// Plan returns the files a request would produce, without generating anything: the dry run
// (F9) and the first step of Mint.
func Plan(p *policy.Policy, req *Request) []File {
	out := make([]File, 0, len(req.Secrets))
	for _, s := range req.Secrets {
		path := Path(p, req.Host, req.Service, s.Name)
		out = append(out, File{Name: s.Name, Rotation: s.Rotation, Path: path, ReceiptPath: path + ".mint"})
	}
	return out
}

// Mint makes every secret of req: generate, render, encrypt, parse the output back with the
// verifier's own parser, hash, emit the receipt manifest, sign. All or nothing: any failure
// returns an error and no file. An error never holds a value (invariant 3).
func Mint(ctx context.Context, m Minting, req *Request) ([]File, error) {
	if err := Check(m.Trust, req); err != nil {
		return nil, err
	}
	files := Plan(m.Trust.Policy, req)
	for i, s := range req.Secrets {
		f := &files[i]
		if err := mintOne(ctx, m, req, s, f); err != nil {
			return nil, fmt.Errorf("secrets[%d]: %w", i, err)
		}
	}
	return files, nil
}

// encrypt is Encrypt; tests replace it to prove the self-check below refuses a wrong file.
var encrypt = Encrypt

func mintOne(ctx context.Context, m Minting, req *Request, s Secret, f *File) error {
	rs, err := Recipients(m.Trust, req.Host, f.Path)
	if err != nil {
		return fmt.Errorf("recipients: %w", err)
	}
	value, err := Generate(s)
	if err != nil {
		return errors.New("generating the value failed")
	}
	data, err := encrypt(s.Name, value, rs)
	value = ""
	if err != nil {
		return err
	}
	// The minter never signs a file its own verifier would refuse (F65, research R1).
	parsed, err := sopsfile.Parse(f.Path, data)
	if err != nil {
		var pe *sopsfile.Error
		if errors.As(err, &pe) {
			return fmt.Errorf("the encrypted file does not parse: line %d", pe.Line)
		}
		return errors.New("the encrypted file does not parse")
	}
	want := slices.Clone(rs)
	sort.Strings(want)
	if !slices.Equal(parsed.Variables, []string{s.Name}) || !slices.Equal(parsed.RecipientSet, want) {
		return errors.New("the encrypted file does not hold exactly the secret and its recipients")
	}
	manifest := receipt.Emit(receipt.Fields{
		ContentSHA256: parsed.ContentHash, Name: s.Name, Service: req.Service, MintedFor: req.Host,
		Rotation: s.Rotation, Requester: m.Requester, RequesterID: m.RequesterID, MintedBy: m.MintedBy,
		RequestID: m.RequestID, MintedAt: m.Now.UTC().Truncate(time.Second), Comment: s.Comment,
	})
	sig, err := m.Sign(ctx, manifest)
	if err != nil {
		return fmt.Errorf("signing the receipt: %w", err)
	}
	rc := append(append(manifest, '\n'), sig...)
	if _, err := receipt.Parse(rc); err != nil {
		// Fixed text: the parser's message may quote a field, such as the requester's comment
		// (T055: errors name the step, never request input).
		return errors.New("the receipt does not parse")
	}
	f.File, f.Receipt, f.ContentSHA256 = data, rc, parsed.ContentHash
	return nil
}
