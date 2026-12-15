package client

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/verify"
)

// Checkout is what the response checks need from the checkout the files go into.
type Checkout struct {
	Root string // the top of the Git checkout, absolute with symlinks resolved
	// Policy is the checkout's own policy, when it has one: each path must then be the one its
	// template gives (defence in depth; CI's check 4 also catches a misplaced file).
	Policy         *policy.Policy
	SopsYAML       []byte // its .sops.yaml
	AllowedSigners []byte // an allowed_signers file; nil: receipt signatures are not checked
}

// CheckMint checks a mint response against the request and the checkout before anything is
// written (F51, research R4): the files are exactly the ones asked for, each path is a clean
// relative path inside the checkout, even through symlinked folders, every receipt says what
// was asked, and each file and receipt passes verify's single-file checks. The first failure is
// a *BadResponse.
func CheckMint(co Checkout, req *MintRequest, resp *MintResponse) error {
	if len(resp.Files) != len(req.Secrets) {
		return badResponse("response", "", "the minter answered with %d files for %d secrets", len(resp.Files), len(req.Secrets))
	}
	asked := map[string]SecretRequest{}
	for _, s := range req.Secrets {
		asked[s.Name] = s
	}
	seen := map[string]bool{}
	paths := map[string]bool{}
	files := map[string][]byte{}
	for i, f := range resp.Files {
		s, ok := asked[f.Name]
		switch {
		case !ok || seen[f.Name]:
			return badResponse("response", "", "file %d of the answer is for a secret that was not asked for, or twice", i+1)
		case f.Rotation != s.Rotation:
			return badResponse("response", clean(f.Path, 200), "the answer says rotation %q for %s, the request %q", clean(f.Rotation, 16), f.Name, s.Rotation)
		}
		seen[f.Name] = true
		if err := CheckTarget(co.Root, f.Path); err != nil {
			return err
		}
		switch {
		case !strings.HasSuffix(f.Path, ".env.sops"):
			return badResponse("path", clean(f.Path, 200), "a minted file's path must end in .env.sops")
		case f.ReceiptPath != f.Path+".mint":
			return badResponse("path", clean(f.Path, 200), "its receipt_path is not the file's path with .mint added")
		case paths[f.Path]:
			return badResponse("path", f.Path, "the answer names this path twice")
		case co.Policy != nil && f.Path != mint.Path(co.Policy, req.Host, req.Service, f.Name):
			return badResponse("path", f.Path, "is not where this checkout's policy puts %s (%s): the minter's policy differs\nfrom this checkout's", f.Name, mint.Path(co.Policy, req.Host, req.Service, f.Name))
		}
		paths[f.Path] = true
		if req.DryRun {
			if f.File != "" || f.Receipt != "" {
				return badResponse("response", f.Path, "a dry run's answer holds a file")
			}
			continue
		}
		if len(f.File) == 0 || len(f.File) > sopsfile.MaxFileSize || len(f.Receipt) == 0 || len(f.Receipt) > receipt.MaxSize {
			return badResponse("response", f.Path, "the answer's file or receipt is empty or too large")
		}
		rc, err := receipt.Parse([]byte(f.Receipt))
		if err != nil {
			return badResponse("receipt", f.ReceiptPath, "is not a valid %s receipt: %v", receipt.Version, err)
		}
		// The receipt must be from this answer and fresh: an older genuine file and receipt for
		// the same secret, replayed from Git history by something between client and minter,
		// carries another request id and an old minted_at (phase 3 review M1).
		if rc.RequestID != resp.RequestID {
			return badResponse("receipt", f.ReceiptPath, "its request_id is not this answer's: it is not from this mint")
		}
		if d := now().Sub(rc.MintedAt); d > MaxSkew || d < -MaxSkew {
			return badResponse("receipt", f.ReceiptPath, "its minted_at is %s, more than %s from this machine's clock: it is not from this\nmint, or a clock is wrong", rc.MintedAt.Format(receipt.TimeLayout), MaxSkew)
		}
		for _, d := range []struct{ what, got, want string }{
			{"name", rc.Name, s.Name}, {"service", rc.Service, req.Service}, {"minted_for", rc.MintedFor, req.Host},
			{"rotation", rc.Rotation, s.Rotation}, {"comment", rc.Comment, s.Comment},
		} {
			if d.got != d.want {
				return badResponse("receipt", f.ReceiptPath, "its %s is not the one asked for", d.what)
			}
		}
		files[f.Path], files[f.ReceiptPath] = []byte(f.File), []byte(f.Receipt)
	}
	if req.DryRun {
		return nil
	}
	if fl := verify.CheckFiles(verify.FilesOptions{Files: files, SopsYAML: co.SopsYAML, AllowedSigners: co.AllowedSigners}); fl != nil {
		msg := fl.Message
		if fl.Hint != "" {
			msg += "\nhint: " + fl.Hint
		}
		return &BadResponse{Check: fl.Check, Path: fl.Path, Msg: msg}
	}
	return nil
}

// MaxSkew is how far a receipt's minted_at may be from the local clock.
const MaxSkew = 15 * time.Minute

// now is the local clock; tests replace it.
var now = time.Now

// CheckTarget checks that rel is a clean relative path that stays inside root: no absolute
// path, no "." or ".." segment, no backslash or control character, and no symlinked folder on
// the way that leads out of root. An existing file at rel must be a regular file.
func CheckTarget(root, rel string) error {
	shown := clean(rel, 200)
	if rel == "" || len(rel) > 1024 || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") || !printable(rel) {
		return badResponse("path", shown, "is not a relative path inside the checkout")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, " \t") {
			return badResponse("path", shown, "is not a clean relative path inside the checkout")
		}
		if l := strings.ToLower(seg); l == ".git" || l == ".mintmark" {
			return badResponse("path", shown, "is inside %s, where no secret file belongs", seg)
		}
	}
	for i := 0; i < len(rel); i++ {
		if rel[i] > '~' {
			return badResponse("path", shown, "has a character that is not ASCII, which the secrets index cannot list")
		}
	}
	// Resolve the part of the path that exists: a symlinked folder must not lead outside.
	dir := path.Dir(rel)
	cur := root
	for _, seg := range strings.Split(dir, "/") {
		if seg == "." {
			break
		}
		next := filepath.Join(cur, seg)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return badResponse("path", shown, "cannot be checked: %v", err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(next)
			if err != nil || !inside(root, resolved) {
				return badResponse("path", shown, "goes through a symbolic link that leads outside the checkout")
			}
			next = resolved
		} else if !fi.IsDir() {
			return badResponse("path", shown, "goes through %s, which is not a folder", seg)
		}
		cur = next
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	for _, p := range []string{full, full + ".mint"} {
		if fi, err := os.Lstat(p); err == nil && !fi.Mode().IsRegular() {
			return badResponse("path", shown, "an existing file there is not a regular file")
		}
	}
	return nil
}

func inside(root, p string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}
