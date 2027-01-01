// Package serve is mintmark serve, the minter (product spec sections 4 to 6; contracts
// mintmark-config.md and mint-api.md of docs/history/specs/003-serve-mint-tokens). It holds no decryption key
// and decrypts nothing (invariant 1); it signs through ssh-keygen and never opens its signing
// key (invariant 2).
package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/sign"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// Defaults of the serve command (contract mintmark-config.md).
const (
	DefaultConfig  = "/config/mintmark.yaml"
	DefaultPolicy  = "/config/policy.yaml"
	DefaultDataDir = "/data"
)

// auditFile is SOPS's own audit configuration, out of scope (section 10): its presence is fatal.
const auditFile = "/etc/sops/audit.yaml"

// ReceiptNamespace is the namespace the minter signs receipts in.
const ReceiptNamespace = "mintmark/v1"

// probeNamespace signs startup's probe message. No verifier trusts it, so the probe's signature
// is good for nothing else.
const probeNamespace = "mintmark-startup-probe@mintmark"

// keygenTimeout bounds each ssh-keygen run at startup.
const keygenTimeout = 30 * time.Second

// Options are serve's flags.
type Options struct {
	Config     string // mintmark.yaml
	Policy     string // the signed policy; its signature is Policy+".sig"
	SopsConfig string // .sops.yaml; empty: the policy's sops_config_file
	DataDir    string
}

// Exit codes (contract mintmark-config.md).
const (
	ExitOK    = 0
	ExitFatal = 1
)

// fatal is a startup problem that stops the process (6.3).
type fatal struct{ msg string }

func (f *fatal) Error() string { return f.msg }

func fatalf(format string, a ...any) error { return &fatal{fmt.Sprintf(format, a...)} }

// SigningKey is the minter's signing key: the path ssh-keygen signs with, and its public half,
// the only half Mintmark reads (data-model.md Signing key).
type SigningKey struct {
	Path      string
	Public    ssh.PublicKey
	Generated bool
}

// Line is the public key as an authorized_keys line, without a comment.
func (k *SigningKey) Line() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public)))
}

// Fingerprint is the key's SHA256 fingerprint, as ssh-keygen -l prints it.
func (k *SigningKey) Fingerprint() string { return sshsig.Fingerprint(k.Public) }

// AllowedSigners is the allowed_signers line that trusts this key for receipts signed as name.
func (k *SigningKey) AllowedSigners(name string) string {
	return name + ` namespaces="` + ReceiptNamespace + `" ` + k.Line()
}

// Run starts the minter and serves until ctx ends: startup steps 1 to 7 of the contract, then
// HTTP. A fatal startup problem is written to stderr and returns ExitFatal; stopping returns
// ExitOK once in-flight requests finish.
//
// SIGHUP makes the minter check its files at once (F30, reload.go) rather than end the process,
// Go's default; it is taken before startup so a SIGHUP during startup only queues a check.
func Run(ctx context.Context, o Options, stdout, stderr io.Writer) int {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	s, l, err := start(ctx, o, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "mintmark serve: %v\n", err)
		return ExitFatal
	}
	return s.serve(ctx, l, hup)
}

// start runs startup steps 1 to 8 and returns the server and its listener.
func start(ctx context.Context, o Options, stdout io.Writer) (*Server, net.Listener, error) {
	// 1. Process protections (N8).
	if err := harden(); err != nil {
		return nil, nil, err
	}
	// 2. SOPS's audit feature is out of scope.
	if _, err := os.Lstat(auditFile); err == nil {
		return nil, nil, fatalf("%s exists: SOPS's audit feature is not supported; remove it from the minter's filesystem", auditFile)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fatalf("cannot check for %s: %v", auditFile, err)
	}
	// 3. Configuration. Its hash is what the reload loop compares against (reload.go).
	cfgData, err := readConfigData(o.Config)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := parseConfig(o.Config, cfgData)
	if err != nil {
		return nil, nil, err
	}
	log := NewLogger(stdout, cfg.LogLevel)
	// 4. Data directory: writable by the minter, by no one else, and used by this minter alone.
	if err := probeDataDir(o.DataDir); err != nil {
		return nil, nil, err
	}
	lock, err := lockDataDir(o.DataDir)
	if err != nil {
		return nil, nil, err
	}
	// 5. Signing key.
	key, err := loadSigningKey(ctx, cfg, o.DataDir, log)
	if err != nil {
		return nil, nil, err
	}
	// 5a. The TLS pair, when tls is set (N22).
	pair, err := loadTLS(cfg, time.Now())
	if err != nil {
		return nil, nil, err
	}
	// 6. Listen.
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, nil, fatalf("cannot listen on %s: %v", cfg.Listen, err)
	}
	log.SetRecordDir(o.DataDir)
	s := newServer(log)
	s.key, s.opts, s.lock = key, o, lock
	s.tokens, s.usage = tokens.NewCache(o.DataDir), newUsageRecorder(o.DataDir, log)
	s.cfg.Store(cfg)
	s.rl.cfgSeen = contentHash(cfgData)
	if pair != nil {
		s.pair.Store(pair)
		s.log.Info("tls_loaded", tlsFields(pair)...)
		s.warnTLSExpiry(true)
	}
	// 7. Trust. Not being ready is logged and leaves the process up; the reload loop tries again.
	s.loadTrust()
	// 8. The token store: unreadable is logged now, and checked again on every request.
	_, err = s.tokens.Get()
	s.noteStore(err)
	// The reload loop's first views: admin changes before now are not echoed, and an
	// oversized audit file is reported at once.
	s.rl.admin, _ = s.readAdmin()
	s.checkAuditSize()
	return s, l, nil
}

// readConfig reads and parses mintmark.yaml.
func readConfig(path string) (*config.Config, error) {
	data, err := readConfigData(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(path, data)
}

// readConfigData reads mintmark.yaml's bytes, at most one byte past the size limit, so the
// reload loop can hash exactly what it then parses.
func readConfigData(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fatalf("cannot read the configuration: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, config.MaxSize+1))
	if err != nil {
		return nil, fatalf("cannot read the configuration %s: %v", path, err)
	}
	return data, nil
}

// parseConfig parses mintmark.yaml's bytes as startup and every reload do.
func parseConfig(path string, data []byte) (*config.Config, error) {
	if len(data) > config.MaxSize {
		return nil, fatalf("%s: larger than 64 KiB", path)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return nil, fatalf("%s: %v", path, err)
	}
	return cfg, nil
}

// probeDataDir checks the data directory is a writable directory by creating and removing a
// file in it.
func probeDataDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fatalf("the data directory: %v", err)
	}
	if !fi.IsDir() {
		return fatalf("the data directory %s is not a directory", dir)
	}
	// The operator keys in it are the minter's root of trust (invariant 7): no one but the minter
	// may change them.
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fatalf("the data directory %s is writable by group or others (mode %04o): chmod go-w %s", dir, perm, dir)
	}
	ops := filepath.Join(dir, operatorSignersFile)
	if ofi, err := os.Lstat(ops); err == nil {
		if !ofi.Mode().IsRegular() {
			return fatalf("%s is not a regular file", ops)
		}
		if perm := ofi.Mode().Perm(); perm&0o022 != 0 {
			return fatalf("%s is writable by group or others (mode %04o): chmod 600 %s", ops, perm, ops)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fatalf("%s: %v", ops, err)
	}
	f, err := os.CreateTemp(dir, ".write-probe-*")
	if err != nil {
		return fatalf("the data directory %s is not writable: %v", dir, err)
	}
	name := f.Name()
	f.Close()
	if err := os.Remove(name); err != nil {
		return fatalf("the data directory %s: cannot remove %s: %v", dir, name, err)
	}
	return nil
}

// lockFile is held, locked, for as long as a minter runs on a data directory.
const lockFile = "serve.lock"

// lockDataDir takes an exclusive lock on the data directory for the life of the process, so two
// minters never race on generating the key or on the serial record. The returned file holds
// the lock; the kernel releases it when the process ends.
func lockDataDir(dir string) (*os.File, error) {
	p := filepath.Join(dir, lockFile)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fatalf("cannot open %s: %v", p, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fatalf("another minter is using the data directory %s: run one minter per data directory", dir)
		}
		return nil, fatalf("cannot lock %s: %v", p, err)
	}
	return f, nil
}

// loadSigningKey is startup step 5: the supplied key, or the generated one in the data
// directory, made on first start. Its mode is checked with stat and its .pub read; the private
// key is never opened (invariant 2). It then signs a probe message and verifies it against the
// .pub, so a key ssh-keygen cannot use unattended, or a .pub that is not its own, is fatal now
// rather than at the first mint.
func loadSigningKey(ctx context.Context, cfg *config.Config, dataDir string, log *Logger) (*SigningKey, error) {
	k := &SigningKey{Path: cfg.SigningKeyFile}
	if k.Path == "" {
		k.Path = filepath.Join(dataDir, "signing_key")
		_, keyErr := os.Lstat(k.Path)
		_, pubErr := os.Lstat(k.Path + ".pub")
		switch {
		case errors.Is(keyErr, fs.ErrNotExist) && errors.Is(pubErr, fs.ErrNotExist):
			if err := sshsig.CheckSupported("ssh-" + cfg.SigningKeyType); err != nil {
				return nil, fatalf("cannot generate the signing key: %v; or set signing_key_type: %s in mintmark.yaml for a key that is not post-quantum", err, config.KeyTypeEd25519)
			}
			gctx, cancel := context.WithTimeout(ctx, keygenTimeout)
			err := sign.GenerateKey(gctx, k.Path, cfg.SigningKeyType, cfg.Name)
			cancel()
			if err != nil && cfg.SigningKeyType == config.KeyTypeHybrid {
				return nil, fatalf("%v\nA %s key needs OpenSSH 10.6 or later, which the minter's image has. Elsewhere, install it, or set signing_key_type: %s in mintmark.yaml for a key that is not post-quantum",
					err, config.KeyTypeHybrid, config.KeyTypeEd25519)
			}
			if err != nil {
				return nil, fatalf("%v", err)
			}
			k.Generated = true
		case errors.Is(keyErr, fs.ErrNotExist):
			return nil, fatalf("%s.pub exists without %s: remove the .pub so a new key is generated, or restore the key", k.Path, k.Path)
		case errors.Is(pubErr, fs.ErrNotExist):
			return nil, fatalf("%s exists without %s.pub, perhaps from an interrupted first start: remove %s so a new key is generated, or restore its .pub", k.Path, k.Path, k.Path)
		case keyErr != nil:
			return nil, fatalf("the signing key: %v", keyErr)
		}
	}
	fi, err := os.Stat(k.Path)
	if err != nil {
		return nil, fatalf("the signing key: %v", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fatalf("the signing key %s is not a regular file", k.Path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fatalf("the signing key %s is readable by group or others (mode %04o): chmod 600 it", k.Path, perm)
	}
	pub, err := readPublicKey(k.Path + ".pub")
	if err != nil {
		return nil, fatalf("%v", err)
	}
	k.Public = pub
	if err := probe(ctx, k); err != nil {
		return nil, err
	}
	if k.Generated {
		log.Info("signing_key_generated", F("name", cfg.Name), F("public_key", k.Line()), F("fingerprint", k.Fingerprint()),
			F("allowed_signers", k.AllowedSigners(cfg.Name)))
	}
	return k, nil
}

// readPublicKey reads exactly one public key, of a type receipts may be signed with, from an authorized_keys-format file.
func readPublicKey(path string) (ssh.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the signing key's public key: %v", err)
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
	if errors.Is(err, errors.ErrUnsupported) {
		return nil, fmt.Errorf("%s: %w", path, sshsig.CheckSupported(ssh.KeyAlgoMLDSA44Ed25519))
	}
	if err != nil {
		return nil, fmt.Errorf("%s is not an SSH public key: %v", path, err)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%s holds more than one key", path)
	}
	if !slices.Contains(sshsig.ReceiptKeyTypes, pub.Type()) {
		return nil, fmt.Errorf("%s is a %s key: the signing key must be %s", path, pub.Type(), strings.Join(sshsig.ReceiptKeyTypes, " or "))
	}
	return pub, nil
}

// probe signs a fixed message with the key through ssh-keygen and verifies it against the .pub.
func probe(ctx context.Context, k *SigningKey) error {
	msg := []byte("mintmark startup probe\n")
	pctx, cancel := context.WithTimeout(ctx, keygenTimeout)
	defer cancel()
	armored, err := sign.SignAs(pctx, k.Path, probeNamespace, msg)
	if err != nil {
		return fatalf("the signing key cannot sign unattended (%v): it must be a key with no passphrase, with its own public key in %s.pub, of a type this ssh-keygen knows (%s needs OpenSSH 10.6 or later)", err, k.Path, ssh.KeyAlgoMLDSA44Ed25519)
	}
	signers, err := sshsig.ParseAllowedSigners([]byte(`probe namespaces="` + probeNamespace + `" ` + k.Line() + "\n"))
	if err != nil {
		return fatalf("the signing key's public key: %v", err)
	}
	blob, err := sshsig.Unarmor(armored)
	if err == nil {
		var sig *sshsig.Signature
		if sig, err = sshsig.ParseSignature(blob); err == nil {
			_, err = sshsig.Verify(msg, sig, probeNamespace, "probe", time.Now(), signers)
		}
	}
	if err != nil {
		return fatalf("%s.pub is not the public key of %s: a probe signature does not verify (%v)", k.Path, k.Path, err)
	}
	return nil
}

// ErrNoSigningKey is ShowSigningKey's answer before a key exists.
var ErrNoSigningKey = errors.New("no signing key yet: start mintmark serve once")

// ShowSigningKey reads the configuration and the signing key's public half, for mintmark
// signing-key show. It generates nothing and never opens the private key (F33).
func ShowSigningKey(configPath, dataDir string) (*config.Config, *SigningKey, error) {
	cfg, err := readConfig(configPath)
	if err != nil {
		return nil, nil, err
	}
	k := &SigningKey{Path: cfg.SigningKeyFile}
	if k.Path == "" {
		k.Path = filepath.Join(dataDir, "signing_key")
		if _, err := os.Lstat(k.Path + ".pub"); errors.Is(err, fs.ErrNotExist) {
			return nil, nil, ErrNoSigningKey
		}
	}
	if k.Public, err = readPublicKey(k.Path + ".pub"); err != nil {
		return nil, nil, err
	}
	return cfg, k, nil
}
