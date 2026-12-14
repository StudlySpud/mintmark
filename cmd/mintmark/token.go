package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/StudlySpud/mintmark/internal/serve"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

func init() {
	subcommands["token"] = runToken
}

const tokenUsage = `usage: mintmark token create --name <name> --hosts <h1,h2,...> [--expires <n>d|<n>h | --no-expiry]
                           [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]
       mintmark token list [--json] [--data-dir <dir>]
       mintmark token revoke [--data-dir <dir>] <id>
       mintmark token revoke --all [--yes] [--data-dir <dir>]

Manages the minter's API tokens in its data directory (product spec 4.4). Runbooks:
docs/operator-guide.md, "Issuing a token" and "Revoking a token".`

const tokenCreateUsage = `usage: mintmark token create --name <name> --hosts <h1,h2,...> [--expires <n>d|<n>h | --no-expiry]
                           [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]

Creates a token that may mint for the named hosts, each of which must be in the validly signed
policy, loaded as mintmark serve loads it (F22). --name is unique for ever (F19). --expires is
1h to 3650d, default 365d (F23). The token is printed once and only its hash is kept (F21):
when standard output is not a terminal, it gets the token alone and the rest goes to standard
error. --config, --policy, --sops-config and --data-dir default as for mintmark serve. Runbook:
docs/operator-guide.md, "Issuing a token".`

const tokenListUsage = `usage: mintmark token list [--json] [--data-dir <dir>]

Lists every token ever created, oldest first: id, name, hosts, created, expires, last used and
status (active, expired or revoked). Never a token or its hash (F26). Runbook:
docs/operator-guide.md, "Issuing a token".`

const tokenRevokeUsage = `usage: mintmark token revoke [--data-dir <dir>] <id>
       mintmark token revoke --all [--yes] [--data-dir <dir>]

Revokes one token, or with --all every active token, the emergency stop (F24). A running minter
refuses a revoked token from its next request. --all asks first unless --yes is given. Runbook:
docs/operator-guide.md, "Revoking a token".`

// Bounds of --expires (F23).
const (
	minExpiry     = time.Hour
	maxExpiry     = 3650 * 24 * time.Hour
	defaultExpiry = 365 * 24 * time.Hour
)

var expiresForm = regexp.MustCompile(`^([1-9][0-9]{0,6})([dh])$`)

func runToken(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, "mintmark token", tokenUsage, "name a subcommand: create, list or revoke")
	}
	switch args[0] {
	case "-h", "--help":
		fmt.Fprintln(stdout, tokenUsage)
		return exitCannotRun
	case "create":
		return runTokenCreate(args[1:], stdout, stderr)
	case "list":
		return runTokenList(args[1:], stdout, stderr)
	case "revoke":
		return runTokenRevoke(args[1:], stdout, stderr)
	}
	return usageError(stderr, "mintmark token", tokenUsage, "unknown subcommand; use create, list or revoke")
}

// parseExpiry reads --expires: <n>d or <n>h, 1 hour to 3,650 days.
func parseExpiry(s string) (time.Duration, bool) {
	m := expiresForm.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	d := time.Duration(n) * time.Hour
	if m[2] == "d" {
		d *= 24
	}
	return d, d >= minExpiry && d <= maxExpiry
}

// geteuid is the effective user id, a variable so a test can run the commands as another user.
var geteuid = os.Geteuid

// checkOwner refuses a token command that writes as a user other than the data directory's
// owner, the minter's user: the files it wrote would be that user's, mode 0600, and the minter
// could no longer read them (Phase 5 review L3).
func checkOwner(dataDir string, euid int) error {
	fi, err := os.Stat(dataDir)
	if err != nil {
		return fmt.Errorf("the data directory: %v", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) == euid {
		return nil
	}
	return fmt.Errorf("you are running as uid %d, but the data directory %s belongs to uid %d, the minter's user; "+
		"files written now would be unreadable to the minter. Run as that user (docker exec without -u)", euid, dataDir, st.Uid)
}

// errNameTaken is a --name already used by any token, active or not.
type errNameTaken struct{ id string }

func (e errNameTaken) Error() string {
	return fmt.Sprintf("the name is already used by %s; a name is never reused, even after revocation or expiry (F19): choose another", e.id)
}

func runTokenCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark token create", flag.ContinueOnError)
	var name, hosts, expires, cfg, pol, sops, data onceString
	var noExpiry onceBool
	fs.Var(&name, "name", "the token's name")
	fs.Var(&hosts, "hosts", "comma-separated hosts it may mint for")
	fs.Var(&expires, "expires", "lifetime, <n>d or <n>h")
	fs.Var(&noExpiry, "no-expiry", "never expires")
	fs.Var(&cfg, "config", "mintmark.yaml")
	fs.Var(&pol, "policy", "the signed policy")
	fs.Var(&sops, "sops-config", ".sops.yaml")
	fs.Var(&data, "data-dir", "the data directory")
	rest, code, ok := parseFlags(fs, args, tokenCreateUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), tokenCreateUsage, "create takes no arguments")
	}
	if !tokens.NameGrammar.MatchString(name.value) {
		return usageError(stderr, fs.Name(), tokenCreateUsage, "--name must match %s", tokens.NameGrammar)
	}
	if !hosts.set {
		return usageError(stderr, fs.Name(), tokenCreateUsage, "--hosts is required")
	}
	hostList := strings.Split(hosts.value, ",")
	if err := tokens.CheckHosts(hostList); err != nil {
		return usageError(stderr, fs.Name(), tokenCreateUsage, "--hosts: %v", err)
	}
	life := defaultExpiry
	switch {
	case expires.set && noExpiry.set:
		return usageError(stderr, fs.Name(), tokenCreateUsage, "give --expires or --no-expiry, not both")
	case expires.set:
		d, ok := parseExpiry(expires.value)
		if !ok {
			return usageError(stderr, fs.Name(), tokenCreateUsage, "--expires must be <n>d or <n>h, from 1h to 3650d")
		}
		life = d
	}
	dataDir := orDefault(data, serve.DefaultDataDir)
	if err := checkOwner(dataDir, geteuid()); err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was created.\n", fs.Name(), err)
		return exitFailed
	}
	o := serve.Options{Config: orDefault(cfg, configDefault()), Policy: orDefault(pol, serve.DefaultPolicy),
		SopsConfig: sops.value, DataDir: dataDir}
	loaded, reasons, err := serve.LoadForTokens(o)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitCannotRun
	}
	if loaded == nil {
		fmt.Fprintf(stderr, "%s: no validly signed policy, so the hosts cannot be checked (F22). Nothing was created.\n", fs.Name())
		for _, r := range reasons {
			fmt.Fprintf(stderr, "  %s\n", r)
		}
		return exitFailed
	}
	defer loaded.Close()
	for _, h := range hostList {
		if loaded.Policy.Host(h) == nil {
			fmt.Fprintf(stderr, "%s: host %s is not in the signed policy; sign the policy change first. Nothing was created.\n", fs.Name(), h)
			return exitFailed
		}
	}
	var t tokens.Token
	var secret string
	err = tokens.Update(dataDir, func(s *tokens.Store) error {
		if old := s.ByName(name.value); old != nil {
			return errNameTaken{old.ID}
		}
		for {
			id, tok, hash, err := tokens.New()
			if err != nil {
				return err
			}
			if s.ByID(id) != nil {
				continue
			}
			now := tokens.Time(time.Now())
			t = tokens.Token{ID: id, Name: name.value, SHA256: hash, Hosts: hostList, Created: now}
			if !noExpiry.value {
				exp := now.Add(life)
				t.Expires = &exp
			}
			secret = tok
			s.Tokens = append(s.Tokens, t)
			return nil
		}
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was created.\n", fs.Name(), err)
		return exitFailed
	}
	rest2 := stdout
	if !isTerminal(stdout) {
		fmt.Fprintln(stdout, secret)
		rest2 = stderr
	} else {
		fmt.Fprintf(stdout, "token: %s\n", secret)
	}
	fmt.Fprintf(rest2, "id: %s\nname: %s\nhosts: %s\nexpires: %s\nThis token is shown once. Store it now.\n",
		t.ID, t.Name, strings.Join(t.Hosts, ", "), expiryText(t.Expires))
	return exitOK
}

func expiryText(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

// isTerminal reports whether w is a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// listed is one token as token list shows it: never the token or its hash.
type listed struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Hosts    []string `json:"hosts"`
	Created  string   `json:"created"`
	Expires  *string  `json:"expires"`
	LastUsed *string  `json:"last_used"`
	Status   string   `json:"status"`
}

func runTokenList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark token list", flag.ContinueOnError)
	var data onceString
	var asJSON onceBool
	fs.Var(&asJSON, "json", "print JSON")
	fs.Var(&data, "data-dir", "the data directory")
	rest, code, ok := parseFlags(fs, args, tokenListUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), tokenListUsage, "list takes no arguments")
	}
	dataDir := orDefault(data, serve.DefaultDataDir)
	s, err := tokens.Read(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitFailed
	}
	usage, err := tokens.ReadUsage(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: last-used times are not shown: %v\n", fs.Name(), err)
		usage = nil
	}
	now := time.Now()
	out := make([]listed, 0, len(s.Tokens))
	for _, t := range s.Tokens {
		l := listed{ID: t.ID, Name: t.Name, Hosts: t.Hosts, Created: t.Created.UTC().Format(time.RFC3339), Status: t.Status(now)}
		if t.Expires != nil {
			e := t.Expires.UTC().Format(time.RFC3339)
			l.Expires = &e
		}
		if u, ok := usage[t.ID]; ok {
			v := u.UTC().Format(time.RFC3339)
			l.LastUsed = &v
		}
		out = append(out, l)
	}
	if asJSON.value {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintf(stdout, "%s\n", b)
		return exitOK
	}
	if len(out) == 0 {
		fmt.Fprintln(stdout, "no tokens")
		return exitOK
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tHOSTS\tCREATED\tEXPIRES\tLAST USED\tSTATUS")
	orNever := func(p *string) string {
		if p == nil {
			if usage == nil {
				return "unknown"
			}
			return "never"
		}
		return *p
	}
	for _, l := range out {
		exp := "never"
		if l.Expires != nil {
			exp = *l.Expires
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", l.ID, l.Name, strings.Join(l.Hosts, ","), l.Created, exp, orNever(l.LastUsed), l.Status)
	}
	_ = tw.Flush()
	return exitOK
}

func runTokenRevoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark token revoke", flag.ContinueOnError)
	var data onceString
	var all, yes onceBool
	fs.Var(&all, "all", "revoke every active token")
	fs.Var(&yes, "yes", "do not ask for confirmation")
	fs.Var(&data, "data-dir", "the data directory")
	rest, code, ok := parseFlags(fs, args, tokenRevokeUsage, stdout, stderr)
	if !ok {
		return code
	}
	dataDir := orDefault(data, serve.DefaultDataDir)
	if err := checkOwner(dataDir, geteuid()); err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", fs.Name(), err)
		return exitFailed
	}
	switch {
	case all.value && len(rest) != 0:
		return usageError(stderr, fs.Name(), tokenRevokeUsage, "give a token id or --all, not both")
	case all.value:
		return revokeAll(fs.Name(), dataDir, yes.value, stdout, stderr)
	case yes.set:
		return usageError(stderr, fs.Name(), tokenRevokeUsage, "--yes goes with --all only")
	case len(rest) != 1:
		return usageError(stderr, fs.Name(), tokenRevokeUsage, "name exactly one token id, or give --all")
	case !tokens.ValidID(rest[0]):
		return usageError(stderr, fs.Name(), tokenRevokeUsage, "a token id is tok_ and 6 letters or digits, as token list shows")
	}
	id := rest[0]
	err := tokens.Update(dataDir, func(s *tokens.Store) error {
		t := s.ByID(id)
		switch {
		case t == nil:
			return fmt.Errorf("no token %s", id)
		case t.Revoked != nil:
			return fmt.Errorf("%s is already revoked", id)
		}
		now := tokens.Time(time.Now())
		t.Revoked = &now
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", fs.Name(), err)
		return exitFailed
	}
	fmt.Fprintf(stdout, "revoked %s; a running minter refuses it from its next request\n", id)
	return exitOK
}

// errDeclined is a revoke --all the operator did not confirm.
var errDeclined = errors.New("not confirmed")

// revokeAll is the emergency stop (F24): every active token, revoked at once.
func revokeAll(name, dataDir string, yes bool, stdout, stderr io.Writer) int {
	s, err := tokens.Read(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return exitFailed
	}
	now := time.Now()
	var active []tokens.Token
	for _, t := range s.Tokens {
		if t.Status(now) == tokens.Active {
			active = append(active, t)
		}
	}
	if len(active) == 0 {
		fmt.Fprintln(stdout, "no active tokens; nothing to revoke")
		return exitOK
	}
	fmt.Fprintf(stderr, "active tokens:\n")
	for _, t := range active {
		fmt.Fprintf(stderr, "  %s  %s  %s\n", t.ID, t.Name, strings.Join(t.Hosts, ","))
	}
	if !yes {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprintf(stderr, "%s: no terminal to confirm on: give --yes. Nothing was changed.\n", name)
			return exitCannotRun
		}
		fmt.Fprintf(stderr, "revoke all %d tokens? [y/N] ", len(active))
		answer := strings.ToLower(strings.TrimSpace(readAnswer(os.Stdin)))
		if answer != "y" && answer != "yes" {
			fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", name, errDeclined)
			return exitFailed
		}
	}
	var revoked []string
	err = tokens.Update(dataDir, func(s *tokens.Store) error {
		at := tokens.Time(time.Now())
		for i := range s.Tokens {
			if s.Tokens[i].Status(at) == tokens.Active {
				s.Tokens[i].Revoked = &at
				revoked = append(revoked, s.Tokens[i].ID)
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", name, err)
		return exitFailed
	}
	fmt.Fprintf(stdout, "revoked %d tokens: %s; a running minter refuses them from its next request\n", len(revoked), strings.Join(revoked, ", "))
	return exitOK
}

// readAnswer reads one line, at most 256 bytes.
func readAnswer(r io.Reader) string {
	var b strings.Builder
	one := make([]byte, 1)
	for b.Len() < 256 {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			b.WriteByte(one[0])
		}
		if err != nil {
			break
		}
	}
	return b.String()
}
