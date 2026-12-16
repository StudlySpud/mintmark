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

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/serve"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

func init() {
	subcommands["token"] = runToken
}

const tokenUsage = `usage: mintmark token create --name <name> --hosts <h1,h2,...> [--expires <n>d|<n>h | --no-expiry]
                           [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]
       mintmark token list [--json] [--data-dir <dir>]
       mintmark token rotate [--expires <n>d|<n>h | --no-expiry] [--config <file>] [--policy <file>]
                           [--sops-config <file>] [--data-dir <dir>] <name>
       mintmark token revoke [--data-dir <dir>] <id>
       mintmark token revoke --all [--yes] [--data-dir <dir>]

Manages the minter's API tokens in its data directory (product spec 4.4). Runbooks:
docs/operator-guide.md, "Issuing a token", "Rotating a token" and "Revoking a token".`

const tokenRotateUsage = `usage: mintmark token rotate [--expires <n>d|<n>h | --no-expiry] [--config <file>] [--policy <file>]
                           [--sops-config <file>] [--data-dir <dir>] <name>

Replaces the token holding <name> in one step: a new token with the same name and hosts, each
still in the validly signed policy, and the old one revoked (F25). The new token is printed once,
as by create; its new id tells it apart from the old in receipts and logs. --expires is 1h to
3650d, default 365d. The other flags default as for create. Runbook: docs/operator-guide.md, "Rotating a
token".`

const tokenCreateUsage = `usage: mintmark token create --name <name> --hosts <h1,h2,...> [--expires <n>d|<n>h | --no-expiry]
                           [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]

Creates a token that may mint for the named hosts, each of which must be in the validly signed
policy, loaded as mintmark serve loads it (F22). --name is held by one token at a time: it can
be issued again once its token is revoked, or replaced with rotate (F19). --expires is
1h to 3650d, default 365d (F23). The token is printed once and only its hash is kept (F21):
when standard output is not a terminal, it gets the token alone and the rest goes to standard
error. --config, --sops-config and --data-dir default as for mintmark serve; --policy to the first
of /config/policy.yaml and /repo/.mintmark/policy.yaml that exists. Runbook:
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
		return usageError(stderr, "mintmark token", tokenUsage, "name a subcommand: create, list, rotate or revoke")
	}
	switch args[0] {
	case "-h", "--help":
		fmt.Fprintln(stdout, tokenUsage)
		return exitCannotRun
	case "create":
		return runTokenCreate(args[1:], stdout, stderr)
	case "list":
		return runTokenList(args[1:], stdout, stderr)
	case "rotate":
		return runTokenRotate(args[1:], stdout, stderr)
	case "revoke":
		return runTokenRevoke(args[1:], stdout, stderr)
	}
	return usageError(stderr, "mintmark token", tokenUsage, "unknown subcommand; use create, list, rotate or revoke")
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

// errNameHeld is a --name held by a token that is not revoked.
type errNameHeld struct{ name, id string }

func (e errNameHeld) Error() string {
	return fmt.Sprintf("the name is held by %s, which is not revoked: replace it with mintmark token rotate %s, or revoke it first", e.id, e.name)
}

// expiryFlags are --expires and --no-expiry, shared by create and rotate.
type expiryFlags struct {
	expires  onceString
	noExpiry onceBool
}

func (x *expiryFlags) register(fs *flag.FlagSet) {
	fs.Var(&x.expires, "expires", "lifetime, <n>d or <n>h")
	fs.Var(&x.noExpiry, "no-expiry", "never expires")
}

// expiry gives the token's expiry from now, nil for never, or a usage problem.
func (x *expiryFlags) expiry(now time.Time) (*time.Time, string) {
	life := defaultExpiry
	switch {
	case x.expires.set && x.noExpiry.set:
		return nil, "give --expires or --no-expiry, not both"
	case x.noExpiry.value:
		return nil, ""
	case x.expires.set:
		d, ok := parseExpiry(x.expires.value)
		if !ok {
			return nil, "--expires must be <n>d or <n>h, from 1h to 3650d"
		}
		life = d
	}
	exp := now.Add(life)
	return &exp, ""
}

// policyFlags are the flags that find the minter's trust, as serve's.
type policyFlags struct{ cfg, pol, sops, data onceString }

func (p *policyFlags) register(fs *flag.FlagSet) {
	fs.Var(&p.cfg, "config", "mintmark.yaml")
	fs.Var(&p.pol, "policy", "the signed policy")
	fs.Var(&p.sops, "sops-config", ".sops.yaml")
	fs.Var(&p.data, "data-dir", "the data directory")
}

// defaultMinterPolicy is the policy a token command reads without --policy: the first of
// policyCandidates that exists, so it finds the policy where the reference deployment mounts it
// (/repo/.mintmark/policy.yaml, product spec 7.4) as well as at serve's own default; serve's
// default when neither does (final M6 review R7).
func defaultMinterPolicy() string {
	for _, p := range policyCandidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return serve.DefaultPolicy
}

// loadPolicy checks the user and loads the policy as the minter would. On failure it has
// printed why and returns the exit code.
func (p *policyFlags) loadPolicy(cmd string, stderr io.Writer) (dataDir string, loaded *policy.Loaded, code int) {
	dataDir = orDefault(p.data, serve.DefaultDataDir)
	if err := checkOwner(dataDir, geteuid()); err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", cmd, err)
		return "", nil, exitFailed
	}
	o := serve.Options{Config: orDefault(p.cfg, configDefault()), Policy: orDefault(p.pol, defaultMinterPolicy()),
		SopsConfig: p.sops.value, DataDir: dataDir}
	loaded, reasons, err := serve.LoadForTokens(o)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", cmd, err)
		return "", nil, exitCannotRun
	}
	if loaded == nil {
		fmt.Fprintf(stderr, "%s: no validly signed policy, so the hosts cannot be checked (F22). Nothing was changed.\n", cmd)
		for _, r := range reasons {
			fmt.Fprintf(stderr, "  %s\n", r)
		}
		return "", nil, exitFailed
	}
	return dataDir, loaded, exitOK
}

// notInPolicy returns the first host the policy does not name, or "".
func notInPolicy(p *policy.Loaded, hosts []string) string {
	for _, h := range hosts {
		if p.Policy.Host(h) == nil {
			return h
		}
	}
	return ""
}

// newToken adds a new token to the store and returns it with its secret.
func newToken(s *tokens.Store, name string, hosts []string, expires func(time.Time) *time.Time) (tokens.Token, string, error) {
	for {
		id, tok, hash, err := tokens.New()
		if err != nil {
			return tokens.Token{}, "", err
		}
		if s.ByID(id) != nil {
			continue
		}
		now := tokens.Time(time.Now())
		t := tokens.Token{ID: id, Name: name, SHA256: hash, Hosts: hosts, Created: now, Expires: expires(now)}
		s.Tokens = append(s.Tokens, t)
		return t, tok, nil
	}
}

// showNewToken prints a new token once: alone on stdout when it is not a terminal, the rest on
// stderr (contract token-commands.md).
func showNewToken(stdout, stderr io.Writer, t tokens.Token, secret, extra string) {
	rest := stdout
	if !isTerminal(stdout) {
		fmt.Fprintln(stdout, secret)
		rest = stderr
	} else {
		fmt.Fprintf(stdout, "token: %s\n", secret)
	}
	fmt.Fprintf(rest, "id: %s\nname: %s\nhosts: %s\nexpires: %s\n%sThis token is shown once. Store it now.\n",
		t.ID, t.Name, strings.Join(t.Hosts, ", "), expiryText(t.Expires), extra)
}

func runTokenCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark token create", flag.ContinueOnError)
	var name, hosts onceString
	var exp expiryFlags
	var pf policyFlags
	fs.Var(&name, "name", "the token's name")
	fs.Var(&hosts, "hosts", "comma-separated hosts it may mint for")
	exp.register(fs)
	pf.register(fs)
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
	if _, problem := exp.expiry(time.Now()); problem != "" {
		return usageError(stderr, fs.Name(), tokenCreateUsage, "%s", problem)
	}
	dataDir, loaded, code := pf.loadPolicy(fs.Name(), stderr)
	if loaded == nil {
		return code
	}
	defer loaded.Close()
	if h := notInPolicy(loaded, hostList); h != "" {
		fmt.Fprintf(stderr, "%s: host %s is not in the signed policy; sign the policy change first. Nothing was created.\n", fs.Name(), h)
		return exitFailed
	}
	var t tokens.Token
	var secret string
	err := tokens.Update(dataDir, func(s *tokens.Store) error {
		if cur := s.Current(name.value); cur != nil {
			return errNameHeld{name.value, cur.ID}
		}
		var err error
		t, secret, err = newToken(s, name.value, hostList, func(now time.Time) *time.Time { e, _ := exp.expiry(now); return e })
		return err
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was created.\n", fs.Name(), err)
		return exitFailed
	}
	showNewToken(stdout, stderr, t, secret, "")
	recordAdmin(stderr, fs.Name(), dataDir, "token_created", tokenFields(t)...)
	return exitOK
}

func runTokenRotate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark token rotate", flag.ContinueOnError)
	var exp expiryFlags
	var pf policyFlags
	exp.register(fs)
	pf.register(fs)
	rest, code, ok := parseFlags(fs, args, tokenRotateUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 1 {
		return usageError(stderr, fs.Name(), tokenRotateUsage, "name exactly one token name to rotate")
	}
	name := rest[0]
	if !tokens.NameGrammar.MatchString(name) {
		return usageError(stderr, fs.Name(), tokenRotateUsage, "a token name must match %s, as token list shows", tokens.NameGrammar)
	}
	if _, problem := exp.expiry(time.Now()); problem != "" {
		return usageError(stderr, fs.Name(), tokenRotateUsage, "%s", problem)
	}
	dataDir, loaded, code := pf.loadPolicy(fs.Name(), stderr)
	if loaded == nil {
		return code
	}
	defer loaded.Close()
	var t tokens.Token
	var secret, oldID string
	err := tokens.Update(dataDir, func(s *tokens.Store) error {
		cur := s.Current(name)
		if cur == nil {
			return fmt.Errorf("no token that is not revoked has the name %s: issue one with mintmark token create", name)
		}
		oldID = cur.ID
		hosts := append([]string(nil), cur.Hosts...)
		if h := notInPolicy(loaded, hosts); h != "" {
			return fmt.Errorf("host %s of %s is no longer in the signed policy: create a token for the hosts you need with mintmark token create, then revoke %s", h, oldID, oldID)
		}
		at := tokens.Time(time.Now())
		cur.Revoked = &at // before the append, which may move the slice
		var err error
		t, secret, err = newToken(s, name, hosts, func(now time.Time) *time.Time { e, _ := exp.expiry(now); return e })
		return err
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", fs.Name(), err)
		return exitFailed
	}
	showNewToken(stdout, stderr, t, secret, fmt.Sprintf("replaces: %s, now revoked; a running minter refuses it from its next request\n", oldID))
	recordAdmin(stderr, fs.Name(), dataDir, "token_rotated", append(tokenFields(t), audit.F("replaced_token_id", oldID))...)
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
		return usageError(stderr, fs.Name(), tokenRevokeUsage, "a token id is tok_ and 22 letters or digits, as token list shows")
	}
	id := rest[0]
	var name string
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
		name = t.Name
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v. Nothing was changed.\n", fs.Name(), err)
		return exitFailed
	}
	fmt.Fprintf(stdout, "revoked %s; a running minter refuses it from its next request\n", id)
	recordAdmin(stderr, fs.Name(), dataDir, "token_revoked", audit.F("token_id", id), audit.F("token_name", name), audit.F("source", "command"))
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
	fmt.Fprintf(stdout, "revoked %s: %s; a running minter refuses them from its next request\n", plural(len(revoked), "token"), strings.Join(revoked, ", "))
	recordAdmin(stderr, name, dataDir, "tokens_revoked_all", audit.F("count", len(revoked)), audit.F("token_ids", revoked), audit.F("source", "command"))
	return exitOK
}

// tokenFields are a new token's audit fields: who and what, never the token or its hash (N19).
func tokenFields(t tokens.Token) []audit.Field {
	var expires any
	if t.Expires != nil {
		expires = t.Expires.UTC().Format(time.RFC3339)
	}
	return []audit.Field{audit.F("token_id", t.ID), audit.F("token_name", t.Name), audit.F("hosts", t.Hosts),
		audit.F("expires", expires), audit.F("source", "command")}
}

// recordAdmin appends an admin command's audit event to the data directory's audit.jsonl once
// its change is durable (research R6). The change stands if the append fails; the operator is
// told the record is missing.
func recordAdmin(stderr io.Writer, cmd, dataDir, event string, fields ...audit.Field) {
	if err := audit.Event(dataDir, "info", event, fields...); err != nil {
		fmt.Fprintf(stderr, "%s: warning: the change was made, but its audit event could not be written to %s (%s)\n",
			cmd, audit.AuditFile, audit.Kind(err))
	}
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

// plural is "1 token" or "n tokens".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
