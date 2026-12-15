package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/receipt"
	"github.com/StudlySpud/mintmark/internal/sign"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// mintTimeout bounds one mint, every secret's signing included, from the end of the body read
// (research R3). A variable only so in-process tests can shorten it.
var mintTimeout = 25 * time.Second

// mintFiles is mint.Mint; a test replaces it to prove a panic is logged as one mint line.
var mintFiles = mint.Mint

// mintEvent collects the one mint log line of a request (N18): who asked, for what, and how it
// ended. It never holds a value or a request body.
type mintEvent struct {
	s       *Server
	start   time.Time
	fields  []Field
	logged  bool
	dryRun  bool
	secrets []map[string]string
}

func (s *Server) newMintEvent(c client, rid string) *mintEvent {
	fields := []Field{F("request_id", rid), F("client", c.String())}
	if c.scheme != "" {
		fields = append(fields, F("scheme", c.scheme))
	}
	return &mintEvent{s: s, start: time.Now(), fields: fields}
}

func (e *mintEvent) add(f ...Field) { e.fields = append(e.fields, f...) }

// done logs the line once: outcome minted, validated, refused (with the error code) or failed.
func (e *mintEvent) done(outcome, errCode string, extra ...Field) {
	if e.logged {
		return
	}
	e.logged = true
	fields := append([]Field{F("outcome", outcome)}, e.fields...)
	if e.secrets != nil {
		fields = append(fields, F("secrets", e.secrets))
	}
	fields = append(fields, F("dry_run", e.dryRun), F("duration_ms", time.Since(e.start).Milliseconds()))
	if errCode != "" {
		fields = append(fields, F("error", errCode))
	}
	e.s.log.Audit(config.LevelInfo, "mint", append(fields, extra...)...)
}

// mint answers POST /v1/mint in the order of contract mint-api.md: authentication (401) first,
// so an unauthenticated caller learns nothing of the minter's state; readiness (503); content
// type (415); size (413); the body's structure and fields (400); the host (403); then minting
// (500 on any failure, with no file). Exactly one mint line is logged per request (N18).
func (s *Server) mint(w http.ResponseWriter, r *http.Request) {
	rid := requestID()
	// The configuration is read once, here, and this request uses only it: a reload during the
	// request changes nothing it sees (FR-011).
	cfg := s.config()
	c, err := clientOf(r, cfg.TrustedProxies)
	if err != nil {
		s.attempt(r, c, rid, "invalid_request", "", err.Error())
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error(), rid)
		return
	}
	ev := s.newMintEvent(c, rid)
	// A panic is one failed mint line with the fixed cause "panic", never the panic's value or
	// a stack, which could hold anything (N2, N17, N18), and a 500 (phase 6 review L3).
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		if v == http.ErrAbortHandler {
			panic(v)
		}
		if !ev.logged {
			ev.done("failed", "internal", F("cause", "panic"))
			writeError(w, http.StatusInternalServerError, "internal", "internal error", rid)
		}
	}()
	// The address gate: an address that has used up its failed authentications gets 429 before
	// any token it presents is looked at, so guessing is held to the limit (FR-005).
	if len(r.Header.Values("Authorization")) > 0 {
		if retry, blocked := s.limits.addressBlocked(c.String(), cfg.Limits, s.clock.Now()); blocked {
			ev.logged = true // a refused attempt, not a mint (FR-016)
			s.attempt(r, c, rid, "rate_limited", "", "too many failed authentications from this address")
			tooMany(w, retry, rid)
			return
		}
	}
	t, ok := s.authenticate(w, r, c, cfg.Limits, rid)
	if !ok {
		ev.logged = true // a refused attempt, recorded by authenticate, not a mint (FR-016)
		return
	}
	ev.add(F("token_id", t.ID), F("token_name", t.Name))
	if retry, ok := s.limits.tokenAllowed(t.ID, cfg.Limits, s.clock.Now()); !ok {
		// The token's first per_token_per_minute refusals in a minute are mint events; the rest
		// are counted into one summary per token per minute, so a retry loop cannot grow
		// audit.jsonl faster than the limits allow (FR-016, phase 5 review M3).
		s.limitedNames.Store(t.ID, t.Name)
		single, ended := s.limited.Note(s.clock.Now(), t.ID, "rate_limited", cfg.Limits.PerTokenPerMinute)
		s.writeLimitedSummaries(ended)
		if single {
			ev.done("refused", "rate_limited")
		} else {
			ev.logged = true
		}
		tooMany(w, retry, rid)
		return
	}
	refuse := func(status int, code, detail string, extra ...Field) {
		ev.done("refused", code, extra...)
		writeError(w, status, code, detail, rid)
	}
	// The trust is taken once, here, and this request uses only it: a reload during the mint
	// changes nothing it sees (FR-011).
	held := s.acquireTrust()
	if held == nil {
		refuse(http.StatusServiceUnavailable, "not_ready", "the minter is not ready; see its log")
		return
	}
	defer held.release()
	trust := held.loaded
	if !jsonContentType(r.Header.Values("Content-Type")) {
		refuse(http.StatusUnsupportedMediaType, "unsupported_media_type", "the body must be application/json")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mint.MaxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			refuse(http.StatusRequestEntityTooLarge, "too_large", "the body is larger than 16384 bytes")
			return
		}
		refuse(http.StatusBadRequest, "invalid_request", "body: could not be read")
		return
	}
	req, err := mint.ParseRequest(body, trust.Policy)
	if err != nil {
		var fe *mint.FieldError
		detail := "body: is not a valid request"
		if errors.As(err, &fe) {
			detail = fe.Error() // a path and a rule, never a value
		}
		refuse(http.StatusBadRequest, "invalid_request", detail, F("detail", detail))
		return
	}
	ev.add(F("host", req.Host), F("service", req.Service))
	ev.dryRun = req.DryRun
	// One response for a host the policy does not name and one the token may not use (F27).
	if trust.Policy.Host(req.Host) == nil || !permitted(t, req.Host) {
		refuse(http.StatusForbidden, "host_not_permitted", "host not permitted for this token")
		return
	}
	// Only the recipients the policy check approved for the host, whatever path the request's
	// service and names give; anything else is the same 403, its cause in the log only (H1).
	// The dry run stops after this, so it predicts the real outcome (F9).
	if err := mint.Check(trust, req); err != nil {
		refuse(http.StatusForbidden, "host_not_permitted", "host not permitted for this token", F("cause", err.Error()))
		return
	}
	if req.DryRun {
		files := mint.Plan(trust.Policy, req)
		ev.secrets = logSecrets(files, false)
		ev.done("validated", "")
		writeJSON(w, http.StatusOK, dryRunBody(rid, files))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), mintTimeout)
	defer cancel()
	files, err := mintFiles(ctx, mint.Minting{
		Trust: trust, Requester: t.Name, RequesterID: t.ID, MintedBy: cfg.Name, RequestID: rid, Now: time.Now(),
		Sign: s.signReceipt,
	}, req)
	if errors.Is(err, mint.ErrNotApproved) { // Check passed above, so this is a defence only
		refuse(http.StatusForbidden, "host_not_permitted", "host not permitted for this token", F("cause", err.Error()))
		return
	}
	if err != nil {
		// The cause is the minter's own text, which never holds a value (invariant 3).
		ev.done("failed", "internal", F("cause", err.Error()))
		writeError(w, http.StatusInternalServerError, "internal", "internal error", rid)
		return
	}
	ev.secrets = logSecrets(files, true)
	ev.done("minted", "")
	writeJSON(w, http.StatusCreated, mintedBody(rid, s.key.Fingerprint(), files))
}

// signReceipt signs a receipt manifest with ssh-keygen and checks the signature in process
// against the public key loaded at startup, the one the response names: a key file replaced or
// damaged since then fails the mint rather than hand out receipts no verifier accepts (phase 6
// review L5). Only the public key is used here (invariant 2).
func (s *Server) signReceipt(ctx context.Context, manifest []byte) ([]byte, error) {
	sig, err := sign.SignAs(ctx, s.key.Path, receipt.Version, manifest)
	if err != nil {
		return nil, err
	}
	if err := sshsig.CheckSignedBy(manifest, sig, receipt.Version, s.key.Public); err != nil {
		return nil, fmt.Errorf("the receipt signature is not by the minter's loaded key %s: %v", s.key.Fingerprint(), err)
	}
	return sig, nil
}

// permitted reports whether the token may mint for host (F22).
func permitted(t *tokens.Token, host string) bool {
	for _, h := range t.Hosts {
		if h == host {
			return true
		}
	}
	return false
}

// jsonContentType accepts exactly one Content-Type of application/json, optionally with
// charset=utf-8 (the parameter's name and value in any case).
func jsonContentType(vs []string) bool {
	if len(vs) != 1 {
		return false
	}
	v := vs[0]
	if v == "application/json" {
		return true
	}
	rest, ok := strings.CutPrefix(v, "application/json;")
	return ok && strings.EqualFold(strings.TrimPrefix(rest, " "), "charset=utf-8")
}

func logSecrets(files []mint.File, minted bool) []map[string]string {
	out := make([]map[string]string, 0, len(files))
	for _, f := range files {
		e := map[string]string{"name": f.Name, "rotation": f.Rotation}
		if minted {
			e["content_sha256"] = f.ContentSHA256
		}
		out = append(out, e)
	}
	return out
}

type mintedFile struct {
	Name        string `json:"name"`
	Rotation    string `json:"rotation"`
	Path        string `json:"path"`
	File        string `json:"file,omitempty"`
	ReceiptPath string `json:"receipt_path"`
	Receipt     string `json:"receipt,omitempty"`
}

func mintedBody(rid, fingerprint string, files []mint.File) any {
	out := make([]mintedFile, 0, len(files))
	for _, f := range files {
		out = append(out, mintedFile{f.Name, f.Rotation, f.Path, string(f.File), f.ReceiptPath, string(f.Receipt)})
	}
	return struct {
		RequestID   string       `json:"request_id"`
		Fingerprint string       `json:"signing_key_fingerprint"`
		Files       []mintedFile `json:"files"`
	}{rid, fingerprint, out}
}

func dryRunBody(rid string, files []mint.File) any {
	out := make([]mintedFile, 0, len(files))
	for _, f := range files {
		out = append(out, mintedFile{Name: f.Name, Rotation: f.Rotation, Path: f.Path, ReceiptPath: f.ReceiptPath})
	}
	return struct {
		RequestID string       `json:"request_id"`
		DryRun    bool         `json:"dry_run"`
		Files     []mintedFile `json:"files"`
	}{rid, true, out}
}
