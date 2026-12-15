package serve

import (
	_ "embed"
	"net/http"
	"sort"
	"strings"

	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// Discovery (product spec 4.7, F35 to F37; contract mint-api-changes.md): an agent learns from
// the minter itself which hosts its token may mint for, the secret types, and the API's shape.

// openAPI is the API's OpenAPI 3.1 description. A test checks it against the router, the error
// codes of section 5.4 and internal/mint's request rules (research R9).
//
//go:embed openapi.json
var openAPI []byte

// openapi answers GET /v1/openapi.json, with no token, ready or not.
func (s *Server) openapi(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPI)
}

// discover answers a token route that reads only (GET /v1/hosts, GET /v1/types) in the request
// order of research R11, as a mint up to readiness: client address (400), the address gate (429),
// the token (401), the global and per-token limits (429), readiness (503). Refusals before a valid
// token are attempts; a valid token's requests make no audit event.
func (s *Server) discover(w http.ResponseWriter, r *http.Request, answer func(t *tokens.Token, trust *policy.Loaded) any) {
	rid := requestID()
	cfg := s.config() // read once, at the start (FR-011)
	c, err := clientOf(r, cfg.TrustedProxies)
	if err != nil {
		s.attempt(r, c, rid, "invalid_request", "", err.Error())
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error(), rid)
		return
	}
	if len(r.Header.Values("Authorization")) > 0 {
		if retry, blocked := s.limits.addressBlocked(c.String(), cfg.Limits, s.clock.Now()); blocked {
			s.attempt(r, c, rid, "rate_limited", "", "too many failed authentications from this address")
			tooMany(w, retry, rid)
			return
		}
	}
	t, ok := s.authenticate(w, r, c, cfg.Limits, rid)
	if !ok {
		return
	}
	if retry, ok := s.limits.tokenAllowed(t.ID, cfg.Limits, s.clock.Now()); !ok {
		tooMany(w, retry, rid)
		return
	}
	held := s.acquireTrust()
	if held == nil {
		writeError(w, http.StatusServiceUnavailable, "not_ready", "the minter is not ready; see its log", rid)
		return
	}
	defer held.release()
	writeJSON(w, http.StatusOK, answer(t, held.loaded))
}

type hostEntry struct {
	Name         string `json:"name"`
	PathTemplate string `json:"path_template"`
}

type trustFile struct {
	Serial *uint64 `json:"serial,omitempty"`
	SHA256 string  `json:"sha256"`
	Signer string  `json:"signer"`
}

type hostsBody struct {
	Hosts      []hostEntry `json:"hosts"`
	Policy     trustFile   `json:"policy"`
	SopsConfig *trustFile  `json:"sops_config"`
}

// hostsFor is GET /v1/hosts's body (F35, F82): the token's hosts that the loaded policy names,
// sorted, each with its path template, and the loaded trust files' hashes and signers.
func hostsFor(t *tokens.Token, trust *policy.Loaded) any {
	p := trust.Policy
	body := hostsBody{Hosts: []hostEntry{}}
	for _, h := range t.Hosts {
		if p.Host(h) != nil {
			body.Hosts = append(body.Hosts, hostEntry{Name: h, PathTemplate: strings.ReplaceAll(p.PathTemplate, "{host}", h)})
		}
	}
	sort.Slice(body.Hosts, func(i, j int) bool { return body.Hosts[i].Name < body.Hosts[j].Name })
	serial := p.Serial
	body.Policy = trustFile{Serial: &serial, SHA256: trust.PolicyAt.SHA256, Signer: trust.PolicyAt.Signer}
	if usesSopsConfig(p.Hosts) {
		body.SopsConfig = &trustFile{SHA256: trust.SopsAt.SHA256, Signer: trust.SopsAt.Signer}
	}
	return body
}

type typeEntry struct {
	Type      string  `json:"type"`
	Parameter *string `json:"parameter"`
	Min       *int    `json:"min"`
	Max       *int    `json:"max"`
	Output    string  `json:"output"`
}

// typesBody is GET /v1/types's body (F36): internal/mint's table, which validation also reads.
func typesBody(*tokens.Token, *policy.Loaded) any {
	out := make([]typeEntry, 0, len(mint.Types))
	for _, ti := range mint.Types {
		e := typeEntry{Type: ti.Type, Output: ti.Output}
		if ti.Parameter != "" {
			p, lo, hi := ti.Parameter, ti.Min, ti.Max
			e.Parameter, e.Min, e.Max = &p, &lo, &hi
		}
		out = append(out, e)
	}
	return struct {
		Types []typeEntry `json:"types"`
	}{out}
}
