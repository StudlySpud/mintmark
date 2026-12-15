package serve

import (
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// adminSnapshot is the reload loop's last view of the token store and the operator keys
// (data-model.md Admin snapshot), diffed each pass so a change an admin command made through
// docker exec shows in the minter's own log too (research R6). The command wrote the change's
// event to audit.jsonl; the minter writes its echo to stdout only, so the file holds it once.
type adminSnapshot struct {
	taken  bool
	tokens map[string]tokenView // by id
	ops    map[string]string    // fingerprint → key name
}

type tokenView struct {
	name    string
	hosts   []string
	expires *time.Time
	revoked bool
}

// readAdmin reads the token store and the operator keys; ok is false when either cannot be
// read, and then nothing is diffed this pass.
func (s *Server) readAdmin() (adminSnapshot, bool) {
	store, err := s.tokens.Get()
	s.noteStore(err) // so /readyz's token_store check is at most one pass stale with no requests
	if err != nil {
		return adminSnapshot{}, false
	}
	ops, err := operatorSigners(s.opts.DataDir)
	if err != nil {
		return adminSnapshot{}, false
	}
	snap := adminSnapshot{taken: true, tokens: map[string]tokenView{}, ops: map[string]string{}}
	for _, t := range store.Tokens {
		snap.tokens[t.ID] = tokenView{t.Name, t.Hosts, t.Expires, t.Revoked != nil}
	}
	for _, op := range ops {
		snap.ops[sshsig.Fingerprint(op.PublicKey)] = strings.Join(op.Principals, ",")
	}
	return snap, true
}

// echoAdmin is the reload loop's admin step: a change since the last snapshot is logged as the
// event the command wrote, with source seen_by_minter. The first snapshot, at startup, is only
// taken: what was there before the minter started is not echoed.
func (s *Server) echoAdmin() {
	snap, ok := s.readAdmin()
	if !ok {
		return
	}
	old := s.rl.admin
	s.rl.admin = snap
	if !old.taken {
		return
	}
	seen := F("source", "seen_by_minter")
	var created, revoked []string
	for id, t := range snap.tokens {
		before, had := old.tokens[id]
		switch {
		case !had:
			created = append(created, id)
		case t.revoked && !before.revoked:
			revoked = append(revoked, id)
		}
	}
	slices.Sort(created)
	slices.Sort(revoked)
	// A new token with the name of one revoked in the same change is a rotation.
	replaced := map[string]string{} // new id → old id
	for _, id := range created {
		for _, r := range revoked {
			if snap.tokens[r].name == snap.tokens[id].name && !slices.Contains(values(replaced), r) {
				replaced[id] = r
				break
			}
		}
	}
	for _, id := range created {
		t := snap.tokens[id]
		var expires any
		if t.expires != nil {
			expires = t.expires.UTC().Format(time.RFC3339)
		}
		fields := []Field{F("token_id", id), F("token_name", t.name), F("hosts", t.hosts), F("expires", expires)}
		if r, ok := replaced[id]; ok {
			s.log.Echo(config.LevelInfo, "token_rotated", append(fields, F("replaced_token_id", r), seen)...)
		} else {
			s.log.Echo(config.LevelInfo, "token_created", append(fields, seen)...)
		}
	}
	var plain []string
	for _, r := range revoked {
		if !slices.Contains(values(replaced), r) {
			plain = append(plain, r)
		}
	}
	if len(plain) > 1 && noneActive(snap) {
		s.log.Echo(config.LevelInfo, "tokens_revoked_all", F("count", len(plain)), F("token_ids", plain), seen)
	} else {
		for _, r := range plain {
			s.log.Echo(config.LevelInfo, "token_revoked", F("token_id", r), F("token_name", snap.tokens[r].name), seen)
		}
	}
	for _, fp := range sortedKeys(snap.ops) {
		if _, had := old.ops[fp]; !had {
			s.log.Echo(config.LevelInfo, "operator_key_added", F("key_name", snap.ops[fp]), F("fingerprint", fp), seen)
		}
	}
	for _, fp := range sortedKeys(old.ops) {
		if _, has := snap.ops[fp]; !has {
			s.log.Echo(config.LevelInfo, "operator_key_removed", F("key_name", old.ops[fp]), F("fingerprint", fp), seen)
		}
	}
}

func values(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// noneActive reports whether every token in the snapshot is revoked: a revoke --all.
func noneActive(snap adminSnapshot) bool {
	for _, t := range snap.tokens {
		if !t.revoked {
			return false
		}
	}
	return true
}

// auditLargeAt is the size of audit.jsonl past which the minter warns, once a day (approved
// 2026-12-14): it is never rotated, so its growth is the operator's to manage.
const auditLargeAt = 100_000_000

// checkAuditSize is the reload loop's size guard: past auditLargeAt bytes, audit_file_large is
// logged and recorded once a day; nothing is deleted.
func (s *Server) checkAuditSize() {
	fi, err := statFile(s.opts.DataDir, audit.AuditFile)
	if err != nil {
		fi = 0
	}
	s.auditBytes.Store(fi) // for /readyz
	if fi < auditLargeAt {
		s.rl.auditLarge = 0
		return
	}
	s.rl.auditLarge = fi
	now := s.clock.Now()
	if !s.rl.auditWarned.IsZero() && now.Sub(s.rl.auditWarned) < 24*time.Hour {
		return
	}
	s.rl.auditWarned = now
	s.log.Audit(config.LevelWarn, "audit_file_large", F("file", audit.AuditFile), F("size_bytes", fi),
		F("action", "Mintmark never rotates audit.jsonl: copy it somewhere safe, then move it aside; the next event starts a new one"))
}
