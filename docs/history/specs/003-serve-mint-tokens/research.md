# Research: `mintmark serve`, minting with tokens

Decisions taken while planning milestone 4. Each states what was chosen, why, and what else was
weighed. Where a decision rests on the product spec or an earlier milestone, it names it rather
than repeating it.

## R1. Encrypting in-process: decision record 0001's recipe, hardened

**Decision**: `internal/mint` encrypts each one-line dotenv file with SOPS's packages exactly as
decision record 0001's recipe does (`dotenv.NewStore`, `MasterKeysFromRecipients`,
`UpdateMasterKeys`, `tree.Encrypt`, MAC with `LastModified`, `EmitEncryptedFile`), with these
additions:

- recipients come only from the loaded policy: an inline host's list, or
  `sopsrules.RecipientsFor(path)` for a `sops_config` host, using the same loaded rules as the
  policy check (F5, F28). Every recipient is re-parsed with `recipient.Parse` and must be of a
  kind the policy allows (F29, F66), so a rule that slipped through can never encrypt to fewer
  keys than it lists;
- the tree's metadata sets only `KeyGroups`, `Version` and `UnencryptedSuffix:
  "_unencrypted"`; the matched rule's `unencrypted_suffix`, `encrypted_regex` and similar are
  ignored (F5, decision record 0001). Names ending in a configured suffix are refused by 5.2, so
  every value is encrypted;
- after encryption the minter overwrites its own plaintext buffer and the data key (F8);
- the output is parsed back with `sopsfile.Parse` and hashed with `sopsfile.ContentHash` before
  the receipt is made, so the minter never signs a file its own verifier would refuse (F65).

**Rationale**: the recipe is proven against SOPS 3.9 to 3.13 and decrypts with the CLI. Parsing
the output with the verifier's own parser makes "the minter's output passes `verify`" a property
of every mint, not only of the tests.

**Alternatives**: running `sops encrypt` (rejected in 0001: same code, more moving parts and a
key-finding tool on a key-free host); a hand-written SOPS encoder (rejected in 0001).

## R2. Signing receipts and generating the key: `ssh-keygen`, through `internal/sign`

**Decision**: the minter signs each receipt manifest with `ssh-keygen -Y sign -f <key> -n
mintmark/v1`, manifest on standard input, as the operator commands do (milestone 3 R1). It
generates a missing key with `ssh-keygen -q -t ed25519 -N "" -C <name> -f <data>/signing_key`.
Both live in `internal/sign`, the one package the architecture test allows to run `ssh-keygen`.
Unlike the operator path, the minter's call captures standard error into the returned error
(there is no terminal), and is bounded by a context timeout. The fingerprint and the
`allowed_signers` line are computed from `signing_key.pub`, a public key.

A supplied key (`signing_key_file`) is checked with `os.Stat` only: mode must have no group or
other bits, else exit (6.3). Its `.pub` beside it is required; if missing, startup exits naming it
rather than asking `ssh-keygen -y` to read the private key at run time.

**Rationale**: invariant 2 and the constitution allow no exception for the signing key (the one
exception is TLS, milestone 5). One `ssh-keygen` start per secret costs about 5 ms; 32 secrets stay
well inside SC-004.

**Alternatives**: `golang.org/x/crypto/ssh` signing in process (breaks invariant 2; the
architecture test forbids `ParsePrivateKey`); `ssh-agent` inside the container (more state, a
socket, no gain).

## R3. Token store: one JSON file, flock for writers, reread on change

**Decision**: `<data>/tokens.json`, mode 0600, holds every token ever created (contract
`token-commands.md`). Writers (`token create`, `revoke`) take an exclusive `flock` on
`<data>/tokens.lock`, read, change, write a temporary file, `fsync`, rename. The minter rereads
`tokens.json` when its size, modification time or inode changed since the last read, checked on
every authenticated request (one `stat`), so a revocation applies to the very next request
(F24, SC-005). Last-used times are kept in memory and written to a separate
`<data>/token-usage.json` at most once a minute and at shutdown, under the same lock, so the
request path never waits on a disk write; `token list` merges the two (F26).

Token check: parse `mmk_<id>_<secret>` exactly (id `^[A-Za-z0-9]{22}$` after `tok_`, secret 43
base64url characters, no padding), look up by id, compare SHA-256 of the whole token with
`subtle.ConstantTimeCompare` (N4). An unknown id still runs one comparison against a fixed dummy
hash, so timing does not separate "unknown" from "wrong". Every failure is the one `401` (5.4).

**Rationale**: a few hundred tokens at most; a file is inspectable and needs no database (N24).
Separating usage from the token list keeps admin writes rare and the minter's writes from
racing a revocation.

**Alternatives**: SQLite (a cgo or large pure-Go dependency for a tiny table; against principle V);
an append-only log (more parsing, harder to inspect); inotify (Linux only; a `stat` per request is
cheaper than it sounds and works everywhere).

## R4. Policy serial record (F86)

**Decision**: `<data>/policy-state.json`: `{"serial": N, "policy_sha256": "<hex>"}`, written
atomically after a policy is accepted. On load: no file → accept and log `policy_serial_first`;
lower serial → refuse; equal serial with a different hash → refuse; higher → accept and write.
`internal/policy` gains `serial` and `sops_config_sha256` in its grammar and a `CheckOrder(base,
next)` used by `verify --base`; the record itself is the minter's (`internal/serve`).

**Rationale**: the smallest state that orders policies; a hash beside the serial catches two
different policies signed with the same number.

## R5. Strict JSON for the mint request

**Decision**: the body is read through `http.MaxBytesReader` (16 KiB, 413 beyond), checked for
valid UTF-8 and for `\u` escapes of lone surrogates (which `encoding/json` would turn into U+FFFD),
then walked once with `json.Decoder.Token()`. The walk knows the request's shape, so it finds
duplicate keys, unknown fields, wrong types and trailing data in one pass, each with its exact path
(`secrets[2].bytes`); an unknown field is reported at its containing object, so no submitted key
appears in an error. Every 5.2 rule is then applied in one validation function that returns the
first failure as `{field, rule}`. The parser is fuzzed (N12), checking that every error has a fixed
shape.

**Rationale**: the standard decoder alone accepts duplicate keys (last wins) and invalid UTF-8
(replaced), both "repairs" under N3. A token walk is a few dozen lines and has no dependency.

**Alternatives**: `encoding/json/v2` (its availability and defaults depend on the Go release and
experiment flags; revisit when it is stable in the pinned toolchain).

## R6. Generating values (F3)

**Decision**: `crypto/rand` only. `base64`, `base64url`, `hex` encode `bytes` random bytes;
`alphanumeric` draws bytes and rejects those ≥ 248 (62 × 4) before taking modulo 62, so every
character is equally likely; `uuid` sets version 4 and variant bits on 16 random bytes and prints
lowercase `8-4-4-4-12`. No output can contain `$`, quotes, spaces or `#`: standard base64's `+`,
`/` and `=` need no quoting in dotenv or Compose. A test draws 100,000 alphanumeric characters and
checks the distribution with a chi-square bound.

## R7. The HTTP server for this milestone

**Decision**: `net/http` with a `ServeMux` routing exactly `POST /v1/mint` and `GET
/v1/signing-key`; a fallback handler returns `404` or `405` with an empty body. A wrapper sets
`Cache-Control: no-store` on every response and nothing sets `Server` (N9). Fixed timeouts until
milestone 5 makes them configurable: `ReadHeaderTimeout` 5 s, `ReadTimeout` 15 s,
`WriteTimeout` 30 s, `IdleTimeout` 60 s, `MaxHeaderBytes` 8 KiB. Request bodies are never logged
(N2). Per-mint log line: request id, token id and name, host, service, names, rotations, content
hashes, outcome, duration; the full audit event set of N18 to N20 is milestone 5's.

Request order: route → authenticate (401) → readiness (503) → content type (415) → body (413,
400) → host permitted (403) → mint. Readiness after authentication means an unauthenticated caller
learns nothing about the minter's state.

## R8. Process protections (N8)

**Decision**: first thing in `serve`: `unix.Prctl(PR_SET_DUMPABLE, 0)` and
`unix.Setrlimit(RLIMIT_CORE, {0, 0})`; failure of either is fatal. A test starts `serve` and
checks `/proc/<pid>/limits` for a core limit of 0, and that `/proc/<pid>/environ` is owned by
root, which is how the kernel marks a non-dumpable process's files, so another process of the
same user cannot read its memory. `golang.org/x/sys` is already a dependency. The container
settings of 7.4 add the rest of N8 (R9).

## R9. The container image for the test kit

**Decision**: a two-stage `Dockerfile` at the repository root: build the static binary in a
Go image pinned by digest; final stage `debian:13.x-slim` pinned by digest, with
`openssh-client` installed by `apt` (Debian's own package and its security updates), a system
user 65532 (ssh-keygen looks its user up), every setuid and setgid bit stripped and
`ssh-keysign` removed (so the image is safe even run without `no-new-privileges`), a `/data`
directory owned by that user but no `VOLUME` (a missing mount fails loudly on the read-only
root), entrypoint `/mintmark`, command `serve`. Hardening is in how it runs (7.4), and CI checks
it: signing with the image's `ssh-keygen` under `--read-only --cap-drop ALL`, uid 65532, a root
filesystem that even root cannot write under `--read-only` (with a control run without it), and
no setuid or setgid file (with a control on the base image). Decided with the operator after the Phase 1 review: mainstream, updated packages over
a smaller distroless image with hand-copied libraries (product spec N8 changed first). The kit's
`compose.yaml` follows section 7.4's reference entry (read-only, `cap_drop: [ALL]`,
`no-new-privileges`, `ulimits.core: 0`). A CI job builds the image and runs a mint through it,
checking that `ssh-keygen -Y sign` works under these restrictions. `openssh-client` is not
pinned to a Debian version, the named exception in N10 (decided with the operator after the
Phase 1 re-review): a rebuild takes Debian's security fixes, and released images are identified
by digest. Renovate pins the two base
images (N10), and moves the `golang` image together with go.mod's toolchain. The published, signed image is milestone 7's and reuses this file.

**Alternatives**: building `ssh-keygen` from OpenSSH source `--without-openssl` and fully static
(smaller, but a C build to maintain); `scratch` (no libc for `ssh-keygen`); distroless with
`ssh-keygen` and its libraries copied in from Debian (built first: smaller and shell-less, but
the copied files are maintained by no package manager, overwrite or drift from the base's own
libraries, and broke on merged-usr paths).

## R10. Configuration file and flags

**Decision**: `mintmark.yaml` is parsed with the policy's node-walk approach (milestone 3 R4):
exactly the keys of contract `mintmark-config.md`, duplicate or unknown keys fatal. It adds one key
the product spec's 6.1 names without spelling: `signing_key_file`. `serve` takes `--config`
(default `$MINTMARK_CONFIG` or `/config/mintmark.yaml`), `--policy` (default
`/config/policy.yaml`) and `--data-dir` (default `/data`), so the local process in the test kit
runs with no container paths. `.sops.yaml` comes from the policy's `sops_config_file`, or from
`--sops-config`, its signature from `<that path>.sig`. Overriding a path the signed policy names
is safe only because F86 binds `.sops.yaml` to the policy by hash: any other file fails to load.
Before F86 this override would have been an unsigned way to choose who can decrypt. `tls:` is parsed and then refused as fatal, "native TLS arrives
in milestone 5" (spec FR-004).

## R11. `token create` and the policy

**Decision**: `token create` loads the policy and `.sops.yaml` with `serve`'s own loader (signature
against the data directory's operator keys, F62 checks, F86 hash) from the same `--config` and
`--policy` defaults, without updating the serial record, and refuses any `--hosts` entry the
policy does not name (F22, clarification 3). With no valid policy, it refuses and prints the
loader's reason.

## R12. F86 in milestone 3's commands

**Decision**: the policy grammar adds `serial` (integer 1 to 2^53−1, plain YAML integer, no sign,
no leading zero), `sops_config_sha256` (64 lowercase hex) and `repository`, all required, with no
path for a policy without them (nothing was deployed). `verify` compares `repository` with
`--repository`, required with `--base` so CI always checks it, and CI passes the CI system's own
name for the repository (`$GITHUB_REPOSITORY`); the minter compares it with `repository` in
`mintmark.yaml`. Comparing only with the base's policy was rejected: it misses first setup, the
moment a copied policy is most likely. So was the minter trusting the first repository it sees:
the operator sets it, as they set `name`. `policy check` and
`verify` check 8 compare the hash with the repository's `.sops.yaml`. `verify --base` with a
changed policy requires `serial` greater than the base's; with a changed `.sops.yaml` and an
unchanged policy, the hash check fails first. `mintmark sign`, given the policy (alone or with
`.sops.yaml`), rewrites the two lines in place (the only edit Mintmark makes to a policy file,
keeping every other byte, comments included), then signs the policy and `.sops.yaml`; given
`.sops.yaml` alone, it refuses: "sign .sops.yaml together with the policy". `rekey` always signs
both. The test kit's `setup.sh` signs through `sign`, so it gets both keys for free.

**Rationale**: rewriting two known lines is not "repairing input": the operator asked `sign` to
produce the signed form, and the plan shows the new values before the touch.

## R13. Tests

- **SOPS compatibility (N12)**: for each of classic-only (with the setting on) and post-quantum
  recipients, mint, then decrypt with the pinned `sops` and each key and compare bytes; encrypt the
  same plaintext with `sops encrypt --input-type dotenv` and compare the set of `sops_` metadata
  keys and their order.
- **Leaks**: every request path, at every log level, scanned for every generated value. The test
  learns the values by decrypting each minted file with the pinned `sops` and its throwaway keys;
  the minter has no test hook. `testkit` gains `StartServe`, which runs the built binary,
  captures its logs and responses, and scans them for every value on close.
- **Private keys**: the run-time watch from milestone 3 (R13 there) extends to `serve`: it must
  never open `signing_key`; `ssh-keygen` does.
- **Fuzzing**: the request parser and the config parser.
- **End to end**: mint through a real `serve`, write the files into a `testkit.Repo`, run
  `testkit.Verify` with and without `--base`.

## R14. Phases and size

The milestone is large (section 14). The natural split, should the task list run long, is tokens
as their own phase after the server skeleton, which the task list does; a separate feature spec is
not needed (spec Assumptions).

## R15. Product-spec gaps found

- 6.1 says the signing key path is "in configuration" without a key name: the contract names it
  `signing_key_file`. A naming detail, not a requirement change.
- Section 6.1's paths are the container's; the local process needs `--policy` and `--data-dir`.
  Consistent with F38's `--policy` for the other commands.

No other gap: F86, F22's refusal and TLS's milestone were changed in the product spec during
clarification.
