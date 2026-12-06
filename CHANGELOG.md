# Changelog

All notable changes to Mintmark are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Product spec (`docs/product-spec.md`), project documentation and Spec Kit setup. No code yet.
- Logo, wordmark and icon (`docs/assets/`), shown at the top of the README.

### Changed

- Product spec v0.3: post-quantum age recipients by default, with classic X25519 keys refused
  unless the policy allows them (F29, F66); receipts bind a file's content rather than its
  recipients, so a re-key with `sops updatekeys` keeps its receipt, including for
  `rotation: forbidden` files (F65, F67, with F14, F46 and F59 amended); operator keys may and
  should be security-key SSH keys (F39); signature agility and new threat-model rows.
- Product spec: an operator-signed move of a minted file to another host (F69, with F12, F14 and
  F58 amended; `mintmark move` and `mintmark trust add-operator`), and operator recipients with a
  policy check that is blocking or a warning (F68).
- Product spec v0.4: one minted file per secret, so rotation is set per secret and a service can
  gain, rotate or lose one secret without touching the others (F4, F6, F44, 5.2, 5.3); receipts
  no longer bind the file's path, and record only `minted_for`, the host minted for (F12), with a
  policy rule refusing hosts with identical recipients (F74); a move to another host is a
  `git mv` and a re-key, and the operator-signed move note is removed (F69); the content hash
  covers every line except the recipient lines, with strict parsing, and recipient lines may
  change only when the recipients do (F65, F67); operator seals for hand-written secret files
  (F72, F76); `mintmark render`, the deploy step as one command (F71), with a host ledger that
  enforces rotation protection and refuses rollbacks on the host (F73); `mintmark sign` (F75); a
  change summary from `mintmark verify --base`; and a Komodo reference setup with Periphery as a
  container (section 8). Operator commands `mintmark edit`, `rekey` and `move` (F77 to F79), each
  driving `sops` and never handling a key, and an operator guide with a runbook per task (F80).
- Product spec: every SOPS file of any format needs a receipt or a seal, with whole-file seals
  for formats other than dotenv, re-sealed by `rekey` (F14, F72); the verifier tells hosts apart
  by their recipients and identifies minted secrets by `minted_for` and `name`, needing no path
  template (F14); `render` fits existing layouts (several projects per host, or a folder per
  app with `--service`) and locks the ledger (F71, F73); a secrets index per host for deploy
  tools that track named files, such as Komodo (F81); the minter reports which `.sops.yaml` it
  has loaded, and a re-key warns until it is updated (F82); operator-signed approvals for a
  forbidden rotation or a rollback, replacing approval on each host's shell, which stays as
  break glass (F83, F47 amended); `.env` must be git-ignored, and `.sops.yaml` rules widened to
  each host's directory on adoption (section 8).
- Product spec: a "Files and roles" section (3.4) mapping every file and key to who writes it,
  who signs it and what it is for; a requirement index (section 16); and a statement that the
  spec is retired in favour of as-built documentation once v1 is released.
- Constitution 2.0.0: principle I covers every role (no Mintmark code handles a private key;
  decryption and signing go through `sops` and `ssh-keygen`); principle II names two kinds of
  trusted key, minter and operator, each possibly several; principle V is now "Focused on one
  job"; principle VI says when the product spec is retired. `AGENTS.md` invariants updated to
  match.
- Product spec: the operator key lifecycle across the minter, the deploy hosts and the repository
  (F70, with `mintmark verify --signed-by`), and a statement that protecting the operator's
  private keys is the operator's responsibility, outside Mintmark.
