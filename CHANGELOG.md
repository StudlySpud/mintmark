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
- Product spec: the operator key lifecycle across the minter, the deploy hosts and the repository
  (F70, with `mintmark verify --signed-by`), and a statement that protecting the operator's
  private keys is the operator's responsibility, outside Mintmark.
