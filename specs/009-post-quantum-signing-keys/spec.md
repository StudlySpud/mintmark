# Feature Specification: Post-quantum signing keys, and what a removed recipient can still open

**Created**: 2027-01-01

**Status**: Built, not yet released

**Input**: Two issues, to be released together as `v1.2.0`:

1. Issue #64: signatures have no post-quantum option, though recipients are post-quantum by default.
2. Issue #65: `rekey` keeps a file's data key, so after a recipient is removed its key still reaches
   the current file through Git history, and nothing says so.

This changes behaviour described in [how-it-works](../../docs/how-it-works.md) (*Re-keying and moving*,
*Threat model*), [mintmark-config](../../docs/reference/mintmark-config.md) (*File grammar*, *Startup*),
[allowed-signers](../../docs/reference/allowed-signers.md) and
[operator-signers](../../docs/reference/operator-signers.md) (key types),
[operator-commands](../../docs/reference/operator-commands.md) (*rekey*, *move*) and the
[operator guide](../../docs/operator-guide.md), which are updated in the same change.

## Decisions already made (operator, 2027-01-01)

- One release. A new minter makes the new key type by default; a minter that has a key keeps it.
- Every key type accepted today stays accepted, for the minter and the operator.
- `rekey` does not make a new data key itself. Every encrypted value would change, so it could no
  longer show that only recipients changed. It tells the operator the steps instead (#65).
- Not in this release: security keys with a post-quantum type (OpenSSH has none), `ssh-mldsa87-p384`
  and P-384 security keys.

## Requirements

### Signing keys (#64)

- **FR-001** `ssh-mldsa44-ed25519` (ML-DSA-44 and Ed25519, both checked) is accepted in
  `allowed_signers` and the operator signers, and on receipts, seals, approvals, the policy and
  `.sops.yaml`, beside every type accepted before.
- **FR-002** A minter that has to generate its signing key makes `ssh-mldsa44-ed25519`. `signing_key_type:
  ed25519` in `mintmark.yaml` makes `ssh-ed25519`. Any other value is refused, and so is the setting
  beside `signing_key_file`, where nothing is generated.
- **FR-003** A key that exists is used as it is, whatever `signing_key_type` says. An upgrade changes no key.
- **FR-004** A supplied key may be of either type, and `signing-key show`, `GET /v1/signing-key` and
  `mintmark trust add` work with both.
- **FR-005** Where the new type cannot work, the message says why and what to do: an `ssh-keygen` older
  than OpenSSH 10.6 when generating, and a `mintmark` built without ML-DSA (Go before 1.27, or the FIPS
  140-3 module v1.0.0) wherever such a key or signature is read. Neither falls back to another type.
- **FR-006** No file format or size limit changes. The largest receipt, approval and deletion approval, signed with the
  new type, fit the present 8 KiB limits, an approval for a path of up to 1,500 bytes.
- **FR-007** The minter's image holds OpenSSH 10.6 or later.

### Removed recipients (#65)

- **FR-008** `rekey` says what a removed recipient's key can still open only when a recipient was
  removed, including when it stops halfway: the next run would no longer see the files already done.
- **FR-009** It gives the steps in order: a new data key and a new seal for each sealed file, as a
  command to paste; only then new values; and a new mint for each minted file.
- **FR-010** `move` says the same for the sealed files it moves. A minted file's value never changes
  in place, so the source host's key gains nothing from it.
