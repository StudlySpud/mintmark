# `mintmark verify`: what milestone 3 changes

Additions to the milestone 2 contract
([docs/reference/verify.md](../../../docs/reference/verify.md)). Everything not named here is
unchanged.

## Synopsis

```text
mintmark verify [--base <ref>] [--allowed-signers <file>] [--operator-signers <file>]
                [--policy <file>] [--allow-classic-recipients] [--json] [--repo <dir>]
                [<path> ...]
mintmark verify --signed-by <fingerprint> [--operator-signers <file>] [--policy <file>] [--json] [--repo <dir>]
```

| Flag | Meaning |
|---|---|
| `--operator-signers <file>` | The operator's public keys ([operator-signers.md](operator-signers.md)). Default: `.mintmark/operator_signers` in the repository, read from the base with `--base`. On a deploy host: the pinned `/etc/mintmark/operator_signers`. If the default is absent, check 8 is skipped and every seal and approval fails (FR-013). A missing file named with the flag is exit 2. |
| `--policy <file>` | The policy to check in check 8. Default: `.mintmark/policy.yaml` when present (F38); `MINTMARK_POLICY` is **not** read by `verify`, so CI's result never depends on a workstation setting. |
| `--signed-by <fingerprint>` | List mode: print every policy, `.sops.yaml`, seal and approval in the repository whose signature is by that key, and nothing else (F70). Lists by the key in each signature, whether or not the key is trusted, and says for each whether its signature verifies. Exit 0. |

## Exit status

Unchanged. New "could not run" causes: an operator signers file that does not parse; a key in
both signer files (invariant 7).

## Checks, in order

New and changed rows. The rest keep milestone 2's order.

| Id | What | Product spec |
|---|---|---|
| `trust-files` | With `--base`: everything under `.mintmark/` and `.sops.yaml` unchanged from the base, **except** that `.sops.yaml` and the policy (with their `.sig`) may change when each changed file carries a valid signature by an operator key **from the base** (FR-014). Changes to `allowed_signers` or `operator_signers` always fail. | F59 |
| `operator-signatures` | **New** (check 8): `.sops.yaml.sig` and, when the policy is present, `policy.yaml.sig` verify against the operator keys in use (the base's with `--base`), and the policy passes every check in [policy-format.md](policy-format.md) against the `.sops.yaml` in use. The text output names the signer of each (entry name and fingerprint, F85). Seals and approvals must name, in `sealed_by` / `accepted_by`, a principal of the entry whose key verified them; a mismatch names both (F85). Policy **warnings** (F68 `warn`, F74's shared recipient, an unused rule) are printed with the verdict and never fail it. Skipped, and said so, when no operator signers file exists. | F14 check 8, F42, F43, F62 |
| `line-endings` | Also seals, approvals, `policy.yaml`, and `.sig` files | F14 check 10 |
| `pairing` | Every SOPS file has exactly one of `.mint` or `.seal`; every `.mint`, `.seal` and `.accept` has its file | F14 check 1 |
| `seal` | **New**: every seal parses strictly ([seal-format.md](seal-format.md)) | F72, N3 |
| `approval` | **New**: every approval parses strictly ([approval-format.md](approval-format.md)) | F83, N3 |
| `signature` | Also: seal and approval signatures, by operator keys only, at their signed times | F14 check 2, F70 |
| `parse` | Sealed dotenv files may hold encrypted comment lines; non-dotenv files' SOPS metadata is read through SOPS's stores | F14 check 5, research R7, R8 |
| `content-hash` | Also seals (dotenv: F65; other formats: whole file) | F14 check 3, F72 |
| `recipients` | Also sealed files of every format | F14 check 4 |
| `names` | Also: a sealed dotenv file's names equal its seal's `names` | F14 check 6 |
| `rotation` | A forbidden secret given new content passes with a matching approval from a base operator key (research R12) | F14 check 7, F46, F83 |

When `.sops.yaml` changes under the exception, check 4 uses the **changed** `.sops.yaml`, and
F82's "previous `.sops.yaml`" hint compares against the base's.

## Summary and JSON

- An approved change to a forbidden secret is listed first, before deleted forbidden secrets, as
  `ROTATED (rotation: forbidden, approved: <reason>)`.
- Sealed files appear in the summary by path: `added`, `changed` (new content with a valid
  seal), `rekeyed`, `moved`, `deleted`.
- JSON (still `mintmark-verify/v1`; fields only added):
  - each change gains `"sealed": true|false` and `"approval": {"reason": "…", "accepted_at": "…"}`
    or `null`; for a sealed file `minted_for`, `name`, `service`, `rotation` and `minted_by` are
    `null`;
  - `kind` gains `changed` (sealed files only);
  - the top level gains `"operator_check": "done" | "skipped"` and `counts` gains `seals` and
    `approvals`;
  - the top level gains `"trust_changes"`: the trust files accepted under F59's signed exception
    (`[]` when none; `null` without `--base` or when the run failed before that check finished). The text output lists them in a prominent
    "TRUST FILES CHANGED" block after the summary (issue #20).
- `--signed-by --json` prints
  `{"format": "mintmark-signed-by/v1", "fingerprint": "…", "files": [{"path": "…", "kind": "policy|sops-config|seal|approval", "verifies": true}]}`.
