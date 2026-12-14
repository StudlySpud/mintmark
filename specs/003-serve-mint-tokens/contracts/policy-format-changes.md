# Contract: policy format changes (F86)

Changes to `docs/reference/policy-format.md` (milestone 3). Everything else there stands.

## Three new required top-level keys

| Key | Required | Type | Rule |
|---|---|---|---|
| `serial` | yes | integer | plain YAML integer, 1 to 9007199254740991, no sign, no leading zero, no `_` |
| `sops_config_sha256` | yes | string | 64 lowercase hex: SHA-256 of the exact bytes of the `.sops.yaml` signed with the policy |
| `repository` | yes | string | the repository the policy belongs to: 2 to 8 `/`-separated segments, each `^[A-Za-z0-9_.][A-Za-z0-9._-]{0,99}$` and never `.` or `..`, at most 255 bytes; compared exactly, case included |

A policy without `serial` or `sops_config_sha256` fails to parse, naming the key, with the hint
`"sign the policy again with mintmark sign, which sets it"`; without `repository`, with `"name the
repository this policy belongs to, such as repository: acme/app, then sign it with mintmark
sign"`. There is no grammar without these keys and no upgrade path: nothing was deployed before
them.

## Checks

- **Every reader** (`policy check`, `verify` check 8, `token create`, `serve`): `.sops.yaml`'s
  SHA-256 must equal `sops_config_sha256`, else: `".sops.yaml does not match the policy's
  sops_config_sha256: sign them together (mintmark sign .mintmark/policy.yaml .sops.yaml)"`.
- **Repository**: the policy's `repository` must equal the expected one, else: `"the policy is
  for repository X, not Y: a signed policy cannot be copied from another repository"`. The
  expected repository never comes from the change: `verify` takes it from `--repository`
  (required with `--base`; CI passes `"$GITHUB_REPOSITORY"`), `serve` and `token create` from
  `repository` in `mintmark.yaml` ([mintmark-config.md](mintmark-config.md)). `policy check` has
  no expected repository and prints the policy's `repository` and `serial`.
- **`verify --base`**, under F59's signed exception, when the policy changed: new `serial` > base
  `serial`, else: `"policy serial N is not greater than the base's M: an older policy may have
  been restored"`. When the base has no policy (first setup), any serial passes. A base policy
  that does not parse, or is a symbolic link, fails; so does a policy given with `--policy`
  outside the repository, which has no base to compare with.
- **`serve`**: research R4.

## Writing them

`mintmark sign` given the policy sets `serial` to the current value + 1 (1 when the key is
missing) and `sops_config_sha256` to the hash of the `.sops.yaml` it signs alongside, rewriting
only those two lines (or appending them after the last top-level key when missing), keeping any
comment on them and every other byte, and leaving `repository` as the operator wrote it, shows both in
its plan, then signs the policy and `.sops.yaml`. Given `.sops.yaml` without the policy, it
refuses. `mintmark rekey` always does both.
