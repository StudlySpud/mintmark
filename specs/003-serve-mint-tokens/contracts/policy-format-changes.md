# Contract: policy format changes (F86)

Changes to `docs/reference/policy-format.md` (milestone 3). Everything else there stands.

## Two new required top-level keys

| Key | Required | Type | Rule |
|---|---|---|---|
| `serial` | yes | integer | plain YAML integer, 1 to 9007199254740991, no sign, no leading zero, no `_` |
| `sops_config_sha256` | yes | string | 64 lowercase hex: SHA-256 of the exact bytes of the `.sops.yaml` signed with the policy |

A policy without either fails to parse, naming the key, with the hint `"sign the policy again
with mintmark sign, which sets it"`.

## Checks

- **Every reader** (`policy check`, `verify` check 8, `token create`, `serve`): `.sops.yaml`'s
  SHA-256 must equal `sops_config_sha256`, else: `".sops.yaml does not match the policy's
  sops_config_sha256: sign them together (mintmark sign .mintmark/policy.yaml .sops.yaml)"`.
- **`verify --base`**, under F59's signed exception, when the policy changed: new `serial` > base
  `serial`, else: `"policy serial N is not greater than the base's M: an older policy may have
  been restored"`. When the base has no policy (first setup), any serial passes.
- **`serve`**: research R4.

## Writing them

`mintmark sign` given the policy sets `serial` to the current value + 1 (1 when the key is
missing) and `sops_config_sha256` to the hash of the `.sops.yaml` it signs alongside, rewriting
only those two lines (or appending them after the last top-level key when missing), shows both in
its plan, then signs the policy and `.sops.yaml`. Given `.sops.yaml` without the policy, it
refuses. `mintmark rekey` always does both.
