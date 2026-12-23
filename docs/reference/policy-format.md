# Policy format (`policy.yaml`, `policy.yaml.sig`)

The exact grammar of the operator-signed policy, and
the checks every reader applies. `mintmark policy check`, `mintmark sign`, `rekey`, `move`,
`verify` (check 8) and, from milestone 4, the minter all parse it with the same code
(`internal/policy`) and apply the same checks.

## Where it lives

`.mintmark/policy.yaml` at the repository root, with `.mintmark/policy.yaml.sig` beside it.
Commands read it there unless given `--policy <file>`; the workstation commands (`policy check`,
`sign`, `rekey`, `move`) also read `MINTMARK_POLICY`, and `verify` never does. The signature is
always `<policy file>.sig`. Every command prints the policy path it used.

## File

- UTF-8, LF line endings (a CR anywhere fails), at most 1 MiB, one YAML document.
- **Refused** wherever they appear, with the line named: anchors (`&`), aliases (`*`), merge keys
  (`<<`), explicit tags (`!!str`, `!custom`), flow or block scalars where a mapping or sequence is
  expected and the reverse, a second document, and duplicate keys.
- Comments (`#`) and blank lines are allowed: the file is written by a person.
- Booleans are exactly `true` or `false`. Strings may be plain, single- or double-quoted.

## Top-level keys

Exactly these keys, in any order. Any other key fails, naming it.

| Key | Required | Type | Default | Rule |
|---|---|---|---|---|
| `repository` | yes | string | | the repository this policy belongs to, exactly as its host shows it, such as `acme/app` or `acme/.github`: 2 to 8 `/`-separated segments of `[A-Za-z0-9_.][A-Za-z0-9._-]*` (each at most 100 bytes, never `.` or `..`), at most 255 bytes; compared exactly, case included; written once by the operator, and again after a rename |
| `serial` | yes | integer | | 1 to 9007199254740991, plain; set by `mintmark sign` and `rekey`, one more each time |
| `sops_config_sha256` | yes | string | | 64 lowercase hex, unquoted: SHA-256 of the `.sops.yaml` signed with the policy; set by `mintmark sign` and `rekey` |
| `output` | yes | mapping | | see below |
| `require_service_prefix` | no | bool | `true` | a minted variable's name must start with its service's name in capitals and `_` (`MYAPP_` for `myapp`) |
| `sops_config_file` | if any host uses `sops_config` | string | | absolute path, at most 4096 bytes, no NUL; the path **inside the minter's container**; only the minter reads it |
| `allow_classic_recipients` | no | bool | `false` | accept classic X25519 age recipients beside post-quantum ones; off, every recipient must be post-quantum |
| `operator_recipients` | no | sequence of strings | `[]` | 0 to 16 age recipients, no duplicates |
| `operator_recipient_check` | no | string | `error` | `error` or `warn` |
| `hosts` | yes | mapping | | 1 to 256 hosts |

### `output`

| Key | Required | Type | Default | Rule |
|---|---|---|---|---|
| `path_template` | yes | string | | see below |
| `unencrypted_suffixes` | no | sequence of strings | `["_unencrypted"]` | 0 to 8 entries, each `^[A-Za-z0-9_]{1,64}$`, no duplicates |

**`path_template`**: a relative path, at most 512 bytes, of segments separated by `/`. It
contains `{host}`, `{service}` and `{name}` exactly once each, ends with `{name}.env.sops`, and is
otherwise made of `[a-z0-9._-]` and `/`. No empty segment, no `.` or `..` segment, no leading or
trailing `/`. `{host}` and `{service}` each fill a whole segment.

### `hosts`

Each key is a host name, `^[a-z0-9][a-z0-9.-]{0,62}$`. Each value is a mapping with
exactly one key, `recipients`, whose value is either:

- the string `sops_config`: recipients come from `.sops.yaml`; or
- a sequence of 1 to 64 age recipients, no duplicates (inline).

### Age recipients

A recipient is a string, at most 4 KiB (a post-quantum one is about 1,960 characters),
parsed with SOPS's age package and classified as in milestone 2: `age1pq1…`
post-quantum, `age1…` classic, anything else refused.

## Checks

Applied after the grammar, in this order, against the repository's `.sops.yaml` (or
`--sops-config`), never against `sops_config_file`. Errors fail the policy; warnings are printed
and do not.

| # | Check | Outcome |
|---|---|---|
| 1 | Every recipient, inline or in a matched `.sops.yaml` rule, is a native age recipient | error, naming host and recipient |
| 2 | Each host's recipients: inline, or the rule `.sops.yaml` gives the host's **sample path** (the template with `{host}`, `{service}` = `sample`, `{name}` = `SAMPLE_NAME`); a `sops_config` host whose sample path matches no rule fails | error, naming the host and the sample path |
| 3 | An inline host's list equals what `.sops.yaml` gives its sample path | error, naming the host and the differing recipients |
| 4 | With `allow_classic_recipients: false`, no host has a classic recipient, including in a mix | error, naming host and recipient |
| 5 | Each host has at least one of `operator_recipients` | `error` under `operator_recipient_check: error`, a warning under `warn`, naming the host |
| 6 | No two hosts have identical recipient sets | error, naming both hosts |
| 7 | No recipient outside `operator_recipients` belongs to two hosts | warning, naming the hosts and the recipient |
| 8 | Every `.sops.yaml` rule matches at least one host's sample path; no rule gives a host's path with another host's name as its service other recipients than the host's own (the shape of a rule that catches other hosts' paths, such as `app-host-02/` or `^.*app-host-02/`); and every `path_regex` starts with `^` | warning, naming the rule's `path_regex` (and the hosts) |
| 9 | `.sops.yaml`'s SHA-256 equals `sops_config_sha256` | error, saying to sign the two together |

A host's recipients are those of its sample path, for every file of the host. The minter
encrypts a file only when `.sops.yaml` gives the file's own path that same set, and refuses the
request otherwise (`403 host_not_permitted`, the cause in its log), so the service and names a
request chooses cannot steer a file to another rule's keys. `verify` (check 4) holds every secret
file under a host's directory (the template up to `{host}/`, at any depth) to that host's
recipients in the same way.

Where there is an expected repository (`verify --repository`, the minter's `repository`), the
policy's `repository` must equal it exactly, or the policy is refused. `policy check` has
none: it prints the policy's `repository` and `serial`. A policy that is not signed yet, or was
edited since, is checked as `mintmark sign` will write it, saying so, so check 9 only fails a
signed policy.

`policy check` reports **every** error and warning it finds, not only the first, so an operator
fixes a policy in one pass.

## Order

Signed policies are ordered by `serial`, so an older signed pair (policy and `.sops.yaml`)
cannot be restored from history:

- **`verify --base`**: when a change edits the policy (allowed in a change only when signed by an operator key the base trusts), its
  `serial` must be greater than the base's, else `"policy serial N is not greater than the
  base's M: an older policy may have been restored"`. When the base has no policy (first
  setup), any serial passes. A base policy that does not parse, or is a symbolic link, fails;
  so does a `--policy` outside the repository, which has no base to compare with.
- **The minter** keeps `policy-state.json` in its data directory
  ([mintmark-config.md](mintmark-config.md)): the serial and SHA-256 of the last policy it
  accepted. With no record it accepts the policy and logs `policy_serial_first`; a lower serial,
  or the same serial with other bytes, leaves it not ready; a higher one is accepted and
  recorded. `token create` reads the record the same way and never writes it.
- **Writing them**: `mintmark sign` given the policy sets `serial` to the current value plus 1
  (1 when the key is missing) and `sops_config_sha256` to the hash of the `.sops.yaml` it signs
  alongside, rewriting only those two lines (or appending them after the last top-level key),
  keeping their comments and every other byte, and leaving `repository` as written. It shows
  both in its plan. Given `.sops.yaml` without the policy, it refuses. `mintmark rekey` always
  does both.

## Signature

`policy.yaml.sig` is the armored SSH signature (as `ssh-keygen -Y sign` writes it, milestone 2's
layout) over the **whole** `policy.yaml` file, namespace **`mintmark-policy/v1`**, by an operator
key ([operator-signers.md](operator-signers.md)). The policy carries no signed time, so key
validity (`valid-after`, `valid-before`) is checked at the current time. `.sops.yaml.sig` is the
same over `.sops.yaml`, namespace **`mintmark-sops/v1`**.

Checked by hand, the signer's name found from the signature since the file carries none:

```bash
ssh-keygen -Y verify -f .mintmark/operator_signers \
  -I "$(ssh-keygen -Y find-principals -f .mintmark/operator_signers -s .mintmark/policy.yaml.sig)" \
  -n mintmark-policy/v1 -s .mintmark/policy.yaml.sig < .mintmark/policy.yaml
```

## Example

Every key, as the operator writes it. [First setup](../operator-guide.md#first-setup) has a shorter
one to copy, with the lines to change marked. `mintmark sign` adds `serial` and
`sops_config_sha256` when it signs: do not write them yourself.

```yaml
repository: acme/infra                     # this repository, as its Git host names it
output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
  unencrypted_suffixes: ["_unencrypted"]   # names ending with these are refused

require_service_prefix: true               # names must start with SERVICE_

sops_config_file: /repo/.sops.yaml         # needed only by hosts using sops_config

allow_classic_recipients: false            # classic X25519 keys refused

operator_recipients:                       # your age public keys, as in .sops.yaml; never your SSH operator key
  - age1pq1examplepcxxxxxxxx...            # workstation
  - age1pq1examplemasterxxxx...            # offline master key
operator_recipient_check: error            # or warn

hosts:                                     # no two may have identical recipients
  app-host-01:
    recipients: sops_config
  app-host-02:
    recipients: sops_config
  lab-host:                                # only if a host's keys are not in .sops.yaml: most need none
    recipients:
      - age1pq1examplepublickeyxxxxxxxx...  # a real one is about 1,960 characters
      - age1pq1examplepcxxxxxxxx...
      - age1pq1examplemasterxxxx...
```
