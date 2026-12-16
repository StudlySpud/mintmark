# Quickstart: Operator-signed policy, seals, approvals and the operator commands

The by-hand walk-through for this milestone, run against the built binary (AGENTS.md, step 4).
It exercises the real path end to end on one machine, with the local test kit and no real
infrastructure. Contracts: [contracts/](contracts/). Expected results are stated after each step.

## Prerequisites

- `scripts/install-tools.sh` run (adds `age` 1.4.0 in this milestone, research R14); `sops`
  3.13.3, `ssh-keygen`, `git`, `age-keygen` on `PATH`.
- `go build -o "$HOME/.local/bin/mintmark" ./cmd/mintmark` (or anywhere on `PATH`).
- Optional: a FIDO2 security key, for step 9.

## 1. Make the kit

```bash
examples/local/setup.sh /tmp/mm-kit
. /tmp/mm-kit/env.sh && cd /tmp/mm-kit/repo
mintmark verify
mintmark policy check --data-dir /tmp/mm-kit/data
```

Expected: `verify` passes (sealed files only, `operator_check: done`); `policy check` lists three
hosts, no warnings, both signatures valid. Running `setup.sh /tmp/mm-kit` again refuses.

## 2. A broken policy is caught before signing

Copy `.mintmark/policy.yaml`, give `lab-host` exactly `app-host-01`'s recipients, run
`mintmark policy check --policy <copy>`.
Expected: exit 1, both hosts named (F74). Try a classic `age1…` key, an unknown field, and a host
without an operator recipient under `error` and `warn`: each reported as the contract says.

## 3. Seals

```bash
EDITOR=vi mintmark edit hosts/app-host-02/.env.sops     # add FAKE_VENDOR_TOKEN=fake-123
mintmark verify
```

Expected: the seal is rewritten; `verify` passes. Edit again changing nothing: file and seal
unchanged. Then change the file with plain `sops edit` and run `verify`: fails on the content
hash, naming the file. `mintmark seal hosts/app-host-02/.env.sops` fixes it.

Encrypt a YAML file under `hosts/lab-host/` with `sops encrypt -i`; `verify` fails (pairing);
`mintmark seal --all` lists exactly that file and seals it; `verify` passes.

## 4. CI accepts a signed re-key, refuses an unsigned one

```bash
git add -A && git commit -qm sealed
git switch -c rekey
age-keygen -o /tmp/mm-kit/keys/app-host-02.new.age
# replace app-host-02's key in .sops.yaml with the new public key
mintmark rekey            # plan, confirm, one touch per non-dotenv sealed file
git add -A && git commit -qm rekey
mintmark verify --base main
```

Expected: the plan names app-host-02's added and removed recipient and its files; `verify --base`
passes and lists the files as re-keyed; the F82 reminder is printed. Running `rekey` again:
"nothing to re-key". Now reset, make the same `.sops.yaml` edit, commit it without signing:
`verify --base main` fails with "trust file changed", naming `.sops.yaml`.

## 5. Inline host re-key signs the policy too

Put a new key for `lab-host` in both the policy and `.sops.yaml`, run `mintmark rekey`.
Expected: the plan says both files will be signed; afterwards `verify` (check 8) passes.

## 6. A policy change in CI

On a branch, add a host `app-host-03` to the policy and a `.sops.yaml` rule for it, sign both with
`mintmark sign .mintmark/policy.yaml .sops.yaml`, commit, `verify --base main`.
Expected: passes. Repeat with `app-host-03` given `app-host-01`'s recipients: `sign` refuses
(policy check). Commit the policy unsigned: `verify --base main` fails on the trust file.

## 7. Interrupted re-key resumes

Start `mintmark rekey` with two non-dotenv sealed files affected and interrupt it (Ctrl-C) after the
first touch. Run `verify`: it fails on the second file's seal. Run `mintmark rekey` again.
Expected: it finishes; `verify` passes.

## 8. Operator key lifecycle

```bash
ssh-keygen -t ed25519 -N '' -f /tmp/mm-kit/keys/operator2
mintmark trust add-operator --out .mintmark/operator_signers "$(cat /tmp/mm-kit/keys/operator2.pub)"
mintmark operator-key add --data-dir /tmp/mm-kit/data "$(cat /tmp/mm-kit/keys/operator2.pub)"
mintmark sign --key /tmp/mm-kit/keys/operator2 .mintmark/policy.yaml .sops.yaml
mintmark sign --key /tmp/mm-kit/keys/operator2 --all-seals --all-approvals
mintmark verify --signed-by "$(ssh-keygen -lf /tmp/mm-kit/keys/operator.pub | cut -d' ' -f2)"
```

Expected: after re-signing, the old key's `--signed-by` list is empty; every seal's `sealed_at` and every approval's
`accepted_at` is unchanged; `policy check --data-dir /tmp/mm-kit/data` passes at every step. Add
`valid-before="<now>Z"` to the old key's line: an older seal by it still verifies, a seal made
after that time does not. Put the operator key in `.mintmark/allowed_signers` too: `verify` exits
2 naming its fingerprint.

## 9. A security key (if one is to hand)

`ssh-keygen -t ed25519-sk -f /tmp/mm-kit/keys/op-sk`, add it as in step 8, then
`mintmark seal --key /tmp/mm-kit/keys/op-sk.pub hosts/lab-host/.env.sops`.
Expected: `ssh-keygen` asks for a touch; `verify` accepts the seal.

## 10. No value, no private key

Across steps 3 to 9: the fake values never appear in any `mintmark` output, and `--help` on each
command names its runbook in the operator guide.

## Deferred to milestone 4 (issue #19)

The runbooks for moving a service (`mintmark move`) and approving a forbidden change
(`mintmark accept`) need minted files, so they are walked by hand once the kit has a minter.
Their behaviour is covered now by the automated tests.
