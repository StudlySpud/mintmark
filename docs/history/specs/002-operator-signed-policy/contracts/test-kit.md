# Local test kit (`examples/local/`)

What the kit's script makes in this milestone (section 14, FR-030, User Story 7). It grows with
later milestones: the compose file and a running minter arrive in milestone 4.

## Command

```text
examples/local/setup.sh [--fresh] <dir>
```

- `<dir>` must not be inside an existing Git checkout. The script writes nothing outside it.
- If `<dir>` already holds a kit, the script refuses (exit 1) unless `--fresh`, which deletes
  `<dir>` and starts again. It never deletes a directory that does not hold its marker file.
- Needs on `PATH`: `age-keygen` (age 1.4.0 or later), `ssh-keygen`, `sops`, `git`, `mintmark`.
  A missing or too old tool fails before anything is written, naming it.

## What it makes

```text
<dir>/
├── .mintmark-local-kit          marker file
├── keys/                        throwaway keys, mode 0700; never committed anywhere
│   ├── app-host-01.age  app-host-02.age  lab-host.age   host age identities
│   ├── operator.age  master.age                         operator and offline master age identities
│   ├── operator  operator.pub                           operator SSH key (plain ed25519, no passphrase)
│   └── minter-signing  minter-signing.pub               the minter's signing key, for milestone 4 to use (F31)
├── data/operator_signers        a minter data directory trusting the operator key
├── hosts/<host>/operator_signers  what each host would pin (trust add-operator)
├── env.sh                       exports SOPS_AGE_KEY_FILE (operator) and MINTMARK_OPERATOR_KEY
└── repo/                        a Git repository, one commit
    ├── .sops.yaml  .sops.yaml.sig
    ├── .mintmark/policy.yaml  policy.yaml.sig  operator_signers  allowed_signers
    ├── .gitignore  .gitattributes          as section 8 items 4 and 8
    └── hosts/<host>/.env.sops  .env.sops.seal   one sealed hand-written file per host, fake values
```

- Age keys are post-quantum (`age-keygen` 1.4.0 default). Each host's `.sops.yaml` rule covers
  `^hosts/<host>/.*` and lists the host's key, the operator's and the master key (section 8 item 1).
- The policy has `app-host-01` and `app-host-02` as `sops_config` hosts and `lab-host` inline, with
  both operator recipients, so `policy check` passes with no warnings.
- Everything signed is signed by running `mintmark sign` and `mintmark seal` with the kit's own
  operator key: the kit uses the real path, nothing else (section 14, "No shortcuts").
- The minter's signing key is generated now, as section 14 lists, so `.mintmark/allowed_signers`
  can hold its line (principal `mint-01`, namespace `mintmark/v1`) and `verify` can run. Nothing
  is signed with it in this milestone: no minted file or receipt is made until the minter exists
  (spec clarification, issue #19). It is a different key from the operator's (invariant 7).
- Fake values are obviously fake (`fake-smtp-password-app-host-01`).

## Done when

`mintmark verify` passes in `<dir>/repo`, and `mintmark policy check --data-dir <dir>/data` passes
with both signatures checked. A Go test runs the script in a temporary directory and checks both.
