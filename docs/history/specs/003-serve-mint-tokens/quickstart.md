# Quickstart: minting against the local test kit

A hand walk-through of milestone 4 against the built binary (AGENTS.md step 4). Contracts:
[mint-api.md](contracts/mint-api.md), [mintmark-config.md](contracts/mintmark-config.md),
[token-commands.md](contracts/token-commands.md), [test-kit.md](contracts/test-kit.md).

## Prerequisites

`scripts/install-tools.sh` (sops 3.13.3, age 1.4.0), `ssh-keygen`, `git`, `curl`, `jq`, Go as in
`go.mod`. Docker only for part 6.

```bash
go build -o "$HOME/bin/mintmark" ./cmd/mintmark
examples/local/setup.sh --fresh /tmp/kit && cd /tmp/kit && . ./env.sh
```

Expected: milestone 3's kit, plus `minter/`, `compose.yaml`, `minter.sh`; `minter/token` holds a
token; `repo/.mintmark/policy.yaml` has `serial: 1` and a `sops_config_sha256`.

## 1. Start the minter and pin its key

```bash
./minter.sh start
curl -s http://127.0.0.1:8787/v1/signing-key | jq .
mintmark signing-key show --config minter/mintmark.yaml --data-dir minter/data
```

Expected: the log has `ready` with serial 1; both commands show the same fingerprint, which is the
one in `repo/.mintmark/allowed_signers`.

## 2. Mint with `curl`

```bash
curl -s -X POST http://127.0.0.1:8787/v1/mint \
  -H "Authorization: Bearer $(cat minter/token)" -H 'Content-Type: application/json' \
  -d '{"host":"app-host-02","service":"myapp","secrets":[
       {"name":"MYAPP_JWT_SECRET","type":"base64","bytes":32,"rotation":"allowed"},
       {"name":"MYAPP_DATA_KEY","type":"base64","bytes":32,"rotation":"forbidden",
        "comment":"Encrypts stored files."}]}' > /tmp/mint.json
jq -r '.files[] | .path' /tmp/mint.json
cd repo
jq -c '.files[]' /tmp/mint.json | while read -r f; do
  p=$(jq -r .path <<<"$f"); mkdir -p "$(dirname "$p")"
  jq -j .file <<<"$f" > "$p"; jq -j .receipt <<<"$f" > "$(jq -r .receipt_path <<<"$f")"
done
mintmark verify && git add -A && git commit -qm "mint myapp secrets" && mintmark verify --base HEAD~1 --repository local/infra
SOPS_AGE_KEY_FILE=../keys/app-host-02.age sops decrypt --input-type dotenv --output-type dotenv \
  hosts/app-host-02/secrets/myapp/MYAPP_JWT_SECRET.env.sops | sed 's/=.*/=<value>/'
cd ..
```

Expected: `201`; two paths under `hosts/app-host-02/secrets/myapp/`; `verify` passes both ways,
listing two new minted files; the decrypted file is one line `MYAPP_JWT_SECRET=<value>`.

## 3. Refusals

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8787/v1/mint      # 401
curl -s -X POST http://127.0.0.1:8787/v1/mint -H "Authorization: Bearer $(cat minter/token)" \
  -H 'Content-Type: application/json' -d '{"host":"nope","service":"myapp","secrets":[]}' | jq .
grep -c 'MYAPP' minter/serve.log   # names only: no value appears (compare with part 2's decrypt)
```

Expected: `401`; a `400 invalid_request` naming `secrets` (checked before the host); the log has
names and hashes only.

## 4. Tokens and the emergency stop

```bash
mintmark token create --name typo-test --hosts app-hots-01 --config minter/mintmark.yaml \
  --policy repo/.mintmark/policy.yaml --sops-config repo/.sops.yaml \
  --data-dir minter/data                                                # refused: not in policy
mintmark token list --data-dir minter/data
mintmark token revoke --all --yes --data-dir minter/data
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8787/v1/mint \
  -H "Authorization: Bearer $(cat minter/token)" -H 'Content-Type: application/json' -d '{}'   # 401
```

Then issue a new token with `token create --name agent-local-2 --hosts
app-host-01,app-host-02,lab-host …` and use it for part 5.

## 5. The runbooks of issue #19

Walk, exactly as written in `docs/operator-guide.md`, against `repo/`:

1. **Moving a service**: move `myapp` (with its `rotation: forbidden` `MYAPP_DATA_KEY`) from
   `app-host-02` to `app-host-01`. Expected: `verify --base` reports both files as moved, with
   `minted_for: app-host-02`.
2. **Approving a forbidden rotation**, as far as CI: re-mint `MYAPP_DATA_KEY` for its new host
   with `curl` (in place of `mintmark mint`, milestone 6), write it over the moved file, and run
   `verify --base`: it fails, naming the forbidden secret (the new receipt names `app-host-01`,
   the moved one `app-host-02`, and the new file replaces the moved one). Then run
   `mintmark accept` and `verify --base` again. Expected: passes, listing the approved change
   first with its reason.

Record every step that did not work as written, fix the runbook, and close issue #19.

## 6. A restored older policy, and the container

```bash
./minter.sh stop
cd repo && cp .mintmark/policy.yaml /tmp/p1 && cp .mintmark/policy.yaml.sig /tmp/p1.sig
mintmark sign .mintmark/policy.yaml .sops.yaml && git commit -qam "policy serial 2" && cd ..
./minter.sh start && ./minter.sh stop                                    # records serial 2
cp /tmp/p1 repo/.mintmark/policy.yaml && cp /tmp/p1.sig repo/.mintmark/policy.yaml.sig
./minter.sh start; grep not_ready minter/serve.log                       # serial 1 < 2: refused
(cd repo && git checkout -- .mintmark) && ./minter.sh stop
./container.sh up && curl -s http://127.0.0.1:8788/v1/signing-key | jq .fingerprint
```

Expected: the restored policy leaves the minter not ready, naming the serials; `verify --base` on a
commit restoring it fails the same way. The container starts read-only as user 65532 with its own
signing key, which `container.sh up` pins as `mint-02`; a mint through it on port 8788, with the
token in `minter/container-token`, passes `verify` (CI's image job runs this part).

## As walked (2026-12-14)

Parts 1 to 6 were walked against the built binary; part 6's container in CI's image job, since
the walk had no Docker. Corrections made: `sops decrypt` needs `--output-type dotenv` as well;
`token create` against the kit needs `--sops-config repo/.sops.yaml` (the kit's policy names the
container's path); part 6 uses `container.sh`. One defect found and fixed: a re-mint after a
move made a new receipt identity at the moved file's path, and `verify --base` listed it as a
deletion and an unrelated addition, so a `rotation: forbidden` secret could be replaced without
an approval, and `accept` refused to approve it. `verify` now treats it as a rotation, and a kit
test covers it. `token list` shows `last used: never` until the minter writes its usage record
(at most once a minute, and at shutdown), as the contract says.
