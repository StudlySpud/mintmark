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
SOPS_AGE_KEY_FILE=../keys/app-host-02.age sops decrypt --input-type dotenv \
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
  --policy repo/.mintmark/policy.yaml --data-dir minter/data          # refused: not in policy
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
2. **Approving a forbidden rotation**, as far as CI: re-mint `MYAPP_DATA_KEY` with `curl` (in
   place of `mintmark mint`, milestone 6), write it over the old file, run `mintmark accept`, and
   `verify --base`. Expected: passes, listing the approved change first with its reason.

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
docker compose up -d --build && curl -s http://127.0.0.1:8787/v1/signing-key | jq .fingerprint
```

Expected: the restored policy leaves the minter not ready, naming the serials; `verify --base` on a
commit restoring it fails the same way. The container starts read-only as user 65532, answers with
the same fingerprint, and a mint through it (part 2's `curl`) passes `verify`.
