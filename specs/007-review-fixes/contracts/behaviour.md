# Contract: changed behaviour

Wording may be polished in implementation; the facts each message gives may not be dropped.

## `mintmark render`

**Nothing in scope, unknown to the ledger**: exit 2, check `scope`. No decryption; the `.env` and
ledger unchanged. With `--init-ledger`, no ledger is created (its folder and lock file may be).

```text
mintmark render: ERROR hosts/app-host-01: no secret file here belongs to the service myap, and this host has never deployed one for it
  hint: check --service and --dir. Services with minted files here: myapp, mailer. If the service has no secrets, remove render from its deploy
nothing was written: the previous .env and ledger are unchanged
```

Without `--service`, the detail says the folder holds no dotenv secret file.

**Only included files in scope**: exit 0, with a note on standard error:

```text
note: no minted file here belongs to the service mailer: only the included files were written. Services with minted files here: myapp
```

When no service has minted files there, the note says so.

**A path the ledger cannot record**: exit 2, check `ledger`, naming the file (quoted) and the rule,
before decrypting.

**Suggested commands** (`mintmark accept`, `mintmark ledger accept`, `mintmark edit`, and in `verify` and
the operator commands `mintmark seal` and `mintmark index`): paths and names are
quoted for a shell where they need it.

**The next ledger cannot be read back, or is too large**: exit 2, check `ledger`; nothing written.

**The `.env` cannot be written after the ledger was saved**: exit 2, check `out`. The lines for
absent, retired and dropped entries, then:

```text
the ledger was saved and records this deploy, but <out> was not written: any previous one is unchanged.
Fix the cause, then render the same revision again.
```

**`--json`**: adds `notes` and `ledger_saved` ([data-model.md](../data-model.md#render-outcome)).

## `mintmark ledger accept`

A ledger that could not be read back is not written: exit 2, and the previous one stays.

## `mintmark move`

**Shared destination**: exit 1, before confirmation, also with `--dry-run`:

```text
refused: hosts/app-host-02/secrets/myapp/config.yaml: its destination hosts/app-host-03/secrets/myapp/config.yaml is also the destination of hosts/app-host-01/secrets/myapp/config.yaml: move or rename one of them first
Nothing was moved.
```

**Destination taken since the plan was made**: exit 1; that source and the file at the destination are
unchanged. The message says which files were already moved, and to move or remove the file in the way
before running `move` again.

**Interrupted with no source left**: names `mintmark verify` and, before it, `mintmark index` with the
folder of every index the move would have updated or created. With no such index, only `verify`.

**Source missing, or holding no secret file**: exit 2 as today, adding that an interrupted move may
already have moved it: run `mintmark index` (which rewrites every index there is; left out when the
repository has none), then `mintmark verify`.

## `mintmark accept`

A path an approval cannot hold: exit 2 before asking for a signature; nothing written.

## Token commands and the secrets index

A store or index that would be too large to read is not written; the command fails and says so.

## Documents to change

| Document | Change |
|---|---|
| `docs/how-it-works.md`, *Deploy* | the ledger is saved first, then the `.env`; what a failure between them leaves |
| `docs/reference/render.md` | steps 4, 5 and 8; output; `--json`; exit statuses |
| `docs/reference/ledger-format.md` | the path rule; the size limit |
| `docs/reference/approval-format.md` | the path rule |
| `docs/reference/operator-commands.md` | `move` refusals; *Resuming* |
| `docs/reference/index-format.md`, `token-commands.md` | the size limits when writing |
| `docs/operator-guide.md` | *If this happens* entries and *Deploying with render*: the empty scope, the note, a failed `.env` write |
| `render --help` | what a failure leaves |
| `CHANGELOG.md` | *Unreleased* |
