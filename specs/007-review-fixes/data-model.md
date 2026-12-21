# Data model: Independent review fixes

No format gains or loses a field, and no version changes.

## Repository path

Used by the ledger's `path`, a hand acceptance's `identity` for a sealed file, and an approval's
`path`.

| Rule | Value |
|---|---|
| Encoding | valid UTF-8, no control characters |
| Length | 1 to 4096 bytes |
| Shape | relative; segments separated by `/`; none empty, `.` or `..` |

An approval cannot hold a path that starts with a space, because its `key: value` line cannot, nor one
with an invisible format character (added in implementation: the operator reads the path before signing
it, and such a character can make it read as another). `accept` refuses both before signing.

## Ledger

- **Entry**: unchanged but for the path rule above.
- **Size**: at most 8 MiB, now checked when writing as well as when reading.
- **Transition**: a new ledger replaces the old one only when reading it back gives the same content.
  Otherwise the old one stays.

## Move plan

- **Item**: a source, its destination, its companions, and whether the destination already holds this
  same secret from an interrupted run.
- **Rule**: a destination or companion path belongs to at most one item.

## Render outcome

| Scope | Ledger covers the folder and service | `--include` files | Outcome |
|---|---|---|---|
| Minted files match | either | either | Deploys |
| No minted file matches | either | in scope | Deploys, with a note |
| Nothing | yes, any status | none | Deploys an empty `.env` |
| Nothing | no | none | Refused, exit 2; nothing written |

Without `--service`, "matches" means any dotenv secret file under `--dir`.

| Field added to `--json` | Meaning |
|---|---|
| `notes` | the notes text output prints, `[]` when none |
| `ledger_saved` | whether this run saved the ledger: true with result `error` only when the `.env` could not be written |
