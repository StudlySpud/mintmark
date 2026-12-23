# The host ledger, `ledger.json`

What a deploy host remembers between deploys, so that a forbidden secret cannot change and no
secret can roll back without someone noticing. Replaceable state: `mintmark ledger init` (or `render --init-ledger`) starts a
new one on a rebuilt host.

```json
{
  "version": 1,
  "entries": [
    {
      "kind": "minted",
      "name": "MYAPP_DATA_KEY",
      "minted_for": "app-host-01",
      "service": "myapp",
      "path": "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops",
      "content_sha256": "9f2c...e41a",
      "rotation": "forbidden",
      "signed_at": "2026-12-06T09:10:11Z",
      "newest_signed_at": "2026-12-06T09:10:11Z",
      "status": "present",
      "changed_at": "2026-12-15T10:00:00Z",
      "how": "deployed"
    },
    {
      "kind": "sealed",
      "path": "hosts/app-host-02/.env.sops",
      "content_sha256": "41d0...7be2",
      "signed_at": "2026-12-06T09:10:11Z",
      "newest_signed_at": "2026-12-06T09:10:11Z",
      "status": "present",
      "changed_at": "2026-12-15T10:00:00Z",
      "how": "deployed"
    }
  ],
  "accepted_by_hand": [
    {"identity": "MYAPP_DATA_KEY", "from_sha256": "9f2c...e41a", "to_sha256": "77ab...0c19", "accepted_at": "2026-12-15T10:05:00Z"}
  ]
}
```

| Field | Rule |
|---|---|
| `version` | exactly `1` |
| `kind` | `minted` (a receipt or a minted-file seal) or `sealed` (a hand-written file's seal) |
| identity | `name` for `minted` (unique among `minted` entries); `path` for `sealed` (unique among `sealed`) |
| `minted_for`, `service`, `rotation` | `minted` only, as the receipt's rules |
| `path` | repository path where it was last deployed: 1 to 4096 bytes of UTF-8 with no control character, relative, segments separated by `/`, no empty, `.` or `..` segment |
| `content_sha256` | 64 lowercase hex |
| `signed_at` | the receipt's `minted_at` (kept by a minted-file seal) or the seal's `sealed_at` |
| `newest_signed_at` | the newest `signed_at` ever deployed for this identity, never before `signed_at`: anything older than it, other than the current content, is a rollback and needs an approval |
| `accepted_by_hand` items | `identity`, `from_sha256` (what the ledger held when accepted), `to_sha256`, `accepted_at`: passes exactly that change, once; dropped as soon as the identity's recorded content changes by any route, and by the next render covering the identity that does not find `to_sha256` ([render.md](render.md#unused-acceptances-by-hand-are-dropped)) |
| `status` | `present`, `absent` (no longer in the repository, still constraining) or `retired` (a deletion approval was deployed: no longer constrains) |
| `changed_at` | when this entry last changed, UTC |
| `how` | how the current content was accepted: `deployed` (new or unchanged), `approval` (a signed approval), `by_hand` (`ledger accept`) |

Strict: unknown fields, duplicates, missing fields or values outside their rule fail the file
(`render` exit 2). At most 8 MiB. Written atomically with mode 0600, and only once Mintmark has read
back the exact bytes: a new ledger that would be too large, or could not be read, is not written and
the previous one stays. Never holds a value. Entries are never removed to save space, since an absent
one still stops an older value coming back. Entries are sorted by kind, then identity. A `minted` entry that becomes `retired` and later sees a new secret of the
same name is replaced by the new one.
