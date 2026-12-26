# Each new test, seen to fail without its fix

| Test | Broken on purpose | What it said |
|---|---|---|
| `TestSeal_FR001_FR002_Readable` | the 1.0.0 `seal` | no readable keys listed; a readable value sealed, exit 0, in YAML, JSON and INI |
| `TestEdit_FR001_Readable` | the 1.0.0 `edit` | the readable key is not named |
| `TestKeepOwner_FR006_FR007` | the 1.0.0 owner rule | a colleague's shared file is refused |
| | no check of the mode | a private file changes hands |
| | no check for root | root loses the owner |
| `TestEdit_FR005_ChecksTheSealFirst` | no check before the editor | the file was edited though its seal could not be written |
| `TestCanSave_FR005` | no check of the file; none of a new file's folder | each accepted |
| `TestEdit_FR008_KeepsModes` | mode 0644 always | the seal has mode 0644 after `edit` and `seal` |
| `TestRelease_Workflow_M7` | no `attestations: write`; no attest step; image not verified | each named |
| `TestDocTests_ListsEveryTestThatReadsADocument_FR012` | a test left off; a listed test renamed; a new test that reads a guide | each named |
| `TestWorkflows_DocsOnlyRunsDocTests_FR011` | the full run no longer covers a failed `changes` job | the condition named |

Also walked by hand, as two users sharing a setgid checkout: with 1.0.0 the second user's `edit` left the
file changed and unsealed, and `verify` failed; with this version it seals, the seal keeps group and
mode 0664, and `verify` passes. With a seal that is private, or in the first user's own group, `edit` stops
before the editor with nothing changed.
