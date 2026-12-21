# Proof that each new test bites

Each fix was undone alone, in a copy laid over the source with `go build -overlay` so the working tree
never changed, and the tests that guard it were run, the built binary included. Each row's tests failed
with the fix undone and pass with it.

| Task | Undone | Tests that failed |
|---|---|---|
| T009 | the ledger reads the old, narrow path rule | `TestLedger_FR001_Paths`, `TestRender_FR001_AnyPath`, `TestRender_FR001_OldLedger` |
| T010 | the ledger is written without reading it back | `TestLedger_FR003_WriteReadsBack`, `TestLedger_FR004_AcceptFull`, `TestRender_FR004_FullLedger` |
| T010 | ledger accept does not say nothing was changed | `TestLedger_FR004_AcceptFull` |
| T011 | render does not check paths before decrypting | `TestRender_FR003_UnrecordablePath` |
| T012 | the approval reads the old, narrow path rule | `TestParse_F83_FieldRules`, `TestAccept_FR015_AnyPath` |
| T012 | accept does not check the path first | `TestAccept_FR015_UnusablePath` |
| T042 | `verify`'s hints for `seal`, `index` and `accept` are not quoted | `TestHints_FR015_Quoted` |
| T016 | a shared destination is not refused | `TestMove_FR005_SharedDestination` |
| T017 | the destination is not checked again | `TestMove_FR005_DestinationTaken` |
| T017 | the file is created over an existing one | `TestMove_FR005_WriteFresh` |
| T021 | an empty scope is not refused | `TestRender_FR007_NothingInScope` |
| T021 | an empty scope is refused even when the ledger knows the service | `TestRender_FR009_LastSecretGone` |
| T021 | no note for included files only | `TestRender_FR010_HandWrittenOnly` |
| T022 | --json has no notes | `TestRender_FR010_HandWrittenOnly` |
| T025 | ledger_saved is never set | `TestRender_FR011_OutFails` |
| T026 | the closing line ignores ledger_saved | `TestRender_FR011_OutFails` |
| T029 | the instruction ignores that no source is left | `TestResume_FR006_NoSourceLeft` |
| T029 | a missing source gives no hint | `TestResume_FR006_NoSourceLeft` |
| T029 | a source folder with no secret file gives no hint | `TestResume_FR006_NoSourceLeft` |
| T033 | the token store and usage record are not size-checked | `TestStore_FR016_TooLarge` |
| T033 | the token store and usage record are not parsed | `TestStore_FR016_TooLarge` |
| T034 | the index is not read back | `TestRepo_FR016_TooLarge` |
| T042 | refusal hints are not quoted | `TestHint_FR015_Quoted`, `TestLedger_FR015_HintPasted` |
| T042 | the edit hint is not quoted | `TestRender_FR015_EditHint` |

Not proven this way: `accept` also reads back the assembled approval before writing it (T012). The path
is checked earlier and the largest approval is well under the size limit, so no input reaches that
check; it stays as a guard.
