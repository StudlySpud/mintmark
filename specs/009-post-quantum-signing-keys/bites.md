# Each new test, seen to fail without its fix

| Test | Broken on purpose | What it said |
|---|---|---|
| `TestVerify_64_HybridReceipt`, `TestVerify_64_FixedOpenSSHSignature` | receipts take Ed25519 only | the key type is not supported |
| `TestVerify_F39_OperatorKeyTypesAgreeWithSSHKeygen` | operator types without the new one | the key type is not supported |
| `TestHybridKeys_64_WholeRepository` | either list without the new type | `sign` exits 2 |
| `TestVerify_ReceiptsRefuseSecurityKeys` | receipts take every operator type | the security key was accepted |
| `TestCheckSupported_64` | the unsupported case not looked for, with `GOFIPS140=v1.0.0` | no advice; "not a valid key" |
| `TestServe_64_GeneratesPostQuantumByDefault` | Ed25519 as the default | the key made is `ssh-ed25519` |
| `TestServe_64_ExistingKeyKept` | generate although a key exists | the minter does not start |
| `TestServe_64_SuppliedPostQuantumKey` | startup takes Ed25519 only | the minter does not start |
| `TestServe_64_OldSSHKeygen` | no advice added to the error | the advice is missing |
| `TestParse_Refused` (config) | the setting allowed beside `signing_key_file` | accepted |
| `TestConfig_FR010_FixedFieldsDiffer` | the setting left out of the comparison | no field named |
| `TestParseSigningKey_R13` | the client takes Ed25519 only | the post-quantum key refused |
| `TestMaxSize_64_HybridSignatureFits` (receipt, approval, deletion) | a 6 KiB limit | 6,789, 7,982 and 6,622 bytes are too large |
| `TestDockerfile_FinalStage_N8` | `openssh-client` not from backports | the line is missing |
| `TestRekey_65_NewDataKeyShutsOutTheRemovedKey` | the printed command runs `sops updatekeys`; file names not quoted | the command differs; `sh` splits the name |
| `TestRekey_65_OnlyAddedSaysNothing` | the message always printed; files that only gained a recipient counted | the message appears |
| `TestMove_65_SealedFile` | no message; a message for minted files too | missing; there |
| `TestResume_R10_RekeyInterrupted` | no message when interrupted | the files are not named |

`TestRekey_65_NewDataKeyShutsOutTheRemovedKey` also shows the gap itself: before `sops rotate`, the
removed key and an old version's recipient lines open the current file; after it, they do not.

Also run by hand on 2027-01-01, since Docker was not available: the `Dockerfile`'s `apt-get` step, in the
root filesystem of its own pinned Debian image. It installs OpenSSH 10.6p2 and does not install systemd.
