# Changelog

Notable changes to Mintmark, the software. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions:
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The `mintmark/v1` receipt format: a signed record of who minted a secret file, for which host, and what it contains.
- `mintmark verify`: checks every secret file in a repository against its signed receipt.
- `mintmark verify --base <ref>`: CI mode. Reads trust files from the base, refuses changes to them, and refuses new content for a `rotation: forbidden` secret.
- `mintmark verify --base` prints a summary of added, rotated, re-keyed, moved and deleted secrets; `--json` gives the verdict and summary as one object.
