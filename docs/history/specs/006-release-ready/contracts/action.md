# Contract: the GitHub Action (`action.yml`)

```yaml
- uses: actions/checkout@<sha>        # with fetch-depth: 0
- uses: StudlySpud/mintmark@<sha>     # vX.Y.Z
  with:
    version: vX.Y.Z
    # token: ${{ secrets.MINTMARK_READ_TOKEN }}   # only while the Mintmark repository is private
```

| Input | Required | Default | Rule |
|---|---|---|---|
| `version` | yes | | exact `vX.Y.Z`; anything else refused |
| `base` | no | PR: `refs/remotes/origin/<base_ref>` (fetched); push: `github.event.before` | a full ref or 40-hex commit; a short name is refused |
| `path` | no | `.` | the repository root |
| `token` | no | `github.token` | used only by the download step, as `GH_TOKEN`; never echoed |

Output `result`: `pass` or `fail`.

Steps: refuse an unsupported runner (Linux, macOS on amd64/arm64 only); install cosign
(`sigstore/cosign-installer`, pinned); download `checksums.txt`, its bundle and the runner's archive
for `version`; verify the bundle against the identity in [release.md](release.md); check the
archive's hash; unpack into the runner's temp directory; refuse a shallow clone (`git rev-parse
--is-shallow-repository`) with a message naming `fetch-depth: 0`; on a push whose `before` is all
zeros (new branch), refuse with a message saying to set `base`; run `mintmark verify --base <base>`.
The job fails exactly when `verify` exits non-zero. A download refused for lack of access names the
`token` input and the private-repository access setting.
