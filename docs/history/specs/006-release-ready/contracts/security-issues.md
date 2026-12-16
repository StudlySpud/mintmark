# Contract: weekly security issues

Both jobs run on a schedule (and `workflow_dispatch`) on the default branch only, with
`issues: write` on the issue step's job only. Issues are found by exact title among open issues
labelled `security`.

**Code** (`ci.yml`, `vulncheck` job, scheduled runs): `govulncheck -format json ./...`; findings
whose trace reaches a function in this module are "reachable".
- Reachable findings: open, or comment on, `govulncheck: reachable vulnerability`, body listing each
  OSV ID, module, fixed version and the reachable symbol(s), plus a link to the run.
- None: if that issue is open, comment "Clear as of <date> (run link)" and close it.
- The job still fails on reachable findings (as today), so a pull request is blocked too.

**Image** (`image-scan.yml`, weekly): find the newest published release tag; `trivy image
--ignore-unfixed --severity HIGH,CRITICAL --exit-code 1 --format json ghcr.io/studlyspud/mintmark:<tag>`
(Trivy pinned by version, SHA-256 and release signature; no action).
- Findings: open or comment on `Image scan: fixable High/Critical in <tag>`, listing package,
  installed and fixed version, severity, and IDs.
- None: close any open image-scan issue with a comment.
- No published release yet: the job notes it and succeeds, touching no issue (so the weekly run is
  quiet until `v0.1.0`).
- A registry or database error: the job fails, no issue is touched.
