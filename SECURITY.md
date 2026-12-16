# Security policy

Mintmark is a personal project and is not independently audited. Read the threat model in
[docs/how-it-works.md](docs/how-it-works.md#threat-model) before relying on it.

## Reporting a vulnerability

Please report vulnerabilities **privately**, through this repository's GitHub security advisories:
the **Security** tab, then **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it, and what an attacker could gain.

## What to expect

Reports are handled on a best-effort basis, with no promised response time. Confirmed issues are
fixed in a new release and described in [CHANGELOG.md](CHANGELOG.md) once a fix is available.

## Supported versions

Only the latest release receives fixes.

## Especially welcome

Anything that breaks Mintmark's core promises:

- the minter or client ever writing, logging or returning a secret value;
- a minted file being encrypted to a recipient not in the host's configuration;
- a file not made by the minter passing `mintmark verify`;
- a request, a policy or a response that makes the minter or client write outside where it
  should.
