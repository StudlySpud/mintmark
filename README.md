# Mintmark

> *Mints secrets your agents can deliver but never read, each with a signed mark of origin.*

Mintmark is a small, self-hosted service for GitOps repositories that keep their secrets in
[SOPS](https://github.com/getsops/sops)-encrypted files. It generates new random secrets,
encrypts them to a deployment host's [age](https://age-encryption.org/) public keys, signs a
receipt, and hands back only ciphertext. An AI agent, a script or a person can then add a service
end to end without ever seeing a secret value or holding a key that could decrypt one.

A mint mark is the small stamp on a coin that shows which mint struck it. Mintmark's receipts do
the same for secrets.

## Status

**Design stage. Nothing is built yet.** The design is in
[docs/product-spec.md](docs/product-spec.md), and its milestones (section 14) are the build order.

## Please read before relying on it

- **A personal project, shared as is.** No support, no security guarantees, no promised fixes.
- **Not independently audited.** Read the threat model (product spec, section 9) before trusting
  it with anything that matters.
- **Built with AI assistance**, designed and reviewed by the author.

## What it is, and is not

Mintmark creates **random secrets no person needs to know**: session-signing keys, encryption
keys, internal passwords. It does not handle secrets issued by someone else (a vendor's API token)
or secrets a person must type (an admin password). It never decrypts, never stores a value, and
never writes to your repository: the requester commits what it is given, CI and each deploy host
verify it, and the host decrypts as it always has.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open a public issue.

## Contributing

Issues are welcome. Pull requests may or may not be accepted; it is a personal project. See
[AGENTS.md](AGENTS.md) for how the project is built and the rules any change must keep.

## License

[Apache-2.0](LICENSE).
