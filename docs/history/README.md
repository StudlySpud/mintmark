# How Mintmark was built

This folder is the record of how Mintmark's first version was designed and built. Nothing here
is maintained. For Mintmark as it is now, read [how-it-works.md](../how-it-works.md) and the
[reference](../reference/README.md).

## What is here

- [product-spec-v1.md](product-spec-v1.md): the product spec, the design as it was specified,
  with numbered requirements (F1 to F86, N1 to N26). It was the source of truth while Mintmark was
  being built, and was frozen when milestone 7 finished.
- [specs/](specs/): one feature spec per milestone, each with its plan, research, data model,
  contracts, task list and quickstart, moved here from the repository root when milestone 7
  finished.
- The [decision records](../decisions/) stay where they are, since they still explain choices
  that hold.

## How the work was organised

The product spec came first. It said what Mintmark is for, what it must never do, and every
requirement, numbered so later documents could cite them instead of repeating them.

The work was then split into seven milestones, each ending in something that worked on its own:

1. A throwaway spike: can Go encrypt a dotenv file with SOPS, in process? (Yes:
   [decision 0001](../decisions/0001-encrypt-with-sops-in-process.md).)
2. The receipt format, `mintmark verify` and the project's own CI.
3. The operator-signed policy, seals, approvals and the operator commands.
4. `mintmark serve`: minting, with API tokens.
5. Hardening and operations: native TLS, limits, reload, health, the audit log.
6. The agent's and the hosts' side: `mintmark mint`, `render`, the host ledger, the secrets index.
7. The release: signed binaries and image, the GitHub Action, the documentation as it is now.

Each milestone was one feature spec, written with [Spec Kit](https://github.com/github/spec-kit):
specify, then clarifying questions (every one put to the operator, one at a time, in plain
language with a recommendation), then a plan, a task list and a consistency check across the
three. Only then was code written, one phase at a time, tests first.

## AI assistance

Most of the code, tests and documents were written by Claude, an AI model, working in a project
where the operator, the person who owns and runs Mintmark, made every decision that changed what
Mintmark does or what it trusts. The operator approved each step from spec to merge; nothing was
merged without the operator.

Two habits kept the work honest:

- **Tests that bite.** Every new test was shown to fail by breaking the code it guards, then
  restoring it. Once per milestone, CI's own failure detection was shown with a deliberately
  failing pull request.
- **Fresh reviews.** After each build phase, a separate session with no stake in the code
  reviewed it against the spec and the project's invariants, for correctness and security, and
  reported findings only. Clear fixes went back to the build; judgment calls went to the
  operator. A phase did not start until the previous one had passed review, and fixes were
  re-reviewed. Each milestone ended with a code review, a security review and a walk through its
  quickstart by hand against the built binary.

## Reading the old spec today

The spec's requirement numbers appear only here and in the feature specs. Elsewhere they have
been replaced by plain descriptions. Where the spec and the current documentation disagree, the
current documentation describes what was built.
