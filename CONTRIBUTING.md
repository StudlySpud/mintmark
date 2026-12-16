# Contributing

Thank you for looking. Mintmark is a small project with one maintainer, shared as is.

- **Issues are welcome:** bugs, unclear documentation, and ideas. Use the issue templates.
- **Security problems go privately,** never in an issue: see [SECURITY.md](SECURITY.md).
- **Pull requests are considered case by case.** Please open an issue first and talk it through,
  so neither of us spends time on a change that will not fit. Mintmark does one job, and its
  promises (no secret value is ever recorded, the minter holds no decryption key, input is
  rejected rather than repaired) shape every change.
- **How it is built, and the rules any change must keep,** are in [AGENTS.md](AGENTS.md): how to
  build and test, the invariants, and the rules for changes. A change comes with tests, shown to
  fail without it, and a line in [CHANGELOG.md](CHANGELOG.md) when it changes the software.

Be kind and assume good faith, in issues, reviews and everywhere else. Disagree with ideas, never
with people.
