# Specification Quality Checklist: Operator-signed policy, seals, approvals and the operator commands

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Created**: 2026-12-13
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs)
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Notes

- FR-006 (where `policy.yaml` lives) resolved 2026-12-13: `.mintmark/policy.yaml` by default,
  `--policy` to override; product spec updated first.
- Command names, file names, namespaces and `ssh-keygen`/`sops` appear because they are the
  product's user-facing contract (product spec sections 4.8, 4.13, 4.15), as in milestone 2's
  spec. Grammar, storage layout and code structure are left to the plan.
- Section 14's "no shortcuts" rule holds: no requirement adds an unsigned or skip mode; where a
  check cannot run (no operator signers file), `verify` says so and fails what depends on it.
