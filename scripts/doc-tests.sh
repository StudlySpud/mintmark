#!/usr/bin/env bash
# Runs the tests that read the documents, and no others: what CI runs for a change to documents only
# (.github/workflows/ci.yml), and a quick check while writing. main always runs every test.
#
#   scripts/doc-tests.sh
#
# internal/archtest finds the tests that read documents and fails when this list differs.
set -euo pipefail
cd "$(dirname "$0")/.."

# One line for each package: "all", or its tests that read documents. internal/archtest's slow tests of
# the GitHub Action (TestAction_) read none and are left out. -race, as CI's full run has, so both use
# the same build cache.
while read -r pkg tests; do
	run=(-skip '^TestAction_')
	[ "$tests" = all ] || run=(-run "^($tests)\$")
	go test -race -count=1 "${run[@]}" "$pkg"
done <<'EOF'
./internal/archtest all
./internal/runbook all
./cmd/mintmark TestHelp_F80_NamesRunbook
./internal/serve TestOpenAPI_FR021_MatchesServer
./internal/testkit TestKit_F34_ReplacingTheSigningKey
EOF
