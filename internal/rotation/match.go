// Package rotation holds the rule, shared by verify and mintmark accept, that matches a secret
// new in a change to the base secret it replaces (product spec F46, F47).
package rotation

import (
	"slices"
	"strings"
)

// Forbidden is the receipt's rotation value that protects a secret (F44).
const Forbidden = "forbidden"

// ID is a minted secret's identity: its receipt's minted_for and name (F14 check 7).
type ID struct{ MintedFor, Name string }

// Secret is one minted secret on one side of a comparison, from its receipt.
type Secret struct {
	ID
	Service  string
	Rotation string
	Path     string // the secret file's repository path
}

// Replacements matches each identity that is only in the change to the base identity it
// replaces, for identities only at the base. In order, each base identity used at most once:
//
//  1. the new file is at a path where the base had the old secret's file (a re-mint after a
//     move: the moved receipt keeps its old minted_for, the new one names the new host);
//  2. the old secret is rotation: forbidden and has the same name, under any host and service
//     (a service "moved" by deleting it and minting it again elsewhere, F47; the service is not
//     compared, so renaming it, where the policy does not require the service prefix, does not
//     escape the rule).
//
// New identities are taken in path order, so the result does not depend on map order.
func Replacements(base, change []Secret) map[ID]ID {
	inBase, inChange := map[ID]bool{}, map[ID]bool{}
	for _, s := range base {
		inBase[s.ID] = true
	}
	for _, s := range change {
		inChange[s.ID] = true
	}
	var gone []Secret // base secrets whose identity is not in the change, in path order
	for _, s := range base {
		if !inChange[s.ID] {
			gone = append(gone, s)
		}
	}
	var fresh []Secret // change secrets whose identity is not at the base, in path order
	for _, s := range change {
		if !inBase[s.ID] {
			fresh = append(fresh, s)
		}
	}
	byPath := func(a, b Secret) int { return strings.Compare(a.Path, b.Path) }
	slices.SortFunc(gone, byPath)
	slices.SortFunc(fresh, byPath)

	out := map[ID]ID{}
	used := map[ID]bool{}
	match := func(fits func(n, o Secret) bool) {
		for _, n := range fresh {
			if _, done := out[n.ID]; done {
				continue
			}
			for _, o := range gone {
				if !used[o.ID] && fits(n, o) {
					out[n.ID], used[o.ID] = o.ID, true
					break
				}
			}
		}
	}
	match(func(n, o Secret) bool { return n.Path == o.Path })
	match(func(n, o Secret) bool {
		return o.Rotation == Forbidden && n.Name == o.Name
	})
	return out
}
