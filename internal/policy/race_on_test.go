//go:build race

package policy

// raceEnabled: the race detector slows in-process code many times over, so timing budgets are
// not checked under it.
const raceEnabled = true
