package policy

import "fmt"

// CheckOrder applies F86's order between a base policy and the next one that replaces it, as
// verify --base does for a changed policy: next's serial must be greater, or an older signed
// policy may have been restored. A nil base is first setup, with no policy before: any serial
// passes. There is no other exception: every policy carries a serial.
func CheckOrder(base, next *Policy) error {
	if base == nil {
		return nil
	}
	if next.Serial <= base.Serial {
		return fmt.Errorf("policy serial %d is not greater than the base's %d: an older policy may have been restored", next.Serial, base.Serial)
	}
	return nil
}

// CheckRepository applies F86's binding of a policy to its repository: the policy's repository
// must be exactly the one the checker expects, which comes from outside the change (the CI
// runner, or the minter's configuration), never from the policy itself.
func CheckRepository(p *Policy, expected string) error {
	if p.Repository != expected {
		return fmt.Errorf("the policy is for repository %s, not %s: a signed policy cannot be copied from another repository", p.Repository, expected)
	}
	return nil
}
