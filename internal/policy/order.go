package policy

import "fmt"

// CheckOrder applies F86's order between a base policy and the next one that replaces it, as
// verify --base does for a changed policy: next's serial must be greater, or an older signed
// policy may have been restored. A nil base, or a base from before F86 without a serial, is
// first setup: any serial passes. next must have a serial.
func CheckOrder(base, next *Policy) error {
	if next.Serial == 0 {
		return fmt.Errorf("the policy has no serial: sign the policy again with mintmark sign, which sets it")
	}
	if base == nil || base.Serial == 0 {
		return nil
	}
	if next.Serial <= base.Serial {
		return fmt.Errorf("policy serial %d is not greater than the base's %d: an older policy may have been restored", next.Serial, base.Serial)
	}
	return nil
}
