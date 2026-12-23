package testkit

import "golang.org/x/sys/unix"

// The tests make folders and key files that Mintmark rightly refuses when others can write to
// them, so they do not depend on the umask of whoever runs them: 0002 is Ubuntu's default.
func init() { unix.Umask(0o022) }
