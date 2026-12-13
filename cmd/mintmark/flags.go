package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/StudlySpud/mintmark/internal/operator"
)

// parseFlags parses a subcommand's flags, which come before its arguments (contracts: shared
// rules). It returns the arguments, or ok false with the exit status after printing the usage.
func parseFlags(fs *flag.FlagSet, args []string, usage string, stdout, stderr io.Writer) (rest []string, code int, ok bool) {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, usage)
			return nil, exitCannotRun, false
		}
		return nil, usageError(stderr, fs.Name(), usage, "%s", flagError(err)), false
	}
	rest = fs.Args()
	terminated := len(args) > len(rest) && args[len(args)-len(rest)-1] == "--"
	if !terminated {
		for _, a := range rest {
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				return nil, usageError(stderr, fs.Name(), usage, "flag %s comes after an argument: flags must come first", a), false
			}
		}
	}
	return rest, exitOK, true
}

var (
	flagName     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)
	invalidValue = regexp.MustCompile(`(?s)^invalid (boolean )?value ".*" for (flag )?(-[a-z][a-z0-9-]*): `)
	invalidBool  = regexp.MustCompile(`^invalid boolean flag [a-z][a-z0-9-]*: `)
)

// flagError rewrites a flag package error so it never echoes an argument, only a flag's name
// when it is shaped like one: an argument starting with '-' may be a pasted private key
// ("-----BEGIN ...") or a value, which must not be printed (N2).
func flagError(err error) string {
	msg := err.Error()
	if m := invalidValue.FindStringSubmatch(msg); m != nil {
		// The parse error after the name can quote the value too (strconv's does).
		if tail := msg[len(m[0]):]; tail == errGivenTwice.Error() {
			return "flag " + m[3] + " " + tail
		}
		return "invalid value for flag " + m[3]
	}
	if invalidBool.MatchString(msg) {
		return msg
	}
	for _, prefix := range []string{"flag provided but not defined: -", "flag needs an argument: -"} {
		if name, ok := strings.CutPrefix(msg, prefix); ok && flagName.MatchString(strings.TrimPrefix(name, "-")) {
			return msg
		}
	}
	if strings.HasPrefix(msg, "flag needs an argument") {
		return "a flag needs an argument"
	}
	return "an argument starts with '-' but is not a known flag; it is not shown. Put -- before it if it is an argument"
}

// usageError prints a usage error and returns exit status 2.
func usageError(stderr io.Writer, name, usage, format string, a ...any) int {
	fmt.Fprintf(stderr, "%s: %s\n%s\n", name, fmt.Sprintf(format, a...), usage)
	return exitCannotRun
}

// operatorIO is the process's own streams and environment with the command's output writers.
func operatorIO(stdout, stderr io.Writer) *operator.IO {
	o := operator.StdIO()
	o.Stdout, o.Stderr = stdout, stderr
	return o
}
