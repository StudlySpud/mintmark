package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/StudlySpud/mintmark/internal/serve"
)

func init() {
	subcommands["healthcheck"] = runHealthcheck
}

const healthcheckUsage = `usage: mintmark healthcheck [--config <file>] [--timeout <duration>]

Asks the minter on this machine whether it is ready (GET /readyz on its own listen port, through
the loopback interface) and exits 0 when it is, 1 when it is not or does not answer. Warnings do
not change the exit status. With tls set it speaks HTTPS and trusts exactly the certificate in
cert_file, whatever its names (it never reads the key). Made for the image's HEALTHCHECK, so no
shell or curl is needed. --config defaults to $MINTMARK_CONFIG, else /config/mintmark.yaml; --timeout to 5s.`

func runHealthcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark healthcheck", flag.ContinueOnError)
	var cfg onceString
	fs.Var(&cfg, "config", "mintmark.yaml")
	timeout := fs.Duration("timeout", serve.HealthcheckTimeout, "the limit on the whole check")
	rest, code, ok := parseFlags(fs, args, healthcheckUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), healthcheckUsage, "healthcheck takes no arguments")
	}
	if *timeout <= 0 || *timeout > time.Minute {
		return usageError(stderr, fs.Name(), healthcheckUsage, "--timeout must be more than 0 and at most 1m")
	}
	ready, line := serve.Healthcheck(context.Background(), orDefault(cfg, configDefault()), *timeout)
	if !ready {
		fmt.Fprintln(stderr, line)
		return exitFailed
	}
	fmt.Fprintln(stdout, line)
	return exitOK
}
