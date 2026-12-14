package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/StudlySpud/mintmark/internal/serve"
)

func init() {
	subcommands["serve"] = runServe
	subcommands["signing-key"] = runSigningKey
}

const serveUsage = `usage: mintmark serve [--config <file>] [--policy <file>] [--sops-config <file>] [--data-dir <dir>]

Runs the minter (product spec sections 4 to 6). --config defaults to $MINTMARK_CONFIG, else
/config/mintmark.yaml; --policy to /config/policy.yaml; --sops-config to the policy's
sops_config_file; --data-dir to /data. It stays up and mints nothing until it has an operator
key and a validly signed policy and .sops.yaml, and logs why. Runbook: docs/operator-guide.md,
"First setup".`

const signingKeyUsage = `usage: mintmark signing-key show [--config <file>] [--data-dir <dir>]

Prints the minter's name, public key, fingerprint and the allowed_signers line to pin, from the
public key only (F33). Generates nothing. Runbooks: docs/operator-guide.md, "First setup" and
"Replacing the minter's signing key".`

// configDefault is serve's configuration path when --config is not given.
func configDefault() string {
	if p := os.Getenv("MINTMARK_CONFIG"); p != "" {
		return p
	}
	return serve.DefaultConfig
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark serve", flag.ContinueOnError)
	var cfg, pol, sops, data onceString
	fs.Var(&cfg, "config", "mintmark.yaml")
	fs.Var(&pol, "policy", "the signed policy")
	fs.Var(&sops, "sops-config", ".sops.yaml")
	fs.Var(&data, "data-dir", "the data directory")
	rest, code, ok := parseFlags(fs, args, serveUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), serveUsage, "serve takes no arguments")
	}
	o := serve.Options{Config: orDefault(cfg, configDefault()), Policy: orDefault(pol, serve.DefaultPolicy),
		SopsConfig: sops.value, DataDir: orDefault(data, serve.DefaultDataDir)}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return serve.Run(ctx, o, stdout, stderr)
}

func runSigningKey(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, "mintmark signing-key", signingKeyUsage, "name a subcommand: show")
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, signingKeyUsage)
		return exitCannotRun
	}
	if args[0] != "show" {
		return usageError(stderr, "mintmark signing-key", signingKeyUsage, "unknown subcommand %q", args[0])
	}
	fs := flag.NewFlagSet("mintmark signing-key show", flag.ContinueOnError)
	var cfg, data onceString
	fs.Var(&cfg, "config", "mintmark.yaml")
	fs.Var(&data, "data-dir", "the data directory")
	rest, code, ok := parseFlags(fs, args[1:], signingKeyUsage, stdout, stderr)
	if !ok {
		return code
	}
	if len(rest) != 0 {
		return usageError(stderr, fs.Name(), signingKeyUsage, "show takes no arguments")
	}
	c, k, err := serve.ShowSigningKey(orDefault(cfg, configDefault()), orDefault(data, serve.DefaultDataDir))
	if errors.Is(err, serve.ErrNoSigningKey) {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitFailed
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", fs.Name(), err)
		return exitCannotRun
	}
	fmt.Fprintf(stdout, "name: %s\npublic_key: %s\nfingerprint: %s\nallowed_signers: %s\n", c.Name, k.Line(), k.Fingerprint(), k.AllowedSigners(c.Name))
	return exitOK
}

func orDefault(v onceString, def string) string {
	if v.set {
		return v.value
	}
	return def
}
