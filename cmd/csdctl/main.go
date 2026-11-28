// Command csdctl is the csd admin CLI — see docs/01-architecture.md.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/perrosenlind/consoleserver/internal/bundle/bundlecli"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/pki/pkicli"
)

const usage = `usage: csdctl <command> [args]

commands:
  pki       manage the internal PKI (init, issue, revoke, list)
  bundle    signed update bundles (keygen, sign, verify, inspect)
  version   print the version
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "pki":
		return pkicli.Run(args[1:], stdout, stderr)
	case "bundle":
		return bundlecli.Run(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "csdctl", obs.Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "csdctl: unknown command %q\n\n%s", args[0], usage)
	return 2
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
