// Package pkicli implements the "csdctl pki" subcommands.
package pkicli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

const usage = `usage: csdctl pki <command> [flags]

commands:
  init                      create the internal CA
  issue <component>         issue a certificate into <state>/pki/<component>/
  revoke <component|serial> revoke all certificates of a component, or one serial
  list                      list issued certificates

issue, revoke and list also work remotely with --agent https://HOST:7443, authenticating
with the csdctl certificate in <state>/pki/csdctl/; issue --agent --out DIR keeps the key local.

common flags:
  --state-dir DIR   state directory (default from config / $CSD_STATE_DIR)
  --config PATH     path to csd.yaml
`

// Run executes a pki subcommand and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "init":
		err = runInit(rest, stdout, stderr)
	case "issue":
		err = runIssue(rest, stdout, stderr)
	case "revoke":
		err = runRevoke(rest, stdout, stderr)
	case "list":
		err = runList(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "csdctl pki: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "csdctl pki %s: %v\n", cmd, err)
		return 2
	default:
		fmt.Fprintf(stderr, "csdctl pki %s: %v\n", cmd, err)
		return 1
	}
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

type common struct {
	fs       *flag.FlagSet
	stateDir *string
	cfgPath  *string
}

func newFlags(name string, stderr io.Writer) common {
	fs := flag.NewFlagSet("csdctl pki "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return common{fs: fs, stateDir: fs.String("state-dir", "", "state directory"), cfgPath: config.AddFlag(fs)}
}

// parse accepts flags before and after positional arguments.
func (c common) parse(args []string) ([]string, error) {
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err.Error()}
		}
		if c.fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, c.fs.Arg(0))
		args = c.fs.Args()[1:]
	}
}

func (c common) resolveStateDir() (string, error) {
	if *c.stateDir != "" {
		return *c.stateDir, nil
	}
	cfg, err := config.Load(*c.cfgPath)
	if err != nil {
		return "", err
	}
	return cfg.StateDir, nil
}

func runInit(args []string, stdout, stderr io.Writer) error {
	c := newFlags("init", stderr)
	lifetime := c.fs.Duration("lifetime", pki.DefaultCALifetime, "CA certificate lifetime")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"init takes no arguments"}
	}
	dir, err := c.resolveStateDir()
	if err != nil {
		return err
	}
	ca, err := pki.InitCA(dir, pki.CAOptions{Lifetime: *lifetime})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "CA created in %s (expires %s)\n", pki.CADir(dir), ca.Certificate().NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func runIssue(args []string, stdout, stderr io.Writer) error {
	c := newFlags("issue", stderr)
	lifetime := c.fs.Duration("lifetime", pki.DefaultCertLifetime, "certificate lifetime")
	dns := c.fs.String("dns", "", "comma-separated extra DNS SANs")
	ips := c.fs.String("ip", "", "comma-separated extra IP SANs")
	agent := c.fs.String("agent", "", "issue through the agent at this https:// URL (csdctl certificate from <state>/pki/csdctl)")
	out := c.fs.String("out", "", "with --agent: generate the key here and write cert.pem/key.pem/ca.pem to this directory")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"usage: issue <component>"}
	}
	if *out != "" && *agent == "" {
		return usageError{"--out needs --agent"}
	}
	opts := pki.IssueOptions{Lifetime: *lifetime, DNSNames: splitList(*dns)}
	for _, s := range splitList(*ips) {
		ip := net.ParseIP(s)
		if ip == nil {
			return usageError{fmt.Sprintf("invalid IP %q", s)}
		}
		opts.IPAddresses = append(opts.IPAddresses, ip)
	}
	dir, err := c.resolveStateDir()
	if err != nil {
		return err
	}
	if *agent != "" {
		r, err := newRemote(dir, *agent)
		if err != nil {
			return err
		}
		return r.issue(contracts.PKIIssueRequest{Component: pos[0], Lifetime: contracts.Duration(*lifetime),
			DNSNames: opts.DNSNames, IPAddresses: splitList(*ips)}, *out, stdout)
	}
	ca, err := pki.LoadCA(dir)
	if err != nil {
		return err
	}
	iss, err := ca.IssueToDiskOwned(pos[0], opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "issued %s serial %s (expires %s) in %s\n", iss.Component, iss.Serial,
		iss.NotAfter.UTC().Format(time.RFC3339), pki.ComponentDir(dir, iss.Component))
	return nil
}

func runRevoke(args []string, stdout, stderr io.Writer) error {
	c := newFlags("revoke", stderr)
	agent := c.fs.String("agent", "", "revoke through the agent at this https:// URL")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"usage: revoke <component|serial>"}
	}
	dir, err := c.resolveStateDir()
	if err != nil {
		return err
	}
	if *agent != "" {
		r, err := newRemote(dir, *agent)
		if err != nil {
			return err
		}
		return r.revoke(pos[0], stdout)
	}
	ca, err := pki.LoadCA(dir)
	if err != nil {
		return err
	}
	n, err := ca.RevokeTarget(pos[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %d certificate(s); CRL updated at %s\n", n, pki.CRLPath(dir))
	return nil
}

func runList(args []string, stdout, stderr io.Writer) error {
	c := newFlags("list", stderr)
	agent := c.fs.String("agent", "", "list through the agent at this https:// URL")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"list takes no arguments"}
	}
	dir, err := c.resolveStateDir()
	if err != nil {
		return err
	}
	var recs []pki.Record
	if *agent != "" {
		r, err := newRemote(dir, *agent)
		if err != nil {
			return err
		}
		if recs, err = r.list(); err != nil {
			return err
		}
	} else {
		ca, err := pki.LoadCA(dir)
		if err != nil {
			return err
		}
		if recs, err = ca.List(); err != nil {
			return err
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Component != recs[j].Component {
			return recs[i].Component < recs[j].Component
		}
		return recs[i].NotAfter.Before(recs[j].NotAfter)
	})
	now := time.Now()
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "COMPONENT\tSERIAL\tNOT AFTER\tSTATUS")
	for _, r := range recs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Component, r.Serial, r.NotAfter.UTC().Format(time.RFC3339), r.Status(now))
	}
	return tw.Flush()
}

func splitList(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
