// Package bundlecli implements the "csdctl bundle" subcommands (signed update bundles, doc 13 §3).
package bundlecli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/perrosenlind/consoleserver/internal/bundle"
)

const usage = `usage: csdctl bundle <command> [flags]

commands:
  keygen  [--out PREFIX] [--force]             create a signing key pair PREFIX.key (0600) + PREFIX.pub
  sign    --key K.key --manifest M.json --dir PAYLOAD_DIR --out BUNDLE
                                               hash the payload files (DIR/<target path>), fill in
                                               sha256/size, sign the manifest and write the bundle
  verify  [--trust-dir DIR] [--pub K.pub ...] BUNDLE
                                               verify signature, manifest and every payload digest
  inspect [--json] BUNDLE                      show the manifest WITHOUT verifying it

Keys are minisign-compatible (unencrypted secret keys, like "minisign -G -W"). Keep the secret key
offline; install the .pub file in /etc/csd/trusted-keys/ on the devices.
`

// Run executes a bundle subcommand and returns the process exit code.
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
	case "keygen":
		err = runKeygen(rest, stdout, stderr)
	case "sign":
		err = runSign(rest, stdout, stderr)
	case "verify":
		err = runVerify(rest, stdout, stderr)
	case "inspect":
		err = runInspect(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "csdctl bundle: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "csdctl bundle %s: %v\n", cmd, err)
		return 2
	}
	fmt.Fprintf(stderr, "csdctl bundle %s: %v\n", cmd, err)
	return 1
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("csdctl bundle "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err.Error()}
	}
	return nil
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("keygen", stderr)
	out := fs.String("out", "csd-bundle", "output path prefix")
	force := fs.Bool("force", false, "overwrite existing files")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"unexpected arguments"}
	}
	sk, err := bundle.GenerateKey(nil)
	if err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	write := func(path string, data []byte, mode os.FileMode) error {
		f, err := os.OpenFile(path, flags, mode)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	if err := write(*out+".key", sk.MarshalText(), 0o600); err != nil {
		return err
	}
	if err := write(*out+".pub", sk.Public().MarshalText(), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key id %s\nsecret key: %s.key (keep offline)\npublic key: %s.pub\n", sk.ID, *out, *out)
	return nil
}

func runSign(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("sign", stderr)
	keyPath := fs.String("key", "", "secret key file")
	manPath := fs.String("manifest", "", "manifest template (JSON); sha256/size are filled in")
	dir := fs.String("dir", ".", "payload base directory (files at DIR/<target path>)")
	out := fs.String("out", "", "bundle output file")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *keyPath == "" || *manPath == "" || *out == "" || fs.NArg() != 0 {
		return usageError{"--key, --manifest and --out are required"}
	}
	kb, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	sk, err := bundle.ParseSecretKey(kb)
	if err != nil {
		return err
	}
	mb, err := os.ReadFile(*manPath)
	if err != nil {
		return err
	}
	var m bundle.Manifest
	dec := json.NewDecoder(strings.NewReader(string(mb)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(*out), ".bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	final, err := bundle.Build(tmp, m, *dir, sk)
	if err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), *out); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s: %s %s, %d targets, signed by %s\n", *out, final.Product, final.Version, len(final.Targets), sk.ID)
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("verify", stderr)
	trustDir := fs.String("trust-dir", bundle.DefaultTrustDir, "directory of trusted *.pub keys")
	var pubs multiFlag
	fs.Var(&pubs, "pub", "additional trusted public key file (repeatable)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"exactly one bundle file is required"}
	}
	ts, err := bundle.LoadTrustDir(*trustDir)
	if err != nil {
		return err
	}
	for _, p := range pubs {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		pk, err := bundle.ParsePublicKey(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		ts.Add(pk)
	}
	v, err := bundle.VerifyFile(fs.Arg(0), ts, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "OK: %s %s signed by %s (%d targets verified)\n", v.Manifest.Product, v.Manifest.Version, v.KeyID, len(v.Manifest.Targets))
	return nil
}

func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("inspect", stderr)
	asJSON := fs.Bool("json", false, "print the raw manifest as JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"exactly one bundle file is required"}
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	m, sig, err := bundle.Inspect(f)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(m)
	}
	fmt.Fprintf(stdout, "UNVERIFIED (use \"csdctl bundle verify\")\nproduct:  %s\nversion:  %s\nbundle:   %s\ncreated:  %s\nkey id:   %s\ncomment:  %s\n",
		m.Product, m.Version, m.BundleID, m.CreatedAt.Format("2006-01-02T15:04:05Z07:00"), sig.KeyID, sig.TrustedComment)
	if m.MinFromVersion != "" {
		fmt.Fprintf(stdout, "min from: %s\n", m.MinFromVersion)
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tID\tVERSION\tARCH\tSIZE\tPATH")
	for _, t := range m.Targets {
		arch := t.Arch
		if arch == "" {
			arch = "any"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", t.Kind, t.ID, t.EffectiveVersion(m), arch, t.Size, t.Path)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if m.ReleaseNotes != "" {
		fmt.Fprintf(stdout, "\n%s\n", m.ReleaseNotes)
	}
	return nil
}
