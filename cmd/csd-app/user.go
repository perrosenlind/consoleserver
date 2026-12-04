package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/perrosenlind/consoleserver/internal/app/auth"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

const userUsage = `usage: csd-app [--config FILE] user <command> [args]

Commands (work directly on the database; run as the csd service user):
  list                                  list users
  add <name> --role R [--display-name N] [--password-stdin]
                                        add a user (random password unless --password-stdin)
  passwd <name> [--password-stdin]      set a new password (random unless --password-stdin);
                                        must be changed at next login; revokes sessions
  set-role <name> <viewer|operator|admin>
  disable <name> | enable <name>        disabling revokes sessions and API tokens
  delete <name>                         delete (cascades passkeys, tokens, sessions)
  reset-passkeys <name>                 remove all passkeys of a user
  revoke-sessions <name>                end all web sessions of a user
  bootstrap                             create/re-enable "admin" if no enabled admin exists;
                                        prints "user: admin" and "password: ..." once`

// valueFlags take a value (for argument reordering).
var valueFlags = map[string]bool{"role": true, "display-name": true, "config": true}

// splitArgs separates flags (with their values) from positional arguments,
// so flags may follow positionals ("add bob --role admin").
func splitArgs(args []string) (flags, pos []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return flags, pos
}

// cliEvents appends audit events directly to the shared events table; the
// running app imports them into its event sequence.
type cliEvents struct{ d *db.DB }

func (c cliEvents) Publish(ctx context.Context, ev contracts.Event) (contracts.Event, error) {
	if ev.Source == "" {
		ev.Source = contracts.SourceSystem
	}
	if ev.Data == nil {
		ev.Data = map[string]any{}
	}
	ev.Data["via"] = "csd-app user"
	err := c.d.Events().Append(ctx, &ev)
	return ev, err
}

// readPassword reads one line from r.
func readPassword(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("empty password on stdin")
	}
	return pw, nil
}

// runUser implements `csd-app user ...`. configPath may come from the
// global flags; a --config after "user" overrides it.
func runUser(ctx context.Context, configPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flagArgs, pos := splitArgs(args)
	fs := flag.NewFlagSet("csd-app user", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, userUsage) }
	cfg := config.AddFlag(fs)
	role := fs.String("role", "", "role: viewer, operator or admin")
	display := fs.String("display-name", "", "display name")
	pwStdin := fs.Bool("password-stdin", false, "read the password from the first line of stdin")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if *cfg != "" {
		configPath = *cfg
	}
	if len(pos) == 0 {
		fs.Usage()
		return errors.New("missing user command")
	}
	cmd, rest := pos[0], pos[1:]
	needName := func(n int) (string, error) {
		if len(rest) != n {
			return "", fmt.Errorf("user %s: expected %d argument(s), got %d", cmd, n, len(rest))
		}
		return rest[0], nil
	}

	c, err := config.Load(configPath)
	if err != nil {
		return err
	}
	d, err := db.Open(ctx, db.FromConfig(c))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer d.Close()
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	svc, err := auth.New(auth.Options{DB: d, Events: cliEvents{d}, Logger: log,
		IdleTimeout: c.App.Auth.SessionIdleTimeout.D(), MaxLifetime: c.App.Auth.SessionMaxLifetime.D()})
	if err != nil {
		return err
	}
	st := svc.Store()
	lookup := func(name string) (auth.User, error) {
		u, err := st.GetUserByName(ctx, name)
		if err != nil {
			return u, fmt.Errorf("user %q not found", name)
		}
		return u, nil
	}
	password := func() (string, error) {
		if !*pwStdin {
			return "", nil
		}
		return readPassword(stdin)
	}

	switch cmd {
	case "list":
		if len(rest) != 0 {
			return errors.New("user list takes no arguments")
		}
		us, err := svc.ListUsers(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USERNAME\tROLE\tSTATUS\tPROVIDER\tPASSKEYS\tTOKENS\tLAST LOGIN")
		for _, u := range us {
			status := "enabled"
			if u.Disabled {
				status = "disabled"
			} else if u.MustChangePassword {
				status = "must-change-password"
			}
			last := "-"
			if u.LastLoginAt != nil {
				last = u.LastLoginAt.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", u.Username, u.Role, status, u.Provider, u.PasskeyCount, u.TokenCount, last)
		}
		return tw.Flush()
	case "add":
		name, err := needName(1)
		if err != nil {
			return err
		}
		if *role == "" {
			return errors.New("user add: --role is required (viewer, operator or admin)")
		}
		pw, err := password()
		if err != nil {
			return err
		}
		u, gen, err := svc.CreateUser(ctx, name, *display, contracts.Role(*role), pw)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "user: %s\n", u.Username)
		if gen != "" {
			fmt.Fprintf(stdout, "password: %s\n", gen)
		}
		return nil
	case "passwd":
		name, err := needName(1)
		if err != nil {
			return err
		}
		u, err := lookup(name)
		if err != nil {
			return err
		}
		pw, err := password()
		if err != nil {
			return err
		}
		gen, err := svc.ResetPassword(ctx, u.ID, pw, pw == "")
		if err != nil {
			return err
		}
		if gen != "" {
			fmt.Fprintf(stdout, "user: %s\npassword: %s\n", u.Username, gen)
		}
		return nil
	case "set-role":
		if len(rest) != 2 {
			return errors.New("usage: csd-app user set-role <name> <viewer|operator|admin>")
		}
		u, err := lookup(rest[0])
		if err != nil {
			return err
		}
		r := contracts.Role(rest[1])
		_, err = svc.UpdateUser(ctx, u.ID, auth.UserPatch{Role: &r})
		return err
	case "disable", "enable":
		name, err := needName(1)
		if err != nil {
			return err
		}
		u, err := lookup(name)
		if err != nil {
			return err
		}
		dis := cmd == "disable"
		_, err = svc.UpdateUser(ctx, u.ID, auth.UserPatch{Disabled: &dis})
		return err
	case "delete":
		name, err := needName(1)
		if err != nil {
			return err
		}
		u, err := lookup(name)
		if err != nil {
			return err
		}
		return svc.DeleteUser(ctx, u.ID)
	case "reset-passkeys":
		name, err := needName(1)
		if err != nil {
			return err
		}
		u, err := lookup(name)
		if err != nil {
			return err
		}
		n, err := svc.ResetPasskeys(ctx, u.ID)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "removed %d passkey(s)\n", n)
		return nil
	case "revoke-sessions":
		name, err := needName(1)
		if err != nil {
			return err
		}
		u, err := lookup(name)
		if err != nil {
			return err
		}
		n, err := svc.RevokeSessions(ctx, u.ID)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked %d session(s)\n", n)
		return nil
	case "bootstrap":
		if len(rest) != 0 {
			return errors.New("user bootstrap takes no arguments")
		}
		pw, err := svc.Bootstrap(ctx)
		if err != nil {
			return err
		}
		if pw != "" {
			fmt.Fprintf(stdout, "user: %s\npassword: %s\n", auth.BootstrapUsername, pw)
		}
		return nil
	default:
		fs.Usage()
		return fmt.Errorf("unknown user command %q", cmd)
	}
}

// userStdin is read by `user ... --password-stdin` (tests replace it).
var userStdin io.Reader = os.Stdin
