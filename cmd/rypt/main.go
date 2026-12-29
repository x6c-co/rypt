// Command rypt encrypts and decrypts files with keys held by rypt.sh.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"uuid"

	"github.com/x6c-co/rypt"
)

const usage = `rypt encrypts and decrypts files. File contents never leave this machine.

Usage:
  rypt encrypt [-k KEY_ID] [-o OUTPUT] [-f] FILE
  rypt decrypt [-o OUTPUT] [-f] FILE
  rypt rotate [-k KEY_ID]
  rypt check [-k KEY_ID]
  rypt metrics [-k KEY_ID]
  rypt audit-log [-k KEY_ID]
  rypt version

rotate adds a new version to a key, for encrypting from then on. Files that
were encrypted before still decrypt, and are not changed.

check checks the API key and, if there is a key ID, that the API key can use
that key. metrics shows how many times each version of a key has wrapped and
unwrapped a data key: once for each file encrypted or decrypted. audit-log
shows the latest 100 of those wraps and unwraps, newest first.

FILE can be - for standard input, and OUTPUT can be - for standard output.
If decrypt to standard output fails, do not use what it wrote.

Flags:
  -k  ID of the key to use (default: $RYPT_KEY_ID)
  -o  output file (default: FILE.rypt to encrypt, FILE without .rypt to decrypt,
      - if FILE is -)
  -f  replace the output file if it exists

Environment:
  RYPT_API_KEY  API key (required)
  RYPT_KEY_ID   ID of the key to use, except to decrypt
  RYPT_API_URL  API base URL (default: https://api.rypt.sh)
`

const fileSuffix = ".rypt"

// usageError is a mistake in how the command was called.
type usageError string

func (e usageError) Error() string { return string(e) }

func main() {
	// An interrupt cancels ctx, so that the temporary file is removed.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A second interrupt ends the process at once, in case it is stuck.
	context.AfterFunc(ctx, stop)

	os.Exit(run(ctx, os.Args[1:], stdio{os.Stdin, os.Stdout}, os.Stderr))
}

// run runs the command and returns its exit code: 0 for success, 1 for a
// failure, and 2 for a usage error.
func run(ctx context.Context, args []string, std stdio, stderr io.Writer) int {
	var msg string
	err := error(usageError("no command given"))

	if len(args) > 0 {
		switch args[0] {
		case "encrypt":
			msg, err = encrypt(ctx, args[1:], std)
		case "decrypt":
			msg, err = decrypt(ctx, args[1:], std)
		case "rotate":
			msg, err = rotate(ctx, args[1:])
		case "check":
			msg, err = check(ctx, args[1:])
		case "metrics":
			msg, err = metrics(ctx, args[1:])
		case "audit-log":
			msg, err = auditLog(ctx, args[1:])
		case "version", "-version", "--version":
			fmt.Fprintln(std.out, "rypt", buildVersion())
			return 0
		case "help", "-h", "-help", "--help":
			err = flag.ErrHelp
		default:
			err = usageError(fmt.Sprintf("unknown command %q", args[0]))
		}
	}

	var usageErr usageError
	switch {
	case err == nil:
		if msg != "" {
			fmt.Fprintln(std.out, msg)
		}
		return 0
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(std.out, usage)
		return 0
	case errors.As(err, &usageErr):
		fmt.Fprintf(stderr, "error: %v\nRun \"rypt help\" for usage.\n", err)
		return 2
	default:
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
}

// encrypt encrypts a file and returns the message to print.
func encrypt(ctx context.Context, args []string, std stdio) (string, error) {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	key := fs.String("k", os.Getenv("RYPT_KEY_ID"), "")
	out := fs.String("o", "", "")
	force := fs.Bool("f", false, "")
	in, err := parseFile(fs, args)
	if err != nil {
		return "", err
	}
	keyID, err := parseKeyID(*key)
	if err != nil {
		return "", err
	}
	if *out == "" {
		*out = in + fileSuffix
		if in == dash {
			*out = dash
		}
	}
	if *out == dash && isTerminal(std.out) {
		return "", usageError("not writing encrypted data to a terminal: use -o or redirect the output")
	}

	client, err := newClient()
	if err != nil {
		return "", err
	}

	err = convert(ctx, std, in, *out, *force, func(w io.Writer, r io.Reader) error {
		return client.Encrypt(ctx, keyID.String(), w, r)
	})

	return wrote(*out), err
}

// decrypt decrypts a file and returns the message to print.
func decrypt(ctx context.Context, args []string, std stdio) (string, error) {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	out := fs.String("o", "", "")
	force := fs.Bool("f", false, "")
	in, err := parseFile(fs, args)
	if err != nil {
		return "", err
	}

	if *out == "" && in == dash {
		*out = dash
	}
	if *out == "" {
		name, ok := strings.CutSuffix(in, fileSuffix)
		if !ok || name == "" || os.IsPathSeparator(name[len(name)-1]) {
			return "", usageError(fmt.Sprintf("cannot tell the output name from %q: use -o", in))
		}
		*out = name
	}

	client, err := newClient()
	if err != nil {
		return "", err
	}

	err = convert(ctx, std, in, *out, *force, func(w io.Writer, r io.Reader) error {
		return client.Decrypt(ctx, w, r)
	})

	return wrote(*out), err
}

// rotate rotates a key and returns the message to print.
func rotate(ctx context.Context, args []string) (string, error) {
	key, err := parseKeyFlag("rotate", args)
	if err != nil {
		return "", err
	}
	keyID, err := parseKeyID(key)
	if err != nil {
		return "", err
	}

	client, err := newClient()
	if err != nil {
		return "", err
	}

	res, err := client.RotateKey(ctx, keyID.String())
	if err != nil {
		return "", fmt.Errorf("rotate key %s: %w", keyID, err)
	}

	return fmt.Sprintf("rotated key %s to version %d", keyID, res.PrimaryVersion), nil
}

// check checks the API key, and the key if there is one, and returns the
// message to print.
func check(ctx context.Context, args []string) (string, error) {
	key, err := parseKeyFlag("check", args)
	if err != nil {
		return "", err
	}
	var keyID uuid.UUID
	if key != "" {
		if keyID, err = parseKeyID(key); err != nil {
			return "", err
		}
	}

	client, err := newClient()
	if err != nil {
		return "", err
	}

	if err := client.CheckAPIKey(ctx); err != nil {
		return "", fmt.Errorf("check API key: %w", err)
	}
	msg := "the API key is valid"
	if key == "" {
		return msg, nil
	}

	res, err := client.GetKey(ctx, keyID.String())
	if err != nil {
		return "", fmt.Errorf("%s, but check key %s: %w", msg, keyID, err)
	}

	return fmt.Sprintf("%s\nkey %s is at version %d, created %s",
		msg, keyID, res.PrimaryVersion, res.CreatedAt.Format(time.DateOnly)), nil
}

// metrics returns a table of how often each version of a key was used.
func metrics(ctx context.Context, args []string) (string, error) {
	key, err := parseKeyFlag("metrics", args)
	if err != nil {
		return "", err
	}
	keyID, err := parseKeyID(key)
	if err != nil {
		return "", err
	}

	client, err := newClient()
	if err != nil {
		return "", err
	}

	res, err := client.GetKeyMetrics(ctx, keyID.String())
	if err != nil {
		return "", fmt.Errorf("get metrics of key %s: %w", keyID, err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%7s  %10s  %10s", "VERSION", "WRAPS", "UNWRAPS")
	for _, v := range res.Versions {
		fmt.Fprintf(&b, "\n%7d  %10d  %10d", v.Version, v.Wraps, v.Unwraps)
	}

	return b.String(), nil
}

// auditLog returns a table of the latest uses of a key.
func auditLog(ctx context.Context, args []string) (string, error) {
	key, err := parseKeyFlag("audit-log", args)
	if err != nil {
		return "", err
	}
	keyID, err := parseKeyID(key)
	if err != nil {
		return "", err
	}

	client, err := newClient()
	if err != nil {
		return "", err
	}

	res, err := client.GetKeyAuditLog(ctx, keyID.String())
	if err != nil {
		return "", fmt.Errorf("get audit log of key %s: %w", keyID, err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%-20s  %-9s  %7s  %s", "TIME", "OPERATION", "VERSION", "REQUEST ID")
	for _, e := range res.Entries {
		requestID := e.RequestID
		if requestID == "" {
			requestID = "-"
		}
		fmt.Fprintf(&b, "\n%-20s  %-9s  %7d  %s",
			e.CreatedAt.UTC().Format(time.RFC3339), e.Operation, e.Version, requestID)
	}

	return b.String(), nil
}

// wrote returns the message for a written file. There is none for standard
// output, where it would be part of the data.
func wrote(out string) string {
	if out == dash {
		return ""
	}

	return "wrote " + out
}

func parseKeyID(s string) (uuid.UUID, error) {
	if s == "" {
		return uuid.UUID{}, usageError("no key ID: use -k or set RYPT_KEY_ID")
	}
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.UUID{}, usageError(fmt.Sprintf("key ID %q is not a UUID", s))
	}

	return id, nil
}

// parse parses a command's flags.
func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard) // run prints the error
	err := fs.Parse(args)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		return usageError(err.Error())
	}

	return err
}

// parseKeyFlag parses the flags of a command that takes only a key ID, and
// returns the key ID, which can be empty.
func parseKeyFlag(name string, args []string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	key := fs.String("k", os.Getenv("RYPT_KEY_ID"), "")
	if err := parse(fs, args); err != nil {
		return "", err
	}
	// Such as a key ID without -k, which must not rotate the default key.
	if fs.NArg() > 0 {
		return "", usageError(fmt.Sprintf("unexpected argument %q: use -k to give a key ID", fs.Arg(0)))
	}

	return *key, nil
}

// parseFile parses a command's flags and returns its one argument, the input
// file.
func parseFile(fs *flag.FlagSet, args []string) (string, error) {
	if err := parse(fs, args); err != nil {
		return "", err
	}

	switch {
	case fs.NArg() == 0 || fs.Arg(0) == "":
		return "", usageError("no file given")
	case fs.NArg() > 1:
		return "", usageError("give one file, after the flags")
	}

	return fs.Arg(0), nil
}

// buildVersion returns the version that the go command recorded in the binary.
func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}

	return "(unknown)"
}

func newClient() (*rypt.Client, error) {
	apiKey := os.Getenv("RYPT_API_KEY")
	if apiKey == "" {
		return nil, usageError("RYPT_API_KEY is not set")
	}

	var opts []rypt.Option
	if url := os.Getenv("RYPT_API_URL"); url != "" {
		opts = append(opts, rypt.WithURL(url))
	}

	return rypt.New(apiKey, opts...), nil
}
