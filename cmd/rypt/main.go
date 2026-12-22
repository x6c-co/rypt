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
	"uuid"

	"github.com/x6c-co/rypt"
)

const usage = `rypt encrypts and decrypts files. File contents never leave this machine.

Usage:
  rypt encrypt [-k KEY_ID] [-o OUTPUT] [-f] FILE
  rypt decrypt [-o OUTPUT] [-f] FILE
  rypt rotate [-k KEY_ID]
  rypt version

rotate adds a new version to a key, for encrypting from then on. Files that
were encrypted before still decrypt, and are not changed.

FILE can be - for standard input, and OUTPUT can be - for standard output.
If decrypt to standard output fails, do not use what it wrote.

Flags:
  -k  ID of the key to encrypt with or rotate (default: $RYPT_KEY_ID)
  -o  output file (default: FILE.rypt to encrypt, FILE without .rypt to decrypt,
      - if FILE is -)
  -f  replace the output file if it exists

Environment:
  RYPT_API_KEY  API key (required)
  RYPT_KEY_ID   ID of the key to encrypt with or rotate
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
		return encryptFile(ctx, client, keyID, w, r)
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
		return decryptFile(ctx, client, w, r)
	})

	return wrote(*out), err
}

// rotate rotates a key and returns the message to print.
func rotate(ctx context.Context, args []string) (string, error) {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	key := fs.String("k", os.Getenv("RYPT_KEY_ID"), "")
	if err := parse(fs, args); err != nil {
		return "", err
	}
	// Such as a key ID without -k, which must not rotate the default key.
	if fs.NArg() > 0 {
		return "", usageError(fmt.Sprintf("unexpected argument %q: use -k to give a key ID", fs.Arg(0)))
	}
	keyID, err := parseKeyID(*key)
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
