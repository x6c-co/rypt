package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// dash is the file name that means standard input or output.
const dash = "-"

// stdio is the process's standard input and output.
type stdio struct {
	in, out *os.File
}

// convert writes the result of fn on the file in to the file out. It writes
// to a temporary file first, so out is only ever a complete result, unless
// it is standard output.
func convert(ctx context.Context, std stdio, in, out string, force bool, fn func(w io.Writer, r io.Reader) error) error {
	file := std.in
	if in != dash {
		// Checked before opening, because opening a named pipe can block.
		info, err := os.Stat(in)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", in)
		}

		file, err = os.Open(in)
		if err != nil {
			return err
		}
		defer file.Close()
	}

	info, err := file.Stat()
	if err != nil {
		return err
	}
	r := &reader{ctx, file}

	if out == dash {
		// Appending a file to itself would never end.
		outInfo, err := std.out.Stat()
		if err != nil {
			return err
		}
		if outInfo.Mode().IsRegular() && os.SameFile(info, outInfo) {
			return errSameFile
		}

		return fn(std.out, r)
	}

	if err := checkOutput(info, out, force); err != nil {
		return err
	}

	// CreateTemp makes a file that only its owner can read.
	tmp, err := os.CreateTemp(filepath.Dir(out), ".rypt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails once the file is renamed
	defer tmp.Close()

	if err := fn(tmp, r); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Checked again, because out may have appeared in the meantime.
	if err := checkOutput(info, out, force); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), out)
}

var errSameFile = errors.New("the input and output are the same file")

// checkOutput returns an error if out must not be written.
func checkOutput(in fs.FileInfo, out string, force bool) error {
	// Lstat, so that a dangling symlink counts as an existing file.
	if _, err := os.Lstat(out); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if !force {
		return fmt.Errorf("%s already exists: use -f to replace it", out)
	}

	info, err := os.Stat(out)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", out)
	}
	if os.SameFile(in, info) {
		return errSameFile
	}

	return nil
}

// reader reads from r until ctx is done, even if a read is blocked, as one
// from a terminal or a pipe can be.
type reader struct {
	ctx context.Context
	r   io.Reader
}

func (r *reader) Read(p []byte) (int, error) {
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	// The read gets its own buffer, because it can outlive this call.
	buf := make([]byte, len(p))
	go func() {
		n, err := r.r.Read(buf)
		done <- result{n, err}
	}()

	select {
	case res := <-done:
		return copy(p, buf[:res.n]), res.err
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	}
}

// isTerminal reports whether f is a terminal, or another character device
// that is not the null device.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&fs.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)

	return err != nil || !os.SameFile(info, null)
}
