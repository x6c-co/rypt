package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// convert writes the result of fn on the file in to the file out. It writes
// to a temporary file first, so out is only ever a complete result.
func convert(in, out string, force bool, fn func(w io.Writer, r io.Reader) error) error {
	// Checked before opening, because opening a named pipe can block.
	info, err := os.Stat(in)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", in)
	}
	if err := checkOutput(info, out, force); err != nil {
		return err
	}

	r, err := os.Open(in)
	if err != nil {
		return err
	}
	defer r.Close()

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
		return errors.New("the input and output are the same file")
	}

	return nil
}
