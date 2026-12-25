package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testKeyID  = "b304a5c5-e2f4-4073-bb10-2bbd8ddb0714"
	otherKeyID = "00000000-0000-4000-8000-000000000000" // not in the fake API

	// From the file format, which the rypt package does not export.
	chunkSize     = 64 * 1024
	chunkOverhead = 12 + 16 // nonce and tag
	dataKeySize   = 32

	// The fake API's wrapped data keys are the data key after a prefix.
	wrappedPrefix = "wrapped:"
	headerSize    = 4 + 1 + 16 + 2 + len(wrappedPrefix) + dataKeySize
)

// fakeAPI starts a fake of the API, points the command at it, and returns
// the number of requests it has had.
func fakeAPI(t *testing.T) *atomic.Int32 {
	t.Helper()

	type body struct {
		DataKey        []byte `json:"data_key,omitempty"`
		WrappedDataKey []byte `json:"wrapped_data_key,omitempty"`
	}
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fail := func(status int, msg string) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			fail(401, "unauthorized")
			return
		}

		var req body
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			fail(400, "invalid request body")
			return
		}

		switch r.URL.Path {
		case "/":
			io.WriteString(w, `{"message":"Hello, World!"}`)
		case "/v1/keys/" + testKeyID:
			io.WriteString(w, `{"id":"`+testKeyID+`","primary_version":2,"created_at":"2026-12-21T12:36:59.123456Z"}`)
		case "/v1/keys/" + testKeyID + "/metrics":
			io.WriteString(w, `{"versions":[{"version":1,"wraps":120,"unwraps":340},{"version":2,"wraps":15,"unwraps":0}]}`)
		case "/v1/keys/" + testKeyID + "/audit-log":
			io.WriteString(w, `{"entries":[
				{"operation":"unwrap","version":2,"created_at":"2026-12-21T12:40:10.654321Z","request_id":"5f0c6a1e-8d0b-4c0e-9a55-3f1d2f7f6b21"},
				{"operation":"wrap","version":1,"created_at":"2026-12-21T12:36:59.123456Z","request_id":null}]}`)
		case "/v1/keys/" + testKeyID + "/wrap":
			if len(req.DataKey) != 0 {
				t.Error("the command sent a data key")
			}
			key := make([]byte, dataKeySize)
			rand.Read(key)
			json.NewEncoder(w).Encode(body{key, append([]byte(wrappedPrefix), key...)})
		case "/v1/keys/" + testKeyID + "/unwrap":
			key, ok := bytes.CutPrefix(req.WrappedDataKey, []byte(wrappedPrefix))
			if !ok || len(key) != dataKeySize {
				fail(400, "wrapped_data_key is not valid for this key")
				return
			}
			json.NewEncoder(w).Encode(body{DataKey: key})
		case "/v1/keys/" + testKeyID + "/rotate":
			io.WriteString(w, `{"primary_version":2}`)
		default:
			fail(404, "not found")
		}
	}))
	t.Cleanup(srv.Close)

	t.Setenv("RYPT_API_KEY", "test-key")
	t.Setenv("RYPT_API_URL", srv.URL)
	t.Setenv("RYPT_KEY_ID", testKeyID)

	return &calls
}

// runRypt runs the command, checks its exit code, and returns everything it
// printed.
func runRypt(t *testing.T, wantCode int, args ...string) string {
	t.Helper()
	stdout, stderr := pipeRypt(t, wantCode, nil, args...)
	return string(stdout) + stderr
}

// pipeRypt is like runRypt, but gives the command standard input.
func pipeRypt(t *testing.T, wantCode int, stdin []byte, args ...string) (stdout []byte, stderr string) {
	t.Helper()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "stdin"), stdin)
	in, err := os.Open(filepath.Join(dir, "stdin"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	var errOut bytes.Buffer
	if code := run(t.Context(), args, stdio{in, out}, &errOut); code != wantCode {
		t.Fatalf("rypt %s: exit code %d, want %d: %s", strings.Join(args, " "), code, wantCode, errOut.String())
	}

	return read(t, out.Name()), errOut.String()
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkDir checks that dir has only these files, so no temporary ones.
func checkDir(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
}

func TestRoundTrip(t *testing.T) {
	fakeAPI(t)

	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize} {
		dir := t.TempDir()
		path := filepath.Join(dir, "a.txt")
		data := make([]byte, size)
		rand.Read(data)
		write(t, path, data)

		runRypt(t, 0, "encrypt", path)
		checkDir(t, dir, "a.txt", "a.txt.rypt")

		chunks := max(1, (size+chunkSize-1)/chunkSize)
		encrypted := read(t, path+".rypt")
		if want := headerSize + size + chunks*chunkOverhead; len(encrypted) != want {
			t.Errorf("size %d: encrypted size = %d, want %d", size, len(encrypted), want)
		}
		if size > 16 && bytes.Contains(encrypted, data[:16]) {
			t.Errorf("size %d: the encrypted file has plaintext in it", size)
		}

		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		runRypt(t, 0, "decrypt", path+".rypt")
		if !bytes.Equal(read(t, path), data) {
			t.Errorf("size %d: the decrypted file differs", size)
		}
	}
}

func TestDecryptDamagedFile(t *testing.T) {
	fakeAPI(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	write(t, path, make([]byte, 3*chunkSize))
	runRypt(t, 0, "encrypt", path)
	good := read(t, path+".rypt")

	const sealed = chunkSize + chunkOverhead
	flip := func(i int) func([]byte) []byte {
		return func(b []byte) []byte { b[i] ^= 1; return b }
	}

	tests := []struct {
		name   string
		damage func([]byte) []byte
		want   string
	}{
		{"magic", flip(0), "not a file that rypt encrypted"},
		{"version", flip(4), "unsupported file version 3"},
		{"key ID", flip(5), "status 404"},
		{"wrapped size", flip(22), "status 400"},
		{"wrapped size zero", func(b []byte) []byte { b[21], b[22] = 0, 0; return b }, "damaged"},
		{"wrapped size too big", func(b []byte) []byte { b[21] = 0xff; return b }, "damaged"},
		{"wrapped data key", flip(headerSize - 1), "damaged"},
		{"first nonce", flip(headerSize), "damaged"},
		{"first chunk", flip(headerSize + 12), "damaged"},
		{"last tag", flip(len(good) - 1), "damaged"},
		{"empty file", func(b []byte) []byte { return nil }, "not a file that rypt encrypted"},
		{"cut in fixed header", func(b []byte) []byte { return b[:10] }, "damaged"},
		{"cut in wrapped data key", func(b []byte) []byte { return b[:headerSize-1] }, "damaged"},
		{"no chunks", func(b []byte) []byte { return b[:headerSize] }, "damaged"},
		{"last chunk missing", func(b []byte) []byte { return b[:headerSize+2*sealed] }, "damaged"},
		{"cut in chunk", func(b []byte) []byte { return b[:len(b)-100] }, "damaged"},
		{"byte added", func(b []byte) []byte { return append(b, 0) }, "damaged"},
		{"chunks swapped", func(b []byte) []byte {
			first, second := b[headerSize:headerSize+sealed], b[headerSize+sealed:headerSize+2*sealed]
			return slices.Concat(b[:headerSize], second, first, b[headerSize+2*sealed:])
		}, "damaged"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "b.rypt"), tt.damage(bytes.Clone(good)))
			if out := runRypt(t, 1, "decrypt", filepath.Join(dir, "b.rypt")); !strings.Contains(out, tt.want) {
				t.Errorf("output = %q, want %q", out, tt.want)
			}
			checkDir(t, dir, "b.rypt")
		})
	}
}

func TestHeaderFields(t *testing.T) {
	fakeAPI(t)
	path := filepath.Join(t.TempDir(), "a")
	write(t, path, []byte("hello"))
	runRypt(t, 0, "encrypt", path)

	want := "RYPT\x02" +
		"\xb3\x04\xa5\xc5\xe2\xf4\x40\x73\xbb\x10\x2b\xbd\x8d\xdb\x07\x14" +
		"\x00\x28" + wrappedPrefix
	if got := read(t, path+".rypt"); !bytes.HasPrefix(got, []byte(want)) {
		t.Errorf("header = %q, want prefix %q", got[:headerSize], want)
	}
}

func TestExistingOutput(t *testing.T) {
	calls := fakeAPI(t)
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	write(t, in, []byte("new"))
	write(t, out, []byte("old"))

	runRypt(t, 1, "encrypt", "-o", out, in)
	if got := string(read(t, out)); got != "old" {
		t.Errorf("out = %q, want it unchanged", got)
	}
	runRypt(t, 1, "encrypt", "-f", "-o", in, in)
	runRypt(t, 1, "encrypt", "-f", "-o", dir, in)
	if n := calls.Load(); n != 0 {
		t.Errorf("%d API calls for refused commands", n)
	}

	runRypt(t, 0, "encrypt", "-f", "-o", out, in)
	runRypt(t, 0, "decrypt", "-f", "-o", in, out)
	if got := string(read(t, in)); got != "new" {
		t.Errorf("in = %q", got)
	}
	checkDir(t, dir, "in", "out")
}

func TestOutputAppearsDuringRun(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	write(t, in, nil)

	err := convert(t.Context(), stdio{}, in, out, false, func(w io.Writer, r io.Reader) error {
		write(t, out, []byte("other"))
		return nil
	})
	if err == nil || string(read(t, out)) != "other" {
		t.Errorf("err = %v, out = %q", err, read(t, out))
	}
	checkDir(t, dir, "in", "out")
}

func TestInterrupt(t *testing.T) {
	fakeAPI(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	write(t, path, []byte("hello"))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := run(ctx, []string{"encrypt", path}, stdio{}, io.Discard); code != 1 {
		t.Errorf("exit code = %d", code)
	}
	checkDir(t, dir, "a")
}

func TestPipes(t *testing.T) {
	fakeAPI(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	data := make([]byte, 2*chunkSize+1)
	rand.Read(data)

	// Standard input to standard output, with nothing else in the output.
	encrypted, _ := pipeRypt(t, 0, data, "encrypt", "-")
	if got, _ := pipeRypt(t, 0, encrypted, "decrypt", "-"); !bytes.Equal(got, data) {
		t.Error("the decrypted data differs")
	}

	// Standard input to a file, and a file to standard output.
	pipeRypt(t, 0, data, "encrypt", "-o", path, "-")
	if got, _ := pipeRypt(t, 0, nil, "decrypt", "-o", "-", path); !bytes.Equal(got, data) {
		t.Error("the decrypted file differs")
	}
	checkDir(t, dir, "a")

	// Only checked chunks are written, and the cut is still an error.
	cut := encrypted[:headerSize+2*(chunkSize+chunkOverhead)]
	got, stderr := pipeRypt(t, 1, cut, "decrypt", "-")
	if !bytes.Equal(got, data[:chunkSize]) || !strings.Contains(stderr, "damaged") {
		t.Errorf("wrote %d bytes, stderr = %q", len(got), stderr)
	}
}

func TestAppendToInput(t *testing.T) {
	calls := fakeAPI(t)
	path := filepath.Join(t.TempDir(), "a")
	write(t, path, []byte("hello"))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if code := run(t.Context(), []string{"encrypt", "-o", "-", path}, stdio{out: f}, io.Discard); code != 1 {
		t.Errorf("exit code = %d", code)
	}
	if got := string(read(t, path)); got != "hello" || calls.Load() != 0 {
		t.Errorf("file = %q, API calls = %d", got, calls.Load())
	}
}

func TestInterruptBlockedRead(t *testing.T) {
	fakeAPI(t)
	dir := t.TempDir()
	in, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer w.Close()

	// Nothing is ever written to the pipe.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if code := run(ctx, []string{"encrypt", "-o", filepath.Join(dir, "a"), "-"}, stdio{in: in}, io.Discard); code != 1 {
		t.Errorf("exit code = %d", code)
	}
	checkDir(t, dir)
}

func TestRotate(t *testing.T) {
	calls := fakeAPI(t)
	want := "rotated key " + testKeyID + " to version 2\n"

	if out := runRypt(t, 0, "rotate"); out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	if out := runRypt(t, 1, "rotate", "-k", otherKeyID); !strings.Contains(out, otherKeyID+": rypt: status 404") {
		t.Errorf("output = %q", out)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("%d API calls, want 2", n)
	}
}

func TestCheck(t *testing.T) {
	fakeAPI(t)

	want := "the API key is valid\nkey " + testKeyID + " is at version 2, created 2026-12-21\n"
	if out := runRypt(t, 0, "check"); out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	if out := runRypt(t, 1, "check", "-k", otherKeyID); !strings.Contains(out, otherKeyID+": rypt: status 404") {
		t.Errorf("output = %q", out)
	}

	t.Setenv("RYPT_KEY_ID", "")
	if out := runRypt(t, 0, "check"); out != "the API key is valid\n" {
		t.Errorf("output without a key ID = %q", out)
	}
	t.Setenv("RYPT_API_KEY", "wrong")
	if out := runRypt(t, 1, "check"); !strings.Contains(out, "check API key: rypt: status 401") {
		t.Errorf("output = %q", out)
	}
}

func TestMetrics(t *testing.T) {
	fakeAPI(t)

	want := "" +
		"VERSION       WRAPS     UNWRAPS\n" +
		"      1         120         340\n" +
		"      2          15           0\n"
	if out := runRypt(t, 0, "metrics"); out != want {
		t.Errorf("output:\n%swant:\n%s", out, want)
	}
	if out := runRypt(t, 1, "metrics", "-k", otherKeyID); !strings.Contains(out, otherKeyID+": rypt: status 404") {
		t.Errorf("output = %q", out)
	}
}

func TestAuditLog(t *testing.T) {
	fakeAPI(t)

	want := "" +
		"TIME                  OPERATION  VERSION  REQUEST ID\n" +
		"2026-12-21T12:40:10Z  unwrap           2  5f0c6a1e-8d0b-4c0e-9a55-3f1d2f7f6b21\n" +
		"2026-12-21T12:36:59Z  wrap             1  -\n"
	if out := runRypt(t, 0, "audit-log"); out != want {
		t.Errorf("output:\n%swant:\n%s", out, want)
	}
	if out := runRypt(t, 1, "audit-log", "-k", otherKeyID); !strings.Contains(out, otherKeyID+": rypt: status 404") {
		t.Errorf("output = %q", out)
	}
}

func TestVersion(t *testing.T) {
	if out := runRypt(t, 0, "version"); !strings.HasPrefix(out, "rypt ") || len(out) < len("rypt x\n") {
		t.Errorf("output = %q", out)
	}
}

func TestAPIError(t *testing.T) {
	fakeAPI(t)
	t.Setenv("RYPT_API_KEY", "wrong")
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	write(t, path, []byte("hello"))

	if out := runRypt(t, 1, "encrypt", path); !strings.Contains(out, "401: unauthorized") {
		t.Errorf("output = %q", out)
	}
	checkDir(t, dir, "a")
}

func TestUsage(t *testing.T) {
	calls := fakeAPI(t)
	path := filepath.Join(t.TempDir(), "a")
	write(t, path, []byte("hello"))

	for _, args := range [][]string{
		{},
		{"nope"},
		{"encrypt"},
		{"encrypt", "-x", path},
		{"encrypt", path, "-f"},
		{"encrypt", "-k", "nope", path},
		{"encrypt", "-k", "", path},
		{"decrypt", path},
		{"rotate", "-k", "nope"},
		{"rotate", "-k", ""},
		{"rotate", testKeyID},
		{"check", "-k", "nope"},
		{"check", testKeyID},
		{"metrics", "-k", ""},
		{"metrics", testKeyID},
		{"audit-log", "-k", ""},
		{"audit-log", testKeyID},
		{"decrypt", filepath.Dir(path) + "/.rypt"},
	} {
		runRypt(t, 2, args...)
	}

	t.Setenv("RYPT_API_KEY", "")
	runRypt(t, 2, "encrypt", path)

	if n := calls.Load(); n != 0 {
		t.Errorf("%d API calls", n)
	}
	for _, args := range [][]string{{"help"}, {"-h"}, {"encrypt", "-h"}} {
		if out := runRypt(t, 0, args...); out != usage {
			t.Errorf("rypt %v = %q", args, out)
		}
	}
}
