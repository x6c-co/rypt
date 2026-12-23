# rypt

Encrypts files with keys held by [rypt.sh](https://rypt.sh). This repository
has the `rypt` command and a Go client for the API.

Each file is encrypted on your machine with its own data key. rypt.sh
generates the data key and wraps it, which means encrypting it with your
rypt.sh key, and the wrapped data key is stored in the encrypted file. rypt.sh
never receives the file's contents. It does handle the data key while it wraps
and unwraps it, but does not store it.

Decrypting needs the API and the key that encrypted the file. Without them,
the file cannot be recovered.

## Command

Download a binary from the
[releases](https://github.com/x6c-co/rypt/releases), or install with Go:

```sh
go install github.com/x6c-co/rypt/cmd/rypt@latest
```

```sh
export RYPT_API_KEY=...
export RYPT_KEY_ID=...    # the key to encrypt with

rypt encrypt report.pdf                      # writes report.pdf.rypt
rypt decrypt report.pdf.rypt                 # writes report.pdf
rypt decrypt -o copy.pdf report.pdf.rypt
tar -cz photos | rypt encrypt - > photos.tgz.rypt
rypt decrypt - < photos.tgz.rypt | tar -xz
```

`rypt rotate` adds a new version to the key, which encrypts files from then on.
Files that were encrypted before still decrypt, and are not changed.

`rypt check` checks the API key and, if there is a key ID, that the API key can
use that key. `rypt metrics` shows how many times each version of the key has
wrapped and unwrapped a data key, which is once for each file encrypted or
decrypted. A count can be slightly low.

`rypt help` lists the flags. They go before the file.

- The original file is kept. An existing output file is only replaced with
  `-f`.
- An output file appears only once it is complete, and only you can read it.
- The exit code is 0 for success, 1 for a failure, and 2 for a usage error.

When `rypt decrypt` writes to standard output, it writes each part of the file
as soon as it has checked it. It finds out that a file was cut short only at
the end, so do not use the output if the exit code is not 0. In a shell
script, `set -o pipefail` makes a pipeline fail too.

The file format is described in [cmd/rypt/format.go](cmd/rypt/format.go).

### Verifying a release

Each binary has a signed record that this repository's release workflow built
it, which the [GitHub CLI](https://cli.github.com) checks:

```sh
gh attestation verify rypt-linux-amd64 -R x6c-co/rypt
```

`SHA256SUMS` has the checksums. In releases after v0.5.0, each binary also has
an SBOM in CycloneDX format, such as `rypt-linux-amd64.cdx.json`, which lists
the Go version and the modules in it.

In releases after v0.6.0, the macOS binaries are signed with a Developer ID
certificate and notarized by Apple.

### FIPS 140

```sh
GOFIPS140=certified go build ./cmd/rypt
```

Releases have this build too, as `rypt-fips-*`. It uses Go's
[FIPS 140-3 cryptographic module](https://go.dev/doc/security/fips140). The
tests also run with `GODEBUG=fips140=only`, which refuses any cryptography
that is not approved. Files are the same with either build.

## Go client

```sh
go get github.com/x6c-co/rypt
```

```go
client := rypt.New(os.Getenv("RYPT_API_KEY"))

// With no DataKey in the request, the server generates one.
wrapped, err := client.Wrap(ctx, rypt.WrapRequest{KeyID: keyID})
if err != nil {
	return err
}
// Encrypt with wrapped.DataKey, and store wrapped.WrappedDataKey.

unwrapped, err := client.Unwrap(ctx, rypt.UnwrapRequest{
	KeyID:          keyID,
	WrappedDataKey: wrapped.WrappedDataKey,
})
if err != nil {
	return err
}
// Decrypt with unwrapped.DataKey.
```

`GetKey` and `GetKeyMetrics` return information about a key, `RotateKey` adds a
version to it, and `CheckAPIKey` checks the API key. An error response from the
API is a `*rypt.Error`, with the status code. The API is described in
[api.yaml](api.yaml).

The client needs TLS 1.3 or later. It uses the proxy in `HTTPS_PROXY`, if that
is set.

## License

[MIT](LICENSE)
