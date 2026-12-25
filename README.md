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

`rypt audit-log` shows the latest 100 of those wraps and unwraps, newest first,
with the time in UTC, the version of the key, and the ID of the API request. An
entry can occasionally be missing.

`rypt help` lists the flags. They go before the file.

- The original file is kept. An existing output file is only replaced with
  `-f`.
- An output file appears only once it is complete, and only you can read it.
- The exit code is 0 for success, 1 for a failure, and 2 for a usage error.

When `rypt decrypt` writes to standard output, it writes each part of the file
as soon as it has checked it. It finds out that a file was cut short only at
the end, so do not use the output if the exit code is not 0. In a shell
script, `set -o pipefail` makes a pipeline fail too.

The file format is described in [format.go](format.go).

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

// Encrypt and Decrypt write to an io.Writer and read from an io.Reader.
var encrypted bytes.Buffer
if err := client.Encrypt(ctx, keyID, &encrypted, src); err != nil {
	return err
}

// The key ID is in the encrypted data.
if err := client.Decrypt(ctx, dst, &encrypted); err != nil {
	return err // do not use what was written to dst
}
```

The format is the same as the command's, so each can decrypt what the other
encrypted. `Decrypt` writes each part of the data as soon as it has checked it,
so if it returns an error, the output is incomplete and must not be used.

For other uses, `Wrap` and `Unwrap` give you a data key to encrypt with
yourself:

```go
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

For example, many small values, such as database fields, can share a data key.
Store the wrapped data key and the key ID, unwrap the data key once when your
program starts, and then encrypt and decrypt without calling the API:

```go
block, err := aes.NewCipher(unwrapped.DataKey)
if err != nil {
	return err
}
aead, err := cipher.NewGCMWithRandomNonce(block)
if err != nil {
	return err
}

// The additional data ties the value to its place, so that it does not
// decrypt if it is copied to another row or column.
aad := []byte("users.phone:" + userID)
encrypted := aead.Seal(nil, nil, []byte(phone), aad)

decrypted, err := aead.Open(nil, nil, encrypted, aad)
if err != nil {
	return err
}
```

Store an ID for the data key with each value, so that you can change to a new
data key later. `RotateKey` does not change data keys. Do not encrypt more than
2^32 values with one data key, counting updates.

`GetKey`, `GetKeyMetrics` and `GetKeyAuditLog` return information about a key,
`RotateKey` adds a version to it, and `CheckAPIKey` checks the API key. An error
response from the API is a `*rypt.Error`, with the status code and the ID of the
request, which identifies it in the API's logs. `Wrap` and `Unwrap` return the ID
of their request too, which finds them in the audit log. The API is described in
[api.yaml](api.yaml).

The client needs TLS 1.3 or later. It uses the proxy in `HTTPS_PROXY`, if that
is set.

## License

[MIT](LICENSE)
