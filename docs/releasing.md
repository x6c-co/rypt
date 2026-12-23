# Releasing

Tag a commit on `main` and push the tag:

```sh
git tag -a v1.2.3 -m v1.2.3
git push origin v1.2.3
```

[release.yml](../.github/workflows/release.yml) then tests, builds, signs and
publishes the release. A tag with a suffix, such as `v1.2.3-rc.1`, becomes a
pre-release. If any step fails, nothing is published.

## macOS signing

The macOS binaries are signed with a Developer ID Application certificate and
notarized by Apple. This needs five repository secrets:

| Secret | Contents |
| --- | --- |
| `MACOS_SIGN_P12` | Base64 of a `.p12` file with the certificate and its private key |
| `MACOS_SIGN_PASSWORD` | The password of the `.p12` file |
| `MACOS_NOTARY_KEY` | Base64 of an App Store Connect API key, `AuthKey_<key ID>.p8` |
| `MACOS_NOTARY_KEY_ID` | The ID of that key |
| `MACOS_NOTARY_ISSUER_ID` | The issuer ID shown above the list of API keys |

The `.p12` file must also have Apple's Developer ID intermediate certificate
and the Apple Root CA. Without the root, quill writes a designated requirement
that no binary satisfies
([anchore/quill#945](https://github.com/anchore/quill/issues/945)), and the
`check-macos` job fails. This lists what is in the file, which should be three
certificates:

```sh
openssl pkcs12 -in Certificates.p12 -nokeys | grep ^subject
```

Apple has both certificates at <https://www.apple.com/certificateauthority/>.
To make the file again with them, from the private key and PEM certificates:

```sh
cat DeveloperIDG2CA.pem AppleRootCA.pem > chain.pem
openssl pkcs12 -export -inkey key.pem -in developerID_application.pem \
  -certfile chain.pem -out Certificates.p12
```

Then set the secrets, on the machine that has the files. `gh` asks for the values that are
not piped in.

```sh
base64 < Certificates.p12 | tr -d '\n' | gh secret set MACOS_SIGN_P12 -R x6c-co/rypt
gh secret set MACOS_SIGN_PASSWORD -R x6c-co/rypt
base64 < AuthKey_ABC123DEFG.p8 | tr -d '\n' | gh secret set MACOS_NOTARY_KEY -R x6c-co/rypt
gh secret set MACOS_NOTARY_KEY_ID -R x6c-co/rypt
gh secret set MACOS_NOTARY_ISSUER_ID -R x6c-co/rypt
```

The release workflow checks the signatures on a Mac before it publishes. To
check a downloaded binary yourself:

```sh
codesign --verify --strict --verbose=2 --check-notarization -R=notarized rypt-darwin-arm64
codesign -d --verbose=2 rypt-darwin-arm64    # Authority=Developer ID Application: ...
```

If notarization fails with `REQUIRED_AGREEMENTS_MISSING_OR_EXPIRED`, the
Account Holder has to accept Apple's current license agreement at
<https://developer.apple.com/account>. It can take some minutes to count.
