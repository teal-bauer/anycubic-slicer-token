# anycubic-slicer-token

Extract the Anycubic cloud access token from the local Anycubic Slicer Next config. Single static Go binary, standard library only.

## Download

Prebuilt binaries for Windows, Linux and macOS (amd64 and arm64) are attached to each [release](https://github.com/teal-bauer/anycubic-slicer-token/releases). Every CI run also uploads them as workflow artifacts. Files are named `anycubic-slicer-token_<os>_<arch>` (with `.exe` on Windows).

## Usage

```
anycubic-slicer-token [flags]

  --config PATH   path to AnycubicSlicerNext.conf
  --all           print every decrypted key/value in the anycubic_cloud section
  --json          machine-readable JSON output
  --decode-jwt    also print the JWT header and claims (exp/iat/nbf in UTC)
  --help          show usage
```

With no flags it prints the decrypted `access_token`. Log in to Anycubic Slicer Next at least once so the config contains the cloud section.

### Config location

| OS      | Default path                                                                 |
|---------|------------------------------------------------------------------------------|
| Windows | `%APPDATA%\AnycubicSlicerNext\AnycubicSlicerNext.conf`                        |
| macOS   | `~/Library/Application Support/AnycubicSlicerNext/AnycubicSlicerNext.conf`    |
| Linux   | `~/.config/AnycubicSlicerNext/AnycubicSlicerNext.conf`                        |

Under WSL, use `--config /mnt/c/Users/<user>/AppData/Roaming/AnycubicSlicerNext/AnycubicSlicerNext.conf`.

## How the config encryption works

This is the full scheme, so nobody has to reverse it again.

The config file (`AnycubicSlicerNext.conf`) is JSON. The cloud login lives in a top-level section named `anycubic_cloud`, for example:

```json
"anycubic_cloud": {
  "8F38Vz7UeiZf7/ZcSK/y0Q==": true,
  "l1qde7GcMLvhaKcXOcWRLA==": "<344+ base64 chars>"
}
```

Within that section:

- **Key names are encrypted.** `8F38Vz7UeiZf7/ZcSK/y0Q==` decrypts to `autoLogin`, `l1qde7GcMLvhaKcXOcWRLA==` to `access_token`.
- **String values are encrypted.** The `access_token` value decrypts to an RS256 JWT (`eyJhbGciOiJSUzI1...`, issued by `uc.makeronline.com`).
- **Boolean values are plaintext** (`autoLogin` is a real JSON `true`).

Every encrypted field uses the same transform:

```
ciphertext_field = base64_std( AES-256-CBC( utf8(plaintext), KEY, IV ) )   # PKCS7 padding
```

with fixed, hardcoded constants (sequential bytes — not derived from anything):

```
KEY = 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20   (32 bytes)
IV  = 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f                                                   (16 bytes)
```

To decrypt: base64-decode the field, AES-256-CBC decrypt with the key/IV above, strip PKCS7 padding, read as UTF-8. To re-encrypt (e.g. to inject a token), do the reverse — the IV is constant, so output is deterministic.

The file may start with a UTF-8 BOM and ends with a non-JSON `# MD5 checksum ...` line, so decode only the first JSON object (don't parse the whole file).

### Where the constants come from

The key and IV are compiled into Anycubic's `cloud_sdk_cpp.dll` (their closed cloud SDK), in `.rdata`. They were recovered by a known-plaintext attack: a memory dump of the running slicer (via `comsvcs.dll MiniDump`, no admin needed) contains the decrypted JWTs; a JWT's fixed header (`eyJhbGciOiJSUzI1...`) is known plaintext, and scanning the DLLs for a 16/32-byte window whose AES decryption of the config ciphertext reproduces that header pinned down the key and IV.

### AGPL context

Anycubic's slicer is a fork of OrcaSlicer/BambuStudio and is published under the AGPL. The public source ships `AppConfig` **without** any encryption, and the cloud/config-crypto subtree (`src/slic3r/Anycubic/...`, built into `cloud_sdk_cpp.dll`) is not in the repository — it is distributed only as a prebuilt DLL. So the routine that produces these fields is absent from the published source. This tool reads data already stored on your own machine so you can use your own token with your own tooling.

## Build

Requires Go 1.22 or newer.

```
go build -o anycubic-slicer-token .          # Linux, macOS
go build -o anycubic-slicer-token.exe .      # Windows
```

Cross-compile with `GOOS` and `GOARCH`, for example `GOOS=windows GOARCH=amd64 go build -o anycubic-slicer-token.exe .`.

## License

MIT, see [LICENSE](LICENSE).
