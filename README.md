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

## How it works

The config file is JSON with a top-level `anycubic_cloud` section. Both the key names and the string values in that section are encrypted; booleans such as `autoLogin` are plaintext. Each encrypted field is:

```
base64( AES-256-CBC( utf8 plaintext, PKCS7 padding ) )
```

The key is the 32 bytes `0x01..0x20` and the IV is the 16 bytes `0x00..0x0f`. They are constants in Anycubic's `cloud_sdk_cpp.dll` and identical for every field. Decrypting the section yields `autoLogin` and `access_token`, an RS256 JWT.

The file may begin with a UTF-8 BOM and end with a non-JSON `# MD5 checksum ...` line, so the tool decodes only the first JSON object.

### AGPL context

Anycubic's slicer source is published under the AGPL, and the `AppConfig` there stores these values without encryption. The encryption is implemented only in the prebuilt cloud SDK DLL that ships with the installer. This tool reads data already stored on your own machine so you can use your own token with your own tooling.

## Build

Requires Go 1.22 or newer.

```
go build -o anycubic-slicer-token .          # Linux, macOS
go build -o anycubic-slicer-token.exe .      # Windows
```

Cross-compile with `GOOS` and `GOARCH`, for example `GOOS=windows GOARCH=amd64 go build -o anycubic-slicer-token.exe .`.

## License

MIT, see [LICENSE](LICENSE).
