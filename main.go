// Command anycubic-slicer-token extracts the Anycubic cloud access token from
// the local Anycubic Slicer Next config file.
//
// Anycubic Slicer Next keeps its cloud login in the "anycubic_cloud" section of
// AnycubicSlicerNext.conf. Both the key names and the string values in that
// section are encrypted; booleans are stored in clear. Each encrypted field is
//
//	base64( AES-256-CBC( utf8 plaintext, PKCS7 ) )
//
// with a fixed key (bytes 0x01..0x20) and IV (bytes 0x00..0x0f) that are the
// same for every field. The access_token value is an RS256 JWT.
//
// Context: Anycubic's slicer source is published under the AGPL, and its
// AppConfig there stores these values without encryption. The encryption ships
// only inside the prebuilt cloud_sdk_cpp.dll, which holds the constants above.
// This tool only reads what is already stored on your own machine.
//
// The config file may start with a UTF-8 BOM and end with a non-JSON
// "# MD5 checksum ..." line, so only the first JSON value is decoded.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	section  = "anycubic_cloud"
	confName = "AnycubicSlicerNext.conf"
	dirName  = "AnycubicSlicerNext"
)

var (
	aesKey = seq(1, 32)
	aesIV  = seq(0, 16)
)

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func decryptField(s string) (string, error) {
	ct, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("invalid base64: %w", err)
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext length is not a multiple of 16")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, aesIV).CryptBlocks(pt, ct)
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > aes.BlockSize || !bytes.Equal(pt[len(pt)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return "", errors.New("invalid PKCS7 padding")
	}
	return string(pt[:len(pt)-pad]), nil
}

func defaultConfigPath() (string, error) {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("APPDATA")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, "AppData", "Roaming")
		}
		return filepath.Join(base, dirName, confName), nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", dirName, confName), nil
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".config", dirName, confName), nil
	}
}

// decryptSection decodes the first JSON object in data and returns the
// decrypted contents of its anycubic_cloud section.
func decryptSection(data []byte) (map[string]any, error) {
	data = bytes.TrimLeft(bytes.TrimPrefix(bytes.TrimSpace(data), []byte("\xef\xbb\xbf")), " \t\r\n")
	var conf map[string]json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&conf); err != nil {
		return nil, fmt.Errorf("config does not start with a JSON object: %w", err)
	}
	raw, ok := conf[section]
	var enc map[string]any
	if ok {
		if err := json.Unmarshal(raw, &enc); err != nil {
			enc = nil
		}
	}
	if len(enc) == 0 {
		return nil, fmt.Errorf("no '%s' section (not logged in to Anycubic Cloud?)", section)
	}
	out := make(map[string]any, len(enc))
	for k, v := range enc {
		dk, err := decryptField(k)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k, err)
		}
		if s, isStr := v.(string); isStr {
			if v, err = decryptField(s); err != nil {
				return nil, fmt.Errorf("value of %q: %w", dk, err)
			}
		}
		out[dk] = v
	}
	return out, nil
}

type jwtInfo struct {
	Header map[string]any `json:"header"`
	Claims map[string]any `json:"claims"`
}

func decodeJWT(token string) (*jwtInfo, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, errors.New("value is not a JWT")
	}
	var segs [2]map[string]any
	for i := range segs {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[i], "="))
		if err != nil {
			return nil, fmt.Errorf("JWT segment %d: %w", i+1, err)
		}
		if err := json.Unmarshal(raw, &segs[i]); err != nil {
			return nil, fmt.Errorf("JWT segment %d: %w", i+1, err)
		}
	}
	return &jwtInfo{Header: segs[0], Claims: segs[1]}, nil
}

func pretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	configPath := flag.String("config", "", "path to "+confName)
	all := flag.Bool("all", false, "print every decrypted key/value in the "+section+" section")
	asJSON := flag.Bool("json", false, "machine-readable JSON output")
	decode := flag.Bool("decode-jwt", false, "also decode the JWT header and claims of the access token")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: anycubic-slicer-token [flags]

Print the Anycubic cloud access token stored by Anycubic Slicer Next.

Flags:
`)
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Default config location:
  Windows  %%APPDATA%%\%[1]s\%[2]s
  macOS    ~/Library/Application Support/%[1]s/%[2]s
  Linux    ~/.config/%[1]s/%[2]s
Under WSL, pass --config /mnt/c/Users/<user>/AppData/Roaming/%[1]s/%[2]s
`, dirName, confName)
	}
	flag.Parse()

	path := *configPath
	if path == "" {
		var err error
		if path, err = defaultConfigPath(); err != nil {
			fail("cannot determine default config path: %v (use --config PATH)", err)
		}
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		fail("config file not found: %s\nIs Anycubic Slicer Next installed and logged in? Use --config PATH to point elsewhere.", path)
	} else if err != nil {
		fail("cannot read %s: %v", path, err)
	}

	values, err := decryptSection(data)
	if err != nil {
		fail("%s: %v", path, err)
	}
	token, ok := values["access_token"].(string)
	if !ok {
		fail("%s: '%s' has no access_token (keys: %s)", path, section, strings.Join(sortedKeys(values), ", "))
	}

	var jwt *jwtInfo
	if *decode {
		if jwt, err = decodeJWT(token); err != nil {
			fail("access_token: %v", err)
		}
	}

	if *asJSON {
		var out any = map[string]any{"access_token": token}
		if *all {
			out = values
		}
		if jwt != nil {
			out = map[string]any{"values": out, "jwt": jwt}
		}
		fmt.Println(pretty(out))
		return
	}

	if *all {
		for _, k := range sortedKeys(values) {
			fmt.Printf("%s = %v\n", k, values[k])
		}
	} else {
		fmt.Println(token)
	}
	if jwt != nil {
		fmt.Printf("\nJWT header: %s\nJWT claims: %s\n", pretty(jwt.Header), pretty(jwt.Claims))
		for _, name := range []string{"iat", "nbf", "exp"} {
			if ts, ok := jwt.Claims[name].(float64); ok {
				fmt.Printf("%s: %s\n", name, time.Unix(int64(ts), 0).UTC().Format("2006-01-02 15:04:05 UTC"))
			}
		}
	}
}
