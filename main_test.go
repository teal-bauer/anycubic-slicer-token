package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"testing"
)

func encrypt(t *testing.T, s string) string {
	t.Helper()
	block, _ := aes.NewCipher(aesKey)
	pad := aes.BlockSize - len(s)%aes.BlockSize
	pt := append([]byte(s), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, aesIV).CryptBlocks(ct, pt)
	return base64.StdEncoding.EncodeToString(ct)
}

func TestDecryptSectionWithBOMAndTrailer(t *testing.T) {
	conf := "\xef\xbb\xbf{\"" + section + "\":{\"" + encrypt(t, "access_token") + "\":\"" +
		encrypt(t, "tok") + "\",\"" + encrypt(t, "autoLogin") + "\":true}}\n# MD5 checksum abc\n"
	got, err := decryptSection([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	if got["access_token"] != "tok" || got["autoLogin"] != true {
		t.Fatalf("unexpected: %v", got)
	}
}

func TestMissingSection(t *testing.T) {
	if _, err := decryptSection([]byte(`{"app":{}}`)); err == nil {
		t.Fatal("expected error")
	}
}
