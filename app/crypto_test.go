package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"strings"
	"testing"
)

func randKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return k
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := randKey(t)
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"short", []byte("hello")},
		{"json", []byte(`{"site":"example.com","user":"a","pass":"b"}`)},
		{"binary", bytes.Repeat([]byte{0x00, 0xff, 0x42}, 1024)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := encrypt(tc.data, key, nil)
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}
			pt, err := decrypt(ct, key, nil)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(pt, tc.data) {
				t.Fatalf("round-trip mismatch: got %q want %q", pt, tc.data)
			}
		})
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	k1, k2 := randKey(t), randKey(t)
	ct, err := encrypt([]byte("secret"), k1, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := decrypt(ct, k2, nil); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestDecryptCorruptedFails(t *testing.T) {
	key := randKey(t)
	ct, err := encrypt([]byte("secret"), key, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	ct[len(ct)-1] ^= 0xff // corrupt auth tag
	if _, err := decrypt(ct, key, nil); err == nil {
		t.Fatal("decrypt of corrupted ciphertext should fail")
	}
}

func TestDecryptTooShortFails(t *testing.T) {
	key := randKey(t)
	if _, err := decrypt([]byte{1, 2, 3}, key, nil); err == nil {
		t.Fatal("decrypt of too-short input should fail")
	}
}

func TestEncryptNonceUniqueness(t *testing.T) {
	key := randKey(t)
	plain := []byte("same plaintext")
	a, _ := encrypt(plain, key, nil)
	b, _ := encrypt(plain, key, nil)
	if bytes.Equal(a, b) {
		t.Fatal("two encryptions of the same plaintext must differ (nonce reuse)")
	}
}

func TestDeriveKeyDeterministic(t *testing.T) {
	pass := []byte("correct horse battery staple")
	salt := []byte("0123456789abcdef")
	k1 := deriveKey(pass, withSalt(salt))
	k2 := deriveKey(pass, withSalt(salt))
	if !bytes.Equal(k1, k2) {
		t.Fatal("deriveKey must be deterministic for same inputs")
	}
	if len(k1) != keySize {
		t.Fatalf("key length = %d, want %d", len(k1), keySize)
	}
}

func TestDeriveKeyDiffersOnSalt(t *testing.T) {
	pass := []byte("correct horse battery staple")
	k1 := deriveKey(pass, withSalt([]byte("0123456789abcdef")))
	k2 := deriveKey(pass, withSalt([]byte("fedcba9876543210")))
	if bytes.Equal(k1, k2) {
		t.Fatal("deriveKey should differ with different salts")
	}
}

func TestDeriveKeyDiffersOnPass(t *testing.T) {
	salt := []byte("0123456789abcdef")
	k1 := deriveKey([]byte("pass1"), withSalt(salt))
	k2 := deriveKey([]byte("pass2"), withSalt(salt))
	if bytes.Equal(k1, k2) {
		t.Fatal("deriveKey should differ with different passwords")
	}
}

func TestGenPassLength(t *testing.T) {
	for _, n := range []int{1, 8, 16, 64} {
		p := genPass(n)
		if len(p) != n {
			t.Errorf("genPass(%d) length = %d", n, len(p))
		}
	}
}

func TestGenPassUsesOnlyCharset(t *testing.T) {
	p := genPass(1000)
	for i := 0; i < len(p); i++ {
		if !strings.ContainsRune(passChars, rune(p[i])) {
			t.Fatalf("genPass produced char %q outside charset", p[i])
		}
	}
}

func withSalt(salt []byte) kdfParams {
	p := legacyArgon2
	p.Salt = salt
	return p
}

func TestDecryptRejectsWrongAssociatedData(t *testing.T) {
	key := bytes.Repeat([]byte{7}, keySize)
	ct, err := encrypt([]byte("secret"), key, []byte("header-a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decrypt(ct, key, []byte("header-b")); err == nil {
		t.Fatal("decrypt should fail when the associated data differs")
	}
}

func TestNewKDFParamsUsesDefaultsAndFreshSalt(t *testing.T) {
	a, b := newKDFParams(), newKDFParams()
	if a.Time != defaultArgon2.Time || a.Memory != defaultArgon2.Memory || a.Threads != defaultArgon2.Threads {
		t.Fatalf("params = %+v, want defaults %+v", a, defaultArgon2)
	}
	if len(a.Salt) != saltSize || bytes.Equal(a.Salt, b.Salt) {
		t.Fatal("each call should return a new random salt")
	}
}
