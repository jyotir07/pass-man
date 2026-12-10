package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	keySize  = 32
	saltSize = 16
)

// kdfParams are the Argon2id inputs other than the password. They are stored
// in the vault header so a vault keeps opening after the defaults change.
type kdfParams struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
	Salt    []byte
}

// legacyArgon2 is what every pre-header vault used. It must never change.
var legacyArgon2 = kdfParams{Time: 1, Memory: 64 * 1024, Threads: 4}

func newKDFParams() kdfParams {
	p := legacyArgon2
	p.Salt = make([]byte, saltSize)
	rand.Read(p.Salt)
	return p
}

func deriveKey(pass []byte, p kdfParams) []byte {
	return argon2.IDKey(pass, p.Salt, p.Time, p.Memory, p.Threads, keySize)
}

func encrypt(plain, key, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, ad), nil
}

func decrypt(ciphertext, key, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], ad)
}

const passChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"

func genPass(length int) string {
	// A plain byte % len(passChars) favours the first 256 % len(passChars)
	// chars. Rejecting bytes at or above the largest multiple of the charset
	// size keeps every char equally likely.
	limit := 256 - 256%len(passChars)
	out := make([]byte, 0, length)
	buf := make([]byte, length)
	for len(out) < length {
		rand.Read(buf)
		for _, c := range buf {
			if int(c) < limit && len(out) < length {
				out = append(out, passChars[int(c)%len(passChars)])
			}
		}
	}
	return string(out)
}

// zeroize overwrites a byte slice with zeros so the secret can't be recovered
// from a memory dump after the program is done with it.
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
