package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/argon2"
)

const (
	keySize  = 32
	saltSize = 16
)

func getOrCreateSalt() ([]byte, error) {
	salt, err := os.ReadFile(saltFile)
	if err == nil {
		return salt, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	salt = make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if err := os.WriteFile(saltFile, salt, 0600); err != nil {
		return nil, err
	}
	return salt, nil
}

func deriveKey(pass, salt []byte) []byte {
	return argon2.IDKey(pass, salt, 1, 64*1024, 4, keySize)
}

func encrypt(plain, key []byte) ([]byte, error) {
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
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func decrypt(ciphertext, key []byte) ([]byte, error) {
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
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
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
