package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	keySize   = 32
	saltSize  = 16
	checkSize = 32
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

// defaultArgon2 is RFC 9106's second recommended option (t=3, 64 MiB, p=4).
// The first (t=1, 2 GiB) is too heavy for a CLI unlocked on every command.
var defaultArgon2 = kdfParams{Time: 3, Memory: 64 * 1024, Threads: 4}

// newKDFParams returns the current defaults with a fresh random salt.
func newKDFParams() kdfParams {
	p := defaultArgon2
	p.Salt = make([]byte, saltSize)
	rand.Read(p.Salt)
	return p
}

func deriveKey(pass []byte, p kdfParams) []byte {
	return argon2.IDKey(pass, p.Salt, p.Time, p.Memory, p.Threads, keySize)
}

// splitKey derives independent subkeys from the Argon2 output: one for
// AES-GCM, and a check value stored in the header. A matching check proves
// the password is right, so a later GCM failure means the file is corrupted.
// The check costs an attacker the same Argon2 run as trying a decryption.
func splitKey(master []byte) (encKey, check []byte, err error) {
	encKey, err = hkdf.Key(sha256.New, master, nil, "passman vault encryption", keySize)
	if err != nil {
		return nil, nil, err
	}
	check, err = hkdf.Key(sha256.New, master, nil, "passman password check", checkSize)
	if err != nil {
		zeroize(encKey)
		return nil, nil, err
	}
	return encKey, check, nil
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
