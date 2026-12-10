package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	dataFileName      = "data.json"
	saltFileName      = ".salt"
	attemptsFileName  = "attempts.json"
	vaultLockFileName = "vault.lock"
	maxAttempts       = 5
	lockDuration      = 5 * time.Minute
	vaultVersion      = 5
	// defaultExpiryDays is the default age (in days) at which a password
	// is flagged as stale by `list` / `expiry`.
	defaultExpiryDays = 365
)

// Vault file paths. Set by useVaultDir at startup; tests override them.
var (
	dataFile      = dataFileName
	saltFile      = saltFileName
	attemptsFile  = attemptsFileName
	vaultLockFile = vaultLockFileName
)

// errDecrypt means the vault file was read but failed authenticated
// decryption: a wrong master password (or a tampered file).
var errDecrypt = errors.New("vault decryption failed")

// errCorrupt means the password check passed but the vault did not decrypt.
var errCorrupt = errors.New("vault file is corrupted (the master password is correct)")

var errVaultBusy = errors.New("vault is in use by another passman process")

// resolveVaultDir picks the vault directory: $PASSMAN_VAULT if set,
// otherwise <user config dir>/passman. It never depends on the CWD, so
// running passman from another folder can't silently start a new vault.
func resolveVaultDir() (string, error) {
	if dir := os.Getenv("PASSMAN_VAULT"); dir != "" {
		return filepath.Abs(dir)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate config dir (set PASSMAN_VAULT to choose one): %w", err)
	}
	return filepath.Join(base, "passman"), nil
}

func useVaultDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create vault dir: %w", err)
	}
	dataFile = filepath.Join(dir, dataFileName)
	saltFile = filepath.Join(dir, saltFileName)
	attemptsFile = filepath.Join(dir, attemptsFileName)
	vaultLockFile = filepath.Join(dir, vaultLockFileName)
	return nil
}

// acquireVaultLock takes an OS file lock on vaultLockFile, shared for
// read-only commands and exclusive for ones that save, and fails fast with
// errVaultBusy instead of waiting. Without it, two processes could each load
// the vault and the later save would drop the other's changes. The lock is
// released when the returned file is closed or the process exits; the lock
// file itself is never deleted, as removing it would let a second process
// lock a new file while the first still holds the old one.
func acquireVaultLock(exclusive bool) (*os.File, error) {
	f, err := os.OpenFile(vaultLockFile, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, fmt.Errorf("open vault lock: %w", err)
	}
	if err := tryLock(f, exclusive); err != nil {
		f.Close()
		if errors.Is(err, errVaultBusy) {
			return nil, err
		}
		return nil, fmt.Errorf("lock vault: %w", err)
	}
	return f, nil
}

// checkLegacyVault refuses to start a fresh vault in dir while a pre-v6
// vault sits in the current directory. Starting anyway would create a new
// salt and entries that moving the old files in later would overwrite.
func checkLegacyVault(dir string) error {
	if _, err := os.Stat(dataFile); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(dataFileName); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("found %s in the current directory, but passman now keeps its vault in\n"+
		"  %s\n"+
		"move %s and %s (and %s.bak if present) there, or set PASSMAN_VAULT to this directory",
		dataFileName, dir, dataFileName, saltFileName, dataFileName)
}

type Entry struct {
	Site    string `json:"site"`
	User    string `json:"user"`
	Pass    string `json:"pass"`
	TOTP    string `json:"totp,omitempty"`
	Created int64  `json:"created,omitempty"`
	Updated int64  `json:"updated,omitempty"`
}

type Vault struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

type LockInfo struct {
	Attempts int   `json:"attempts"`
	LockedAt int64 `json:"locked_at"`
}

const (
	vaultMagic = "PMV"
	// Format 1 has no password check; it is still read, and saved as 2.
	vaultFormatV1 = 1
	vaultFormat   = 2
	kdfArgon2id   = 1
)

// vaultHeader is the fixed-size, big-endian start of a vault file, followed
// by the password check (format 2 only), the GCM nonce and the ciphertext. The whole header is GCM associated data,
// so editing any field (e.g. weakening the KDF cost) makes decryption fail.
type vaultHeader struct {
	Magic   [len(vaultMagic)]byte
	Format  uint8
	KDF     uint8
	Time    uint32
	Memory  uint32
	Threads uint8
	Salt    [saltSize]byte
}

// sealedVault is a vault file read from disk but not yet decrypted.
type sealedVault struct {
	kdf    kdfParams
	check  []byte // password check; nil before format 2
	header []byte // associated data; nil for a legacy file
	body   []byte // nonce + ciphertext; nil when there is no vault yet
}

// readVault reads dataFile and works out how to derive its key: from the
// header, from .salt for a legacy (pre-header) file, or fresh parameters if
// no vault exists yet. Nothing is written, so a fresh vault only reaches
// disk once a command saves it.
func readVault() (*sealedVault, error) {
	data, err := os.ReadFile(dataFile)
	if errors.Is(err, fs.ErrNotExist) {
		return &sealedVault{kdf: newKDFParams()}, nil
	}
	if err != nil {
		// Anything else (permissions, sharing violation, I/O) must not be
		// mistaken for "no vault": the next save would replace the real one.
		return nil, fmt.Errorf("read vault: %w", err)
	}
	if bytes.HasPrefix(data, []byte(vaultMagic)) {
		return parseHeader(data)
	}
	salt, err := os.ReadFile(saltFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s is in the old format, which needs %s next to it, but %s is missing",
			dataFile, saltFileName, saltFile)
	}
	if err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}
	kdf := legacyArgon2
	kdf.Salt = salt
	return &sealedVault{kdf: kdf, body: data}, nil
}

func parseHeader(data []byte) (*sealedVault, error) {
	var h vaultHeader
	n, err := binary.Decode(data, binary.BigEndian, &h)
	if err != nil {
		return nil, fmt.Errorf("vault header truncated: %w", err)
	}
	var check []byte
	switch h.Format {
	case vaultFormatV1:
	case vaultFormat:
		if len(data) < n+checkSize {
			return nil, errors.New("vault header truncated")
		}
		check = data[n : n+checkSize]
		n += checkSize
	default:
		return nil, fmt.Errorf("vault file format %d is not supported by this passman (want %d)", h.Format, vaultFormat)
	}
	if h.KDF != kdfArgon2id {
		return nil, fmt.Errorf("vault uses unknown key derivation %d", h.KDF)
	}
	// The params are read before anything is authenticated, so bound them:
	// a tampered header must not make us burn minutes of CPU or GBs of RAM.
	if h.Time < 1 || h.Time > 64 || h.Threads < 1 ||
		h.Memory < 8*uint32(h.Threads) || h.Memory > 4<<20 {
		return nil, fmt.Errorf("vault header has invalid Argon2 parameters (t=%d, m=%d KiB, p=%d)", h.Time, h.Memory, h.Threads)
	}
	return &sealedVault{
		kdf:    kdfParams{Time: h.Time, Memory: h.Memory, Threads: h.Threads, Salt: h.Salt[:]},
		check:  check,
		header: data[:n],
		body:   data[n:],
	}, nil
}

// open decrypts the vault with the Argon2 output. Without a password check
// (legacy and format 1) a wrong password and a damaged file look the same,
// and both are reported as errDecrypt.
func (sv *sealedVault) open(master []byte) (*Vault, error) {
	if sv.body == nil {
		return &Vault{Version: vaultVersion}, nil
	}
	key, corrupt := master, errDecrypt
	if sv.check != nil {
		encKey, check, err := splitKey(master)
		if err != nil {
			return nil, err
		}
		defer zeroize(encKey)
		if subtle.ConstantTimeCompare(check, sv.check) != 1 {
			return nil, errDecrypt
		}
		key, corrupt = encKey, fmt.Errorf("%w; restore %s.bak", errCorrupt, dataFile)
	}
	plain, err := decrypt(sv.body, key, sv.header)
	if err != nil {
		return nil, corrupt
	}
	defer zeroize(plain)
	return parseVault(plain)
}

func encodeHeader(kdf kdfParams, check []byte) ([]byte, error) {
	if len(kdf.Salt) != saltSize {
		return nil, fmt.Errorf("salt is %d bytes, want %d", len(kdf.Salt), saltSize)
	}
	h := vaultHeader{Format: vaultFormat, KDF: kdfArgon2id, Time: kdf.Time, Memory: kdf.Memory, Threads: kdf.Threads}
	copy(h.Magic[:], vaultMagic)
	copy(h.Salt[:], kdf.Salt)
	b, err := binary.Append(nil, binary.BigEndian, h)
	if err != nil {
		return nil, err
	}
	return append(b, check...), nil
}

func parseVault(plain []byte) (*Vault, error) {
	trimmed := bytes.TrimSpace(plain)
	if len(trimmed) == 0 {
		return &Vault{Version: vaultVersion}, nil
	}
	// Legacy v3 format: a top-level JSON array of entries.
	if trimmed[0] == '[' {
		var entries []Entry
		if err := json.Unmarshal(plain, &entries); err != nil {
			return nil, fmt.Errorf("parse legacy vault: %w", err)
		}
		return &Vault{Version: vaultVersion, Entries: entries}, nil
	}
	var v Vault
	if err := json.Unmarshal(plain, &v); err != nil {
		return nil, fmt.Errorf("parse vault: %w", err)
	}
	if v.Version == 0 {
		v.Version = vaultVersion
	}
	return &v, nil
}

// mergeImported appends imported entries whose site+user isn't already in
// existing (or earlier in imported). Clashing entries are returned as skipped
// rather than overwriting, since an import file is usually an older backup.
func mergeImported(existing, imported []Entry) (merged, skipped []Entry) {
	type id struct{ site, user string }
	seen := make(map[id]bool, len(existing)+len(imported))
	for _, e := range existing {
		seen[id{e.Site, e.User}] = true
	}
	merged = existing
	for _, e := range imported {
		k := id{e.Site, e.User}
		if seen[k] {
			skipped = append(skipped, e)
			continue
		}
		seen[k] = true
		merged = append(merged, e)
	}
	return merged, skipped
}

// saveVault always writes the header format, so a legacy vault is migrated
// on its first save. .salt is left alone: data.json.bak may still need it.
func saveVault(v *Vault, master []byte, kdf kdfParams) error {
	key, check, err := splitKey(master)
	if err != nil {
		return err
	}
	defer zeroize(key)
	header, err := encodeHeader(kdf, check)
	if err != nil {
		return err
	}
	v.Version = vaultVersion
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	// Wipe the plaintext JSON buffer after we're done encrypting it —
	// it contains every password in the vault.
	defer zeroize(b)
	enc, err := encrypt(b, key, header)
	if err != nil {
		return err
	}
	if err := rotateBackup(dataFile); err != nil {
		// Backup failure is non-fatal — we'd rather save than refuse.
		fmt.Fprintf(os.Stderr, "warning: backup rotation failed: %s\n", err)
	}
	return atomicWrite(dataFile, append(header, enc...), 0600)
}

// rotateBackup copies the current vault file to <path>.bak before it is
// overwritten. Missing source file is not an error (first save).
func rotateBackup(path string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return atomicWrite(path+".bak", src, 0600)
}

func atomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func checkLockout() error {
	data, err := os.ReadFile(attemptsFile)
	if err != nil {
		return nil
	}
	var li LockInfo
	json.Unmarshal(data, &li)
	if li.Attempts >= maxAttempts {
		elapsed := time.Since(time.Unix(li.LockedAt, 0))
		if elapsed < lockDuration {
			remaining := (lockDuration - elapsed).Round(time.Second)
			return fmt.Errorf("vault locked — too many failed attempts. try again in %s", remaining)
		}
		os.Remove(attemptsFile)
	}
	return nil
}

// recordFailure counts a failed unlock and returns the error to report.
func recordFailure() error {
	var li LockInfo
	data, err := os.ReadFile(attemptsFile)
	if err == nil {
		json.Unmarshal(data, &li)
	}
	li.Attempts++
	if li.Attempts >= maxAttempts {
		li.LockedAt = time.Now().Unix()
	}
	b, _ := json.Marshal(li)
	os.WriteFile(attemptsFile, b, 0600)
	remaining := maxAttempts - li.Attempts
	if remaining > 0 {
		return fmt.Errorf("wrong master password (%d attempts remaining)", remaining)
	}
	return fmt.Errorf("vault locked for %s — too many failed attempts", lockDuration)
}

func resetAttempts() {
	os.Remove(attemptsFile)
}
