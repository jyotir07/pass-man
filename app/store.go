package main

import (
	"bytes"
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

func loadVault(key []byte) (*Vault, error) {
	enc, err := os.ReadFile(dataFile)
	if errors.Is(err, fs.ErrNotExist) {
		return &Vault{Version: vaultVersion}, nil
	}
	if err != nil {
		// Anything else (permissions, sharing violation, I/O) must not be
		// mistaken for "no vault": the next save would replace the real one.
		return nil, fmt.Errorf("read vault: %w", err)
	}
	plain, err := decrypt(enc, key)
	if err != nil {
		return nil, errDecrypt
	}
	return parseVault(plain)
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

func saveVault(v *Vault, key []byte) error {
	v.Version = vaultVersion
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	// Wipe the plaintext JSON buffer after we're done encrypting it —
	// it contains every password in the vault.
	defer zeroize(b)
	enc, err := encrypt(b, key)
	if err != nil {
		return err
	}
	if err := rotateBackup(dataFile); err != nil {
		// Backup failure is non-fatal — we'd rather save than refuse.
		fmt.Fprintf(os.Stderr, "warning: backup rotation failed: %s\n", err)
	}
	return atomicWrite(dataFile, enc, 0600)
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
