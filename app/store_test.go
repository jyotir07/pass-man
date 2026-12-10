package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParseVaultV4Legacy(t *testing.T) {
	// A v4 envelope should still parse cleanly (forward-compat regression).
	v4 := []byte(`{"version":4,"entries":[{"site":"x","user":"u","pass":"p"}]}`)
	got, err := parseVault(v4)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Version != 4 {
		t.Errorf("version = %d, want 4 (raw value preserved)", got.Version)
	}
	if len(got.Entries) != 1 || got.Entries[0].Site != "x" {
		t.Errorf("entries mismatch: %+v", got.Entries)
	}
}

func TestParseVaultLegacy(t *testing.T) {
	legacy := []byte(`[{"site":"x","user":"u","pass":"p"}]`)
	got, err := parseVault(legacy)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Version != vaultVersion {
		t.Errorf("version = %d, want %d", got.Version, vaultVersion)
	}
	if len(got.Entries) != 1 || got.Entries[0].Site != "x" {
		t.Errorf("entries mismatch: %+v", got.Entries)
	}
}

func TestParseVaultEmpty(t *testing.T) {
	got, err := parseVault([]byte(""))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got.Entries) != 0 {
		t.Errorf("entries = %v, want empty", got.Entries)
	}
	if got.Version != vaultVersion {
		t.Errorf("version = %d, want %d", got.Version, vaultVersion)
	}
}

func TestParseVaultInvalid(t *testing.T) {
	if _, err := parseVault([]byte("{not valid json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.json")

	if err := atomicWrite(path, []byte("v1"), 0600); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := atomicWrite(path, []byte("v2"), 0600); err != nil {
		t.Fatalf("overwrite: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "v2" {
		t.Fatalf("content = %q, want %q", got, "v2")
	}

	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "data.json" {
			t.Errorf("unexpected leftover file: %s", e.Name())
		}
	}
}

func TestSaveLoadVaultRoundTrip(t *testing.T) {
	dir := t.TempDir()
	orig := dataFile
	dataFile = filepath.Join(dir, "vault.bin")
	defer func() { dataFile = orig }()

	key := make([]byte, keySize)
	for i := range key {
		key[i] = byte(i)
	}

	v := &Vault{
		Entries: []Entry{
			{Site: "a", User: "u1", Pass: "p1"},
			{Site: "b", User: "u2", Pass: "p2", TOTP: "JBSWY3DPEHPK3PXP"},
		},
	}
	if err := saveVault(v, key); err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := loadVault(key)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Version != vaultVersion {
		t.Errorf("version = %d, want %d", got.Version, vaultVersion)
	}
	if len(got.Entries) != 2 {
		t.Fatalf("entries count = %d, want 2", len(got.Entries))
	}
	if got.Entries[1].TOTP != "JBSWY3DPEHPK3PXP" {
		t.Errorf("totp not preserved: %+v", got.Entries[1])
	}

	raw, _ := os.ReadFile(dataFile)
	if bytes.Contains(raw, []byte("p1")) {
		t.Error("plaintext password found in encrypted vault file")
	}
}

func TestLoadVaultWrongKey(t *testing.T) {
	dir := t.TempDir()
	orig := dataFile
	dataFile = filepath.Join(dir, "vault.bin")
	defer func() { dataFile = orig }()

	k1 := bytes.Repeat([]byte{1}, keySize)
	k2 := bytes.Repeat([]byte{2}, keySize)

	v := &Vault{Entries: []Entry{{Site: "x", User: "u", Pass: "p"}}}
	if err := saveVault(v, k1); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := loadVault(k2); !errors.Is(err, errDecrypt) {
		t.Fatalf("loadVault with wrong key: err = %v, want errDecrypt", err)
	}
}

// A vault that exists but can't be read must error, not load as empty —
// otherwise the next save replaces the real vault.
func TestLoadVaultReadErrorIsNotFreshVault(t *testing.T) {
	orig := dataFile
	dataFile = t.TempDir() // a directory: exists, but ReadFile fails
	defer func() { dataFile = orig }()

	_, err := loadVault(bytes.Repeat([]byte{1}, keySize))
	if err == nil {
		t.Fatal("unreadable vault should error")
	}
	if errors.Is(err, errDecrypt) {
		t.Fatal("read error must not be reported as a wrong password")
	}
}

func TestResolveVaultDir(t *testing.T) {
	want := t.TempDir()
	t.Setenv("PASSMAN_VAULT", want)
	got, err := resolveVaultDir()
	if err != nil || got != want {
		t.Fatalf("with PASSMAN_VAULT: got %q, %v; want %q", got, err, want)
	}

	t.Setenv("PASSMAN_VAULT", "")
	base, err := os.UserConfigDir()
	if err != nil {
		t.Skipf("no user config dir: %v", err)
	}
	got, err = resolveVaultDir()
	if err != nil || got != filepath.Join(base, "passman") {
		t.Fatalf("default: got %q, %v; want %q", got, err, filepath.Join(base, "passman"))
	}
}

func TestCheckLegacyVault(t *testing.T) {
	origData, origSalt, origAttempts, origVaultLock := dataFile, saltFile, attemptsFile, vaultLockFile
	defer func() {
		dataFile, saltFile, attemptsFile, vaultLockFile = origData, origSalt, origAttempts, origVaultLock
	}()

	cwd := t.TempDir()
	t.Chdir(cwd)
	dir := filepath.Join(t.TempDir(), "passman")
	if err := useVaultDir(dir); err != nil {
		t.Fatal(err)
	}

	if err := checkLegacyVault(dir); err != nil {
		t.Fatalf("no vault anywhere: %v", err)
	}

	if err := os.WriteFile(filepath.Join(cwd, dataFileName), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkLegacyVault(dir); err == nil {
		t.Fatal("legacy vault in CWD with none in vault dir should error")
	}

	if err := os.WriteFile(dataFile, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkLegacyVault(dir); err != nil {
		t.Fatalf("vault dir already has a vault: %v", err)
	}
}

func TestLoadVaultMissingFile(t *testing.T) {
	dir := t.TempDir()
	orig := dataFile
	dataFile = filepath.Join(dir, "does-not-exist.bin")
	defer func() { dataFile = orig }()

	key := bytes.Repeat([]byte{1}, keySize)
	v, err := loadVault(key)
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if len(v.Entries) != 0 {
		t.Errorf("expected empty vault, got %+v", v.Entries)
	}
}

func TestMergeImportedSkipsDuplicates(t *testing.T) {
	existing := []Entry{
		{Site: "github", User: "a", Pass: "current"},
		{Site: "gmail", User: "a", Pass: "x"},
	}
	imported := []Entry{
		{Site: "github", User: "a", Pass: "old"}, // clashes with existing
		{Site: "github", User: "b", Pass: "y"},   // same site, new user
		{Site: "aws", User: "a", Pass: "z"},
		{Site: "aws", User: "a", Pass: "z2"}, // duplicate within the import
	}
	merged, skipped := mergeImported(existing, imported)

	if len(merged) != 4 {
		t.Fatalf("merged len = %d, want 4: %+v", len(merged), merged)
	}
	if len(skipped) != 2 {
		t.Fatalf("skipped len = %d, want 2: %+v", len(skipped), skipped)
	}
	if merged[0].Pass != "current" {
		t.Errorf("existing entry overwritten: pass = %q", merged[0].Pass)
	}
	for _, e := range merged {
		if e.Site == "aws" && e.Pass != "z" {
			t.Errorf("first aws entry should win, got pass %q", e.Pass)
		}
	}
}

func TestMergeImportedIntoEmptyVault(t *testing.T) {
	imported := []Entry{{Site: "a", User: "u"}, {Site: "b", User: "u"}}
	merged, skipped := mergeImported(nil, imported)
	if len(merged) != 2 || len(skipped) != 0 {
		t.Fatalf("merged=%d skipped=%d, want 2/0", len(merged), len(skipped))
	}
}

func TestAcquireVaultLock(t *testing.T) {
	orig := vaultLockFile
	defer func() { vaultLockFile = orig }()
	vaultLockFile = filepath.Join(t.TempDir(), vaultLockFileName)

	r1, err := acquireVaultLock(false)
	if err != nil {
		t.Fatalf("first shared lock: %v", err)
	}
	r2, err := acquireVaultLock(false)
	if err != nil {
		t.Fatalf("second shared lock should coexist: %v", err)
	}
	if _, err := acquireVaultLock(true); !errors.Is(err, errVaultBusy) {
		t.Fatalf("exclusive while shared held: err = %v, want errVaultBusy", err)
	}
	r1.Close()
	r2.Close()

	w, err := acquireVaultLock(true)
	if err != nil {
		t.Fatalf("exclusive after shared released: %v", err)
	}
	if _, err := acquireVaultLock(false); !errors.Is(err, errVaultBusy) {
		t.Fatalf("shared while exclusive held: err = %v, want errVaultBusy", err)
	}
	if _, err := acquireVaultLock(true); !errors.Is(err, errVaultBusy) {
		t.Fatalf("second exclusive: err = %v, want errVaultBusy", err)
	}
	w.Close()

	w, err = acquireVaultLock(true)
	if err != nil {
		t.Fatalf("exclusive after release: %v", err)
	}
	w.Close()
}
