package main

import (
	"bytes"
	"encoding/binary"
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
	if err := saveVault(v, key, newKDFParams()); err != nil {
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
	if err := saveVault(v, k1, newKDFParams()); err != nil {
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

// loadVault reads and opens dataFile with a ready-made key, as run does after
// deriving it.
func loadVault(key []byte) (*Vault, error) {
	sv, err := readVault()
	if err != nil {
		return nil, err
	}
	return sv.open(key)
}

func useTempVault(t *testing.T) {
	t.Helper()
	origData, origSalt := dataFile, saltFile
	t.Cleanup(func() { dataFile, saltFile = origData, origSalt })
	dir := t.TempDir()
	dataFile = filepath.Join(dir, dataFileName)
	saltFile = filepath.Join(dir, saltFileName)
}

func TestSaveVaultWritesHeader(t *testing.T) {
	useTempVault(t)
	kdf := newKDFParams()
	key := bytes.Repeat([]byte{3}, keySize)
	if err := saveVault(&Vault{Entries: []Entry{{Site: "a", User: "u", Pass: "p"}}}, key, kdf); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(dataFile)
	if !bytes.HasPrefix(raw, []byte(vaultMagic)) {
		t.Fatalf("vault file does not start with magic: %q", raw[:8])
	}
	sv, err := readVault()
	if err != nil {
		t.Fatal(err)
	}
	if sv.kdf.Time != kdf.Time || sv.kdf.Memory != kdf.Memory || sv.kdf.Threads != kdf.Threads ||
		!bytes.Equal(sv.kdf.Salt, kdf.Salt) {
		t.Fatalf("kdf read back = %+v, want %+v", sv.kdf, kdf)
	}
	if _, err := os.Stat(saltFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("saving a new vault must not create .salt")
	}
}

func TestTamperedHeaderFailsDecryption(t *testing.T) {
	useTempVault(t)
	key := bytes.Repeat([]byte{3}, keySize)
	if err := saveVault(&Vault{}, key, newKDFParams()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(dataFile)
	raw[len(vaultMagic)+2+3]++ // low byte of Time: still a valid value
	if err := os.WriteFile(dataFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	// The key here isn't derived from the header, so the password check still
	// matches and only the GCM associated data can catch the edit.
	if _, err := loadVault(key); !errors.Is(err, errCorrupt) {
		t.Fatalf("tampered header: err = %v, want errCorrupt", err)
	}
}

func TestParseHeaderRejectsBadParams(t *testing.T) {
	for name, edit := range map[string]func(*kdfParams){
		"zero time":   func(p *kdfParams) { p.Time = 0 },
		"huge memory": func(p *kdfParams) { p.Memory = 1 << 30 },
		"no threads":  func(p *kdfParams) { p.Threads = 0 },
	} {
		kdf := newKDFParams()
		edit(&kdf)
		header, err := encodeHeader(kdf, make([]byte, checkSize))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseHeader(header); err == nil {
			t.Errorf("%s: parseHeader should reject the params", name)
		}
	}
	if _, err := parseHeader([]byte(vaultMagic + "\x01")); err == nil {
		t.Error("truncated header should be rejected")
	}
	header, err := encodeHeader(newKDFParams(), make([]byte, checkSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseHeader(header[:len(header)-1]); err == nil {
		t.Error("format 2 header with a short password check should be rejected")
	}
}

func TestLegacyVaultOpensAndMigratesOnSave(t *testing.T) {
	useTempVault(t)
	pass := []byte("master")
	salt := bytes.Repeat([]byte{9}, saltSize)
	key := deriveKey(pass, withSalt(salt))
	ct, err := encrypt([]byte(`{"version":5,"entries":[{"site":"a","user":"u","pass":"p"}]}`), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(saltFile, salt, 0600)
	os.WriteFile(dataFile, ct, 0600)

	sv, err := readVault()
	if err != nil {
		t.Fatal(err)
	}
	v, err := sv.open(deriveKey(pass, sv.kdf))
	if err != nil || len(v.Entries) != 1 {
		t.Fatalf("legacy open = %+v, %v", v, err)
	}
	if err := saveVault(v, key, sv.kdf); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(dataFile)
	if !bytes.HasPrefix(raw, []byte(vaultMagic)) {
		t.Fatal("save should migrate a legacy vault to the header format")
	}
	os.Remove(saltFile)
	sv, err = readVault()
	if err != nil {
		t.Fatal(err)
	}
	v, err = sv.open(deriveKey(pass, sv.kdf))
	if err != nil || len(v.Entries) != 1 {
		t.Fatalf("migrated vault with the same password and no .salt = %+v, %v", v, err)
	}
}

func TestLegacyVaultMissingSalt(t *testing.T) {
	useTempVault(t)
	os.WriteFile(dataFile, bytes.Repeat([]byte{1}, 64), 0600)
	_, err := readVault()
	if err == nil || errors.Is(err, errDecrypt) {
		t.Fatalf("legacy vault without .salt: err = %v, want a missing-salt error", err)
	}
}

func TestCorruptedVaultIsNotWrongPassword(t *testing.T) {
	useTempVault(t)
	key := bytes.Repeat([]byte{3}, keySize)
	if err := saveVault(&Vault{Entries: []Entry{{Site: "a", User: "u", Pass: "p"}}}, key, newKDFParams()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(dataFile)
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(dataFile, raw, 0600); err != nil {
		t.Fatal(err)
	}

	_, err := loadVault(key)
	if !errors.Is(err, errCorrupt) || errors.Is(err, errDecrypt) {
		t.Fatalf("right password, damaged body: err = %v, want errCorrupt only", err)
	}
	if _, err := loadVault(bytes.Repeat([]byte{4}, keySize)); !errors.Is(err, errDecrypt) {
		t.Fatalf("wrong password, damaged body: err = %v, want errDecrypt", err)
	}
}

func TestFormatV1VaultOpensAndUpgradesOnSave(t *testing.T) {
	useTempVault(t)
	key := bytes.Repeat([]byte{5}, keySize)
	kdf := newKDFParams()
	h := vaultHeader{Format: vaultFormatV1, KDF: kdfArgon2id, Time: kdf.Time, Memory: kdf.Memory, Threads: kdf.Threads}
	copy(h.Magic[:], vaultMagic)
	copy(h.Salt[:], kdf.Salt)
	header, err := binary.Append(nil, binary.BigEndian, h)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := encrypt([]byte(`{"version":5,"entries":[{"site":"a","user":"u","pass":"p"}]}`), key, header)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(dataFile, append(header, enc...), 0600)

	v, err := loadVault(key)
	if err != nil || len(v.Entries) != 1 {
		t.Fatalf("format 1 open = %+v, %v", v, err)
	}
	sv, _ := readVault()
	if err := saveVault(v, key, sv.kdf); err != nil {
		t.Fatal(err)
	}
	sv, err = readVault()
	if err != nil || sv.check == nil {
		t.Fatalf("after save: check = %v, err = %v; want a format 2 vault", sv.check, err)
	}
	if v, err := sv.open(key); err != nil || len(v.Entries) != 1 {
		t.Fatalf("upgraded vault = %+v, %v", v, err)
	}
}
