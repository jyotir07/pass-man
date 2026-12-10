package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelectEntry(t *testing.T) {
	entries := []Entry{
		{Site: "github", User: "a"},
		{Site: "gmail", User: "a"},
		{Site: "gmail", User: "b"},
	}
	tests := []struct {
		site, user string
		want       int
	}{
		{"github", "", 0},
		{"gmail", "b", 2},
		{"github", "a", 0},
	}
	for _, tc := range tests {
		got, err := selectEntry(entries, tc.site, tc.user)
		if err != nil || got != tc.want {
			t.Errorf("selectEntry(%q, %q) = %d, %v; want %d", tc.site, tc.user, got, err, tc.want)
		}
	}

	for _, q := range [][2]string{{"aws", ""}, {"github", "nobody"}} {
		if _, err := selectEntry(entries, q[0], q[1]); !errors.Is(err, errNotFound) {
			t.Errorf("selectEntry(%q, %q) err = %v, want errNotFound", q[0], q[1], err)
		}
	}
}

// Deleting by index must remove exactly the selected entry, even when another
// entry shares its site+user (the old site+user rescan removed the first one).
func TestCmdDeleteRemovesSelectedEntry(t *testing.T) {
	orig := dataFile
	dataFile = filepath.Join(t.TempDir(), "vault.bin")
	defer func() { dataFile = orig }()

	s := &session{
		vault: &Vault{Entries: []Entry{
			{Site: "github", User: "a", Pass: "1"},
			{Site: "aws", User: "a", Pass: "2"},
		}},
		key: make([]byte, keySize),
		kdf: newKDFParams(),
	}
	if err := cmdDelete(s, []string{"aws"}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(s.vault.Entries) != 1 || s.vault.Entries[0].Site != "github" {
		t.Fatalf("entries after delete = %+v", s.vault.Entries)
	}
	got, err := loadVault(s.key)
	if err != nil || len(got.Entries) != 1 {
		t.Fatalf("reloaded vault = %+v, %v", got, err)
	}
}

func TestCommandsReturnUsageErrors(t *testing.T) {
	s := &session{vault: &Vault{}}
	for name, args := range map[string][]string{
		"add":      {"site"},
		"get":      nil,
		"delete":   nil,
		"update":   nil,
		"search":   nil,
		"gen-add":  {"site"},
		"import":   nil,
		"totp-add": {"site"},
		"totp":     nil,
	} {
		err := commands[name](s, args)
		if err == nil || !strings.HasPrefix(err.Error(), "usage: ") {
			t.Errorf("%s with args %v: err = %v, want usage error", name, args, err)
		}
	}
}

func TestRunUnknownCommandSkipsUnlock(t *testing.T) {
	// An unknown command must print usage and return before prompting for the
	// master password (which would fail here, as stdin is not a terminal).
	if err := run([]string{"no-such-command"}); err != nil {
		t.Fatalf("run: %v", err)
	}
}

func TestReadOnlyCommandsExist(t *testing.T) {
	for name := range readOnlyCommands {
		if _, ok := commands[name]; !ok {
			t.Errorf("readOnlyCommands lists unknown command %q", name)
		}
	}
}
