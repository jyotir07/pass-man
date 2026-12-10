package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"github.com/pquerna/otp/totp"
	"golang.org/x/term"
)

// idleTimeout bounds how long an interactive prompt can sit waiting for input.
// If exceeded, the command returns an error and main exits — run's deferred
// zeroize wipes the key on the way out.
const idleTimeout = 60 * time.Second

var errNotFound = errors.New("not found")

type session struct {
	vault *Vault
	key   []byte
	kdf   kdfParams
}

func (s *session) save() error {
	if err := saveVault(s.vault, s.key, s.kdf); err != nil {
		return fmt.Errorf("save failed: %w", err)
	}
	return nil
}

type commandFunc func(s *session, args []string) error

var commands = map[string]commandFunc{
	"add":           cmdAdd,
	"get":           cmdGet,
	"list":          cmdList,
	"delete":        cmdDelete,
	"update":        cmdUpdate,
	"search":        cmdSearch,
	"gen-add":       cmdGenAdd,
	"export":        cmdExport,
	"import":        cmdImport,
	"totp-add":      cmdTOTPAdd,
	"totp":          cmdTOTP,
	"change-master": cmdChangeMaster,
	"audit":         cmdAudit,
	"breach-check":  cmdBreachCheck,
	"expiry":        cmdExpiry,
}

// readOnlyCommands never save, so they only take a shared vault lock.
// Anything missing from this set gets an exclusive lock.
var readOnlyCommands = map[string]bool{
	"get":          true,
	"list":         true,
	"search":       true,
	"export":       true,
	"totp":         true,
	"audit":        true,
	"breach-check": true,
	"expiry":       true,
}

func promptPass(label string) ([]byte, error) {
	fmt.Print(label)
	p, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return nil, fmt.Errorf("failed to read password: %w", err)
	}
	return p, nil
}

// promptNewPass reads a password twice and rejects empty or mismatched input.
func promptNewPass(label, confirmLabel string) ([]byte, error) {
	p, err := promptPass(label)
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	confirm, err := promptPass(confirmLabel)
	defer zeroize(confirm)
	if err != nil {
		zeroize(p)
		return nil, err
	}
	if string(p) != string(confirm) {
		zeroize(p)
		return nil, errors.New("passwords do not match")
	}
	return p, nil
}

func optArg(args []string, i int) string {
	if len(args) > i {
		return args[i]
	}
	return ""
}

// selectEntry returns the index in entries of the entry for site (and user,
// if non-empty), asking the user to pick when several accounts match.
func selectEntry(entries []Entry, site, user string) (int, error) {
	var idxs []int
	for i, e := range entries {
		if e.Site == site && (user == "" || e.User == user) {
			idxs = append(idxs, i)
		}
	}
	switch len(idxs) {
	case 0:
		return -1, errNotFound
	case 1:
		return idxs[0], nil
	}

	fmt.Printf("multiple entries for %q:\n", site)
	for n, i := range idxs {
		fmt.Printf("  [%d] %s\n", n+1, entries[i].User)
	}
	fmt.Print("pick one (number): ")

	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		ch <- result{line, err}
	}()

	var input string
	select {
	case r := <-ch:
		if r.err != nil {
			return -1, fmt.Errorf("read failed: %w", r.err)
		}
		input = r.line
	case <-time.After(idleTimeout):
		fmt.Println()
		return -1, errors.New("idle timeout — session locked, re-run the command")
	}

	n, err := strconv.Atoi(strings.TrimSpace(input))
	if err != nil || n < 1 || n > len(idxs) {
		return -1, errors.New("invalid choice")
	}
	return idxs[n-1], nil
}

func copyAndWaitClear(text string) error {
	if err := clipboard.WriteAll(text); err != nil {
		return fmt.Errorf("copy to clipboard: %w", err)
	}
	fmt.Println("password copied to clipboard")
	fmt.Println("press enter to clear clipboard (auto-clears in 30s)")

	done := make(chan struct{})
	go func() {
		buf := make([]byte, 1)
		os.Stdin.Read(buf)
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}

	current, err := clipboard.ReadAll()
	if err != nil {
		return fmt.Errorf("could not verify clipboard was cleared: %w", err)
	}
	if current == text {
		if err := clipboard.WriteAll(""); err != nil {
			return fmt.Errorf("clear clipboard: %w", err)
		}
		fmt.Println("clipboard cleared")
	}
	return nil
}

func usage() {
	fmt.Println("commands:")
	fmt.Println("  add <site> <user>            — save a password (prompted hidden)")
	fmt.Println("  get <site> [user]            — copy password to clipboard")
	fmt.Println("  list [--age]                 — show all sites (optionally with age)")
	fmt.Println("  delete <site> [user]         — remove an entry")
	fmt.Println("  update <site> [user]         — change password for an entry")
	fmt.Println("  search <query>               — find entries by substring")
	fmt.Println("  gen [length]                 — generate a random password (default 16)")
	fmt.Println("  gen-add <site> <user> [len]  — generate and save a password")
	fmt.Println("  export [--csv]               — export vault to stdout")
	fmt.Println("  import <file>                — import from JSON or CSV file")
	fmt.Println("  totp-add <site> <secret>     — store a TOTP secret for a site")
	fmt.Println("  totp <site> [user]           — generate current TOTP code")
	fmt.Println("  change-master                — change master password")
	fmt.Println("  audit                        — flag weak and reused passwords")
	fmt.Println("  breach-check                 — check passwords against HIBP (k-anonymity)")
	fmt.Println("  expiry [days]                — flag passwords older than N days (default 365)")
}

func cmdAdd(s *session, args []string) error {
	if len(args) < 2 {
		return errors.New("usage: add <site> <user>")
	}
	newPass, err := promptNewPass("Password: ", "Confirm password: ")
	if err != nil {
		return err
	}
	defer zeroize(newPass)
	now := time.Now().Unix()
	s.vault.Entries = append(s.vault.Entries, Entry{
		Site: args[0], User: args[1], Pass: string(newPass),
		Created: now, Updated: now,
	})
	if err := s.save(); err != nil {
		return err
	}
	fmt.Println("added")
	return nil
}

func cmdGet(s *session, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: get <site> [user]")
	}
	i, err := selectEntry(s.vault.Entries, args[0], optArg(args, 1))
	if err != nil {
		return err
	}
	e := s.vault.Entries[i]
	fmt.Printf("user: %s\n", e.User)
	return copyAndWaitClear(e.Pass)
}

func cmdList(s *session, args []string) error {
	if len(s.vault.Entries) == 0 {
		fmt.Println("no entries")
		return nil
	}
	showAge := optArg(args, 0) == "--age"
	for _, e := range s.vault.Entries {
		if showAge {
			age := entryAgeDays(e)
			ageStr := "unknown"
			if age >= 0 {
				ageStr = fmt.Sprintf("%dd", age)
			}
			fmt.Printf("  %-20s %-20s %s\n", e.Site, e.User, ageStr)
		} else {
			fmt.Printf("  %-20s %s\n", e.Site, e.User)
		}
	}
	return nil
}

func cmdDelete(s *session, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: delete <site> [user]")
	}
	i, err := selectEntry(s.vault.Entries, args[0], optArg(args, 1))
	if err != nil {
		return err
	}
	s.vault.Entries = slices.Delete(s.vault.Entries, i, i+1)
	if err := s.save(); err != nil {
		return err
	}
	fmt.Println("deleted")
	return nil
}

func cmdUpdate(s *session, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: update <site> [user]")
	}
	i, err := selectEntry(s.vault.Entries, args[0], optArg(args, 1))
	if err != nil {
		return err
	}
	newPass, err := promptPass("New password: ")
	if err != nil {
		return err
	}
	defer zeroize(newPass)
	if len(newPass) == 0 {
		return errors.New("password cannot be empty")
	}
	s.vault.Entries[i].Pass = string(newPass)
	s.vault.Entries[i].Updated = time.Now().Unix()
	if err := s.save(); err != nil {
		return err
	}
	fmt.Println("updated")
	return nil
}

func cmdSearch(s *session, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: search <query>")
	}
	query := strings.ToLower(args[0])
	found := false
	for _, e := range s.vault.Entries {
		if strings.Contains(strings.ToLower(e.Site), query) || strings.Contains(strings.ToLower(e.User), query) {
			fmt.Printf("  %-20s %s\n", e.Site, e.User)
			found = true
		}
	}
	if !found {
		fmt.Println("no matches")
	}
	return nil
}

func cmdGenAdd(s *session, args []string) error {
	if len(args) < 2 {
		return errors.New("usage: gen-add <site> <user> [length]")
	}
	length := 16
	if len(args) >= 3 {
		length, _ = strconv.Atoi(args[2])
		if length <= 0 {
			length = 16
		}
	}
	pw := genPass(length)
	now := time.Now().Unix()
	s.vault.Entries = append(s.vault.Entries, Entry{
		Site: args[0], User: args[1], Pass: pw,
		Created: now, Updated: now,
	})
	if err := s.save(); err != nil {
		return err
	}
	fmt.Printf("generated and saved (%d chars)\n", length)
	return copyAndWaitClear(pw)
}

func cmdExport(s *session, args []string) error {
	if optArg(args, 0) == "--csv" {
		w := csv.NewWriter(os.Stdout)
		w.Write([]string{"site", "user", "password", "totp_secret"})
		for _, e := range s.vault.Entries {
			w.Write([]string{e.Site, e.User, e.Pass, e.TOTP})
		}
		w.Flush()
		return w.Error()
	}
	b, err := json.MarshalIndent(s.vault.Entries, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func cmdImport(s *session, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: import <file>")
	}
	file := args[0]
	raw, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("cannot read file: %w", err)
	}
	var imported []Entry
	if strings.HasSuffix(strings.ToLower(file), ".csv") {
		records, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
		if err != nil {
			return fmt.Errorf("invalid CSV: %w", err)
		}
		for i, row := range records {
			if i == 0 || len(row) < 3 {
				continue
			}
			e := Entry{Site: row[0], User: row[1], Pass: row[2]}
			if len(row) >= 4 {
				e.TOTP = row[3]
			}
			imported = append(imported, e)
		}
	} else if err := json.Unmarshal(raw, &imported); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	now := time.Now().Unix()
	for i := range imported {
		if imported[i].Created == 0 {
			imported[i].Created = now
		}
		if imported[i].Updated == 0 {
			imported[i].Updated = now
		}
	}
	var skipped []Entry
	s.vault.Entries, skipped = mergeImported(s.vault.Entries, imported)
	added := len(imported) - len(skipped)
	if added > 0 {
		if err := s.save(); err != nil {
			return err
		}
	}
	fmt.Printf("imported %d entries\n", added)
	if len(skipped) > 0 {
		fmt.Printf("skipped %d already present (use `update` to change them):\n", len(skipped))
		for _, e := range skipped {
			fmt.Printf("  %-20s %s\n", e.Site, e.User)
		}
	}
	return nil
}

func cmdTOTPAdd(s *session, args []string) error {
	if len(args) < 2 {
		return errors.New("usage: totp-add <site> <secret>")
	}
	site, secret := args[0], args[1]
	if _, err := totp.GenerateCode(secret, time.Now()); err != nil {
		return fmt.Errorf("invalid TOTP secret: %w", err)
	}
	i, err := selectEntry(s.vault.Entries, site, "")
	if errors.Is(err, errNotFound) {
		return fmt.Errorf("no entry for %q — add one first", site)
	}
	if err != nil {
		return err
	}
	s.vault.Entries[i].TOTP = secret
	if err := s.save(); err != nil {
		return err
	}
	fmt.Println("TOTP secret saved")
	return nil
}

func cmdTOTP(s *session, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: totp <site> [user]")
	}
	i, err := selectEntry(s.vault.Entries, args[0], optArg(args, 1))
	if err != nil {
		return err
	}
	e := s.vault.Entries[i]
	if e.TOTP == "" {
		return errors.New("no TOTP secret for this entry — use totp-add first")
	}
	code, err := totp.GenerateCode(e.TOTP, time.Now())
	if err != nil {
		return fmt.Errorf("failed to generate TOTP: %w", err)
	}
	if err := clipboard.WriteAll(code); err != nil {
		fmt.Printf("TOTP: %s\n", code)
		return fmt.Errorf("copy to clipboard: %w", err)
	}
	fmt.Printf("TOTP: %s (copied to clipboard)\n", code)
	return nil
}

func cmdChangeMaster(s *session, args []string) error {
	newPass, err := promptNewPass("New master password: ", "Confirm new password: ")
	if err != nil {
		return err
	}
	defer zeroize(newPass)
	// A fresh salt and the current defaults, so changing the password also
	// moves an older vault up to the current Argon2 cost.
	kdf := newKDFParams()
	newKey := deriveKey(newPass, kdf)
	defer zeroize(newKey)
	if err := saveVault(s.vault, newKey, kdf); err != nil {
		return fmt.Errorf("save failed: %w", err)
	}
	fmt.Println("master password changed")
	return nil
}

func cmdAudit(s *session, args []string) error {
	if len(s.vault.Entries) == 0 {
		fmt.Println("no entries to audit")
		return nil
	}
	type row struct {
		site, user, label string
		bits              float64
	}
	var rows []row
	for _, e := range s.vault.Entries {
		b := entropyBits(e.Pass)
		rows = append(rows, row{e.Site, e.User, strengthLabel(b), b})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].bits < rows[j].bits })

	weakCount := 0
	fmt.Println("strength audit:")
	for _, r := range rows {
		marker := " "
		if r.bits < 60 {
			marker = "!"
			weakCount++
		}
		fmt.Printf(" %s %-20s %-20s %-9s %5.1f bits\n", marker, r.site, r.user, r.label, r.bits)
	}

	reused := reusedPasswords(s.vault.Entries)
	if len(reused) > 0 {
		fmt.Printf("\nreused passwords (%d):\n", len(reused))
		n := 1
		for _, group := range reused {
			fmt.Printf(" [%d] shared by:\n", n)
			for _, who := range group {
				fmt.Printf("     %s\n", who)
			}
			n++
		}
	}
	fmt.Printf("\nsummary: %d weak/fair, %d reused\n", weakCount, len(reused))
	return nil
}

func cmdBreachCheck(s *session, args []string) error {
	if len(s.vault.Entries) == 0 {
		fmt.Println("no entries to check")
		return nil
	}
	// De-dupe so we don't query the same password twice.
	seen := map[string]int{}
	for _, e := range s.vault.Entries {
		seen[e.Pass] = 0
	}
	fmt.Println("checking against HIBP (k-anonymity, only 5-char hash prefix sent)...")
	for pw := range seen {
		count, err := hibpCheck(pw)
		if err != nil {
			return fmt.Errorf("query failed: %w", err)
		}
		seen[pw] = count
	}
	breached := 0
	for _, e := range s.vault.Entries {
		if c := seen[e.Pass]; c > 0 {
			fmt.Printf("  ! %-20s %-20s seen in %d breaches\n", e.Site, e.User, c)
			breached++
		}
	}
	if breached == 0 {
		fmt.Println("no breached passwords found")
	} else {
		fmt.Printf("\n%d breached password(s) — rotate them with `update`\n", breached)
	}
	return nil
}

func cmdExpiry(s *session, args []string) error {
	days := defaultExpiryDays
	if len(args) >= 1 {
		if n, err := strconv.Atoi(args[0]); err == nil && n > 0 {
			days = n
		}
	}
	stale := 0
	unknown := 0
	for _, e := range s.vault.Entries {
		age := entryAgeDays(e)
		if age < 0 {
			unknown++
			continue
		}
		if age > days {
			stale++
			fmt.Printf("  ! %-20s %-20s %dd old\n", e.Site, e.User, age)
		}
	}
	if stale == 0 {
		fmt.Printf("no passwords older than %d days\n", days)
	} else {
		fmt.Printf("\n%d password(s) past %d-day expiry\n", stale, days)
	}
	if unknown > 0 {
		fmt.Printf("(%d entries have no timestamp — pre-v5 data; update them to refresh)\n", unknown)
	}
	return nil
}
