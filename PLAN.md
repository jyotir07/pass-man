# passman — Development Plan

## v1 (done)
- [x] `add <site> <user> <pass>` — save a password
- [x] `get <site>` — retrieve a password
- [x] Store data in `data.json` (plaintext)

## v2 (done)
- [x] AES-256-GCM encryption on the data file
- [x] Argon2id key derivation from master password
- [x] Master password prompt (hidden input via `golang.org/x/term`)
- [x] `list` — show all saved sites and usernames
- [x] `delete <site>` — remove an entry
- [x] `gen [length]` — generate a cryptographically random password
- [x] `get` copies password to clipboard instead of printing it

## v3 (done)
- [x] `update <site> [user]` — change the password for an existing entry
- [x] Multiple accounts per site (disambiguation prompt when ambiguous)
- [x] `search <query>` — substring match across site names and usernames
- [x] `export [--csv]` — decrypt and dump to stdout as JSON or CSV
- [x] `import <file>` — load from a plaintext CSV or JSON file
- [x] Lock after 5 failed master password attempts (5-minute lockout)
- [x] `gen-add <site> <user> [length]` — generate and save in one step
- [x] Auto-clear clipboard after 30 seconds (or on Enter)
- [x] `change-master` — re-encrypt vault with a new master password
- [x] `totp-add <site> <secret>` — store a TOTP secret for an entry
- [x] `totp <site> [user]` — generate and copy current TOTP code

## v4 (done) — code quality
- [x] Split `main.go` into `crypto.go`, `store.go`, `cmd.go`
- [x] Rename one-letter types/funcs (`E`/`ld`/`sv` → `Entry`/`loadVault`/`saveVault`)
- [x] Tests for encrypt/decrypt round-trip, wrong-key/corruption rejection, and key derivation
- [x] Vault format versioning (`Vault{Version, Entries}` envelope) with legacy v3 array fallback
- [x] Atomic writes (`tmp + rename`) so a crash mid-save can't corrupt the vault

## v5 (done) — security hardening
- [x] Auto-lock / re-prompt master password on idle
- [x] In-memory key zeroization after use
- [x] Password strength meter + audit (flag weak/reused passwords)
- [x] Offline HIBP k-anonymity breach check
- [x] Backup rotation (`data.json.bak`) on every save
- [x] Don't accept `pass` as a CLI arg for `add` — prompt hidden (shell history leaks it)
- [x] Expiry reminders (flag passwords older than N days)

## v6 — storage core
- [x] Resolve vault path from `PASSMAN_VAULT`, falling back to `os.UserConfigDir()/passman/` (not CWD)
- [x] `loadVault`: treat only `os.IsNotExist` as a fresh vault; fail loudly on any other read error
- [x] Inter-process lock (`vault.lock`) held across load → modify → save; shared for read-only commands
- [x] Self-describing vault header: magic, format version, KDF id + Argon2 params, salt, nonce
- [x] Bind the header as GCM associated data so tampering with params breaks decryption
- [x] Retire `.salt` (legacy fallback: no magic → old format + `.salt`)
- [x] Raise default Argon2id cost (RFC 9106 second recommended: t=3, 64 MiB, p=4); `change-master` re-derives with a fresh salt and current defaults
- [x] Report a corrupted vault separately from a wrong master password (HKDF password check in the header)

## v7 (planned) — usability
- [ ] Interactive TUI / REPL mode (browse/search without re-entering master password)
- [ ] Tags / categories and `list --tag work`
- [ ] Per-entry `notes` and `url` fields
- [ ] Encrypted vault backup file (portable, restorable on another machine)
- [ ] Optional Git-backed sync (encrypted blob is safe to push)
- [ ] Browser extension or local HTTP API for autofill

## Notes

**Storage format changed in v2.**
`data.json` is now encrypted binary. Old plaintext `data.json` files from v1 are not compatible — re-add entries after upgrading.

Since v6 the salt and Argon2id parameters live in the `data.json` header. Older vaults keep their salt in `.salt`; they are migrated to the header format on the next save, and `.salt` is kept for older backups.
