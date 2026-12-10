# passman
A minimal CLI password manager written in Go. All passwords are encrypted with AES-256-GCM and locked behind a master password.

---

## Setup

**Run without building:**
```bash
go run ./app <command>
```

**Or build once and use the binary:**
```bash
go build -o passman.exe ./app
./passman.exe <command>
```

Every command except `gen` prompts for your master password. The vault directory is created on first run, and `data.json` the first time a command saves.

### Where the vault lives
passman keeps `data.json` and `data.json.bak` in one directory, independent of where you run it from:

| OS | Default location |
|----|------------------|
| Windows | `%AppData%\passman` |
| macOS | `~/Library/Application Support/passman` |
| Linux | `$XDG_CONFIG_HOME/passman` (usually `~/.config/passman`) |

Set `PASSMAN_VAULT` to a directory to use a different location.

The directory also holds `vault.lock` and, after a wrong password, `attempts.json`. Read-only commands (`get`, `list`, `search`, `export`, `totp`, `audit`, `breach-check`, `expiry`) can run side by side. A command that changes the vault needs it to itself; if another passman process is using the vault, it stops with "vault is in use by another passman process" rather than risk losing changes.

**Upgrading from an older version:** earlier versions stored the vault in the current directory. If passman finds a `data.json` there and none in the vault directory, it stops and tells you where to move it, rather than starting a new, empty vault. Move `data.json` and `.salt` (and `data.json.bak` if present) into the vault directory, or point `PASSMAN_VAULT` at the old folder.

---

## Commands

### `add` — Save a password
```
passman.exe add <site> <user>
```
The password is prompted hidden (with confirmation), so it never lands in your shell history or `ps` output.
```
$ ./passman.exe add github jyotir
Master password:
Password:
Confirm password:
added
```

---

### `get` — Retrieve a password
```
passman.exe get <site> [user]
```
Copies the password to your clipboard and auto-clears it after 30 seconds (or press Enter to clear immediately).
```
$ ./passman.exe get github
Master password:
user: jyotir
password copied to clipboard
press enter to clear clipboard (auto-clears in 30s)
clipboard cleared
```
If a site has multiple accounts, you'll be prompted to pick one — or pass the username directly:
```
$ ./passman.exe get gmail work@gmail.com
```

---

### `list` — Show all saved entries
```
passman.exe list
```
Shows all sites and their usernames. Passwords are never shown.
```
$ ./passman.exe list
Master password:
  github               jyotir
  google               jyotir.aditya@gmail.com
  aws                  jyotir07
```

---

### `delete` — Remove an entry
```
passman.exe delete <site> [user]
```
```
$ ./passman.exe delete aws
Master password:
deleted
```

---

### `update` — Change a password
```
passman.exe update <site> [user]
```
Prompts for the new password (hidden input).
```
$ ./passman.exe update github
Master password:
New password:
updated
```

---

### `search` — Find entries
```
passman.exe search <query>
```
Substring match across site names and usernames (case-insensitive).
```
$ ./passman.exe search git
Master password:
  github               jyotir
  gitlab               jyotir07
```

---

### `gen` — Generate a random password
```
passman.exe gen [length]
```
Does **not** require a master password. Default length is 16.
```
$ ./passman.exe gen
xK#3mBq!Zv@9pLw&

$ ./passman.exe gen 24
xK#3mBq!Zv@9pLw&Tn2Y!s8F
```

---

### `gen-add` — Generate and save in one step
```
passman.exe gen-add <site> <user> [length]
```
Generates a password, saves the entry, and copies it to clipboard.
```
$ ./passman.exe gen-add github jyotir 20
Master password:
generated and saved (20 chars)
password copied to clipboard
press enter to clear clipboard (auto-clears in 30s)
```

---

### `export` — Export your vault
```
passman.exe export [--csv]
```
Decrypts and prints all entries to stdout. Default format is JSON; use `--csv` for CSV.
```
$ ./passman.exe export > backup.json
$ ./passman.exe export --csv > backup.csv
```

---

### `import` — Import entries
```
passman.exe import <file>
```
Imports entries from a JSON or CSV file (detected by file extension). CSV files should have a header row: `site,user,password,totp_secret`. Entries whose site + user already exist in the vault are skipped (never overwritten) and listed, so re-importing the same file is safe.
```
$ ./passman.exe import backup.json
Master password:
imported 5 entries
```

---

### `totp-add` — Store a TOTP secret
```
passman.exe totp-add <site> <secret>
```
Attaches a TOTP secret to an existing entry. If the site has multiple accounts, you'll be prompted to pick one.
```
$ ./passman.exe totp-add github JBSWY3DPEHPK3PXP
Master password:
TOTP secret saved
```

---

### `totp` — Generate a TOTP code
```
passman.exe totp <site> [user]
```
Generates the current 6-digit TOTP code and copies it to clipboard.
```
$ ./passman.exe totp github
Master password:
TOTP: 482931 (copied to clipboard)
```

---

### `change-master` — Change your master password
```
passman.exe change-master
```
Re-encrypts the entire vault with a new master password, a fresh salt and the current Argon2id settings. Vaults created before v6 keep the old, cheaper settings (1 pass) until you run this; entering the same password again is fine. The previous version stays in `data.json.bak` and still opens with the old password.
```
$ ./passman.exe change-master
Master password:
New master password:
Confirm new password:
master password changed
```

---

## Security
| What | How |
|------|-----|
| Encryption | AES-256-GCM |
| Key derivation | Argon2id, t=3, 64 MiB, 4 lanes (RFC 9106 second recommended option), per-vault random salt |
| Storage | `data.json`: a header (format version, Argon2id parameters, salt) followed by the encrypted vault |
| Integrity | The header is authenticated by GCM, so editing it (e.g. lowering the Argon2 cost) makes decryption fail |
| Clipboard | Password copied, auto-clears after 30s |
| Brute-force protection | Vault locks for 5 min after 5 wrong attempts |
| Wrong password vs damage | A password check value (HKDF from the Argon2 key) is stored in the header. A wrong password is reported as such; a right password with undecryptable data is reported as corruption, points you to `data.json.bak`, and does not count as a failed attempt |
| Concurrent use | OS file lock on `vault.lock`: shared for reads, exclusive for writes |

---

## Important

- **Back up `data.json`** — it is self-contained; the salt and key-derivation settings are stored inside it.
- Vaults from before v6 also need the separate `.salt` file. passman reads it and rewrites `data.json` in the new format on the next save, but keeps `.salt`: the first `data.json.bak` after the upgrade is still in the old format and needs it.
- These files live in the vault directory (see [Where the vault lives](#where-the-vault-lives)), not the current directory.
- If you forget your master password, there is no recovery.
- `data.json` from v1 (plaintext) is not compatible — re-add entries after upgrading.

---

## Roadmap

See [PLAN.md](PLAN.md). Next up (v7): usability — an interactive mode, tags, and notes/URL fields.
