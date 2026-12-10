package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
)

// main is the only place that calls os.Exit: os.Exit skips deferred calls,
// so exiting anywhere deeper would leave the key and master password
// un-zeroized.
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(argv []string) error {
	if len(argv) < 1 {
		usage()
		return nil
	}
	cmd, args := argv[0], argv[1:]

	// gen doesn't touch the vault, so skip unlocking.
	if cmd == "gen" {
		length := 16
		if len(args) >= 1 {
			length, _ = strconv.Atoi(args[0])
			if length <= 0 {
				length = 16
			}
		}
		fmt.Println(genPass(length))
		return nil
	}

	command, ok := commands[cmd]
	if !ok {
		usage()
		return nil
	}

	dir, err := resolveVaultDir()
	if err != nil {
		return err
	}
	if err := useVaultDir(dir); err != nil {
		return err
	}
	lock, err := acquireVaultLock(!readOnlyCommands[cmd])
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := checkLegacyVault(dir); err != nil {
		return err
	}
	if err := checkLockout(); err != nil {
		return err
	}
	salt, err := getOrCreateSalt()
	if err != nil {
		return fmt.Errorf("salt error: %w", err)
	}
	pass, err := promptPass("Master password: ")
	if err != nil {
		return err
	}
	defer zeroize(pass)
	key := deriveKey(pass, salt)
	defer zeroize(key)

	vault, err := loadVault(key)
	if errors.Is(err, errDecrypt) {
		return recordFailure()
	}
	if err != nil {
		return err
	}
	resetAttempts()

	return command(&session{vault: vault, key: key, salt: salt}, args)
}
