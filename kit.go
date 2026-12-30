package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/thelemail/trust/recoverykit"

	"github.com/thelemail/export-tool/internal/export"
)

const (
	openKitCommand = "open-kit"
	promptAttempts = 3
)

func openKit(args []string) int {
	flags := flag.NewFlagSet(openKitCommand, flag.ExitOnError)
	file := flags.String("file", "", "The saved offline kit file")
	out := flags.String("out", "thelemail-kit", "Output directory, new or empty")
	decrypt := flags.String("decrypt", "", "An encrypted file, or a directory of them, to decrypt with the kit's keys")
	_ = flags.Parse(args)
	if *file == "" || flags.NArg() > 0 {
		flags.Usage()
		return 2
	}
	pkg, err := export.ReadKitFile(*file)
	if err != nil {
		return fail(err)
	}
	contents, err := promptKit(pkg)
	if err != nil {
		return fail(err)
	}
	defer contents.Clear()
	passphrase, err := promptPassphrase()
	if err != nil {
		return fail(err)
	}
	opener := &export.KitOpener{Contents: contents, OutDir: *out, Output: os.Stdout, Now: time.Now}
	if err := opener.Run(passphrase, *decrypt); err != nil {
		return fail(err)
	}
	return 0
}

func promptKit(pkg []byte) (*recoverykit.Contents, error) {
	for attempt := 1; ; attempt++ {
		words := strings.Join(strings.Fields(strings.ToLower(promptSecret("The kit's 24 words, separated by spaces: "))), " ")
		contents, err := recoverykit.Open(pkg, words)
		if err == nil {
			return contents, nil
		}
		switch {
		case errors.Is(err, recoverykit.ErrPhrase):
			err = errors.New("these words are not valid, check the spelling and the order")
		case errors.Is(err, recoverykit.ErrDecrypt):
			err = errors.New("these words do not open this file, each kit has its own words")
		default:
			return nil, err
		}
		if attempt == promptAttempts {
			return nil, err
		}
		fmt.Fprintln(os.Stderr, err)
	}
}

func promptPassphrase() (string, error) {
	for attempt := 1; ; attempt++ {
		first := promptSecret(fmt.Sprintf("A new passphrase for the saved keys, at least %d characters: ", recoverykit.MinPassphraseLen))
		var err error
		switch {
		case len([]rune(first)) < recoverykit.MinPassphraseLen:
			err = fmt.Errorf("the passphrase needs at least %d characters", recoverykit.MinPassphraseLen)
		case promptSecret("Repeat the passphrase: ") != first:
			err = errors.New("the passphrases do not match")
		default:
			return first, nil
		}
		if attempt == promptAttempts {
			return "", err
		}
		fmt.Fprintln(os.Stderr, err)
	}
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "error:", err)
	return 1
}
