package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
)

//go:embed files
var files embed.FS

var ours = regexp.MustCompile(`^[0-9a-f]{16}$`) // the directory can have others, such as lost+found

// install writes this program and its files to a directory of their own, and then lets "current" point to it. So a container
// that starts meanwhile gets the old version or the new one, never a part or a mix. The version before stays, because
// containers can still use it.
func install(dir string) error {
	program, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	content := map[string][]byte{"scanner-clamav": program}
	hash := sha256.New()
	_, _ = hash.Write(program) // it contains the files
	all, err := fs.ReadDir(files, "files")
	if err != nil {
		return err
	}
	for _, f := range all {
		if content[f.Name()], err = files.ReadFile("files/" + f.Name()); err != nil {
			return err
		}
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close() //nolint:errcheck // nothing is written through it at the end
	name := hex.EncodeToString(hash.Sum(nil))[:16]
	before, err := root.Readlink("current")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if before == name && complete(root, name, content) {
		log.Printf("%s has this version already", dir) // #nosec G706 -- the command line of this program
		return nil
	}
	for _, rest := range []string{name, "next"} { // of an install that was stopped
		if err := root.RemoveAll(rest); err != nil {
			return err
		}
	}
	if err := root.Mkdir(name, 0o755); err != nil {
		return err
	}
	for file, b := range content {
		if err := write(root, filepath.Join(name, file), b); err != nil {
			return fmt.Errorf("%s: %w. The version before is still in use", dir, err)
		}
	}
	if err := errors.Join(root.Symlink(name, "next"), root.Rename("next", "current")); err != nil {
		return err
	}
	old, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, d := range old {
		if ours.MatchString(d.Name()) && d.Name() != name && d.Name() != before {
			if err := root.RemoveAll(d.Name()); err != nil {
				return err
			}
		}
	}
	log.Printf("scanner-clamav %s is in %s", Version, filepath.Join(dir, name)) // #nosec G706 -- the command line of this program
	return nil
}

// complete tells if the disk has all files as they were written.
func complete(root *os.Root, name string, content map[string][]byte) bool {
	for file, want := range content {
		if got, err := root.ReadFile(filepath.Join(name, file)); err != nil || !bytes.Equal(got, want) {
			return false
		}
	}
	return true
}

// write returns when the file is on the disk: after a power failure, "current" must not point to half a program.
func write(root *os.Root, name string, content []byte) error {
	mode := fs.FileMode(0o644)
	if filepath.Base(name) == "scanner-clamav" {
		mode = 0o755
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	return errors.Join(err, f.Sync(), f.Close())
}
