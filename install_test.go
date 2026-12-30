package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstall(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"lost+found", "0123456789abcdef", "fedcba9876543210"} { // the last two are older versions
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("fedcba9876543210", filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	link := func() string {
		to, err := os.Readlink(filepath.Join(dir, "current"))
		if err != nil {
			t.Fatal(err)
		}
		return to
	}
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(dir, name)); return err == nil }

	// It cannot be written: the version in use stays.
	if os.Getuid() != 0 {
		if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- a directory
			t.Fatal(err)
		}
		if err := install(dir); err == nil || link() != "fedcba9876543210" {
			t.Errorf("%v, current is %s", err, link())
		}
		if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory
			t.Fatal(err)
		}
	}

	if err := install(dir); err != nil {
		t.Fatal(err)
	}
	now := link()
	if now == "fedcba9876543210" || !exists("fedcba9876543210") || !exists("lost+found") || exists("0123456789abcdef") {
		t.Errorf("current is %s, and the version before, other directories or older versions are wrong", now)
	}
	for _, name := range []string{"clamd.conf", "freshclam.conf", "clamav.sh", "signatures.sh", "packstation.ldb", "packstation.yar"} {
		want, _ := os.ReadFile(filepath.Join("files", name))
		if got, err := os.ReadFile(filepath.Join(dir, "current", name)); err != nil || len(got) == 0 || string(got) != string(want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	program, err := os.Stat(filepath.Join(dir, "current", "scanner-clamav"))
	if err != nil || program.Mode().Perm() != 0o755 {
		t.Fatalf("%v, %v", program, err)
	}

	// Again: nothing changes, because containers use it. A directory without "current" is the rest of an install that was stopped.
	if err := install(dir); err != nil || link() != now || !exists("fedcba9876543210") {
		t.Errorf("a second install: %v", err)
	}
	for _, damage := range []string{"an install that was stopped", "a damaged file"} {
		if damage == "an install that was stopped" {
			if err := os.Remove(filepath.Join(dir, "current")); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, now, "clamav.sh"), []byte("ha"), 0o600); err != nil { // #nosec G703 -- a test
			t.Fatal(err)
		}
		if err := install(dir); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "current", "clamav.sh")); len(b) < 100 {
			t.Errorf("after %s, clamav.sh is %q", damage, b)
		}
	}
}
