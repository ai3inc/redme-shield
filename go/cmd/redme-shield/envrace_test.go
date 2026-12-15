package main

// What happens to .env when something changes in the folder between two steps of the tool: a link put where a file was
// checked, a link put in the place of the temporary file, a pipe put where the file was. No network and no socket.

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A link put in the place of the temporary file after it was created must not make the tool change the mode or the
// owner of what the link points to, and the link must not end up as .env.
func TestALinkPutInThePlaceOfTheTemporaryFileIsNeitherFollowedNorRenamedOverEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and modes")
	}
	dir := t.TempDir()
	write(t, dir, "victim.txt", "precious\n", 0o600)
	if err := os.Chmod(filepath.Join(dir, "victim.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, dir, ".env", "A=1\n", 0o644)
	if err := os.Chmod(filepath.Join(dir, ".env"), 0o644); err != nil {
		t.Fatal(err)
	}
	tempCreated = func(tmp string) {
		_ = os.Remove(tmp)
		if err := os.Symlink(filepath.Join(dir, "victim.txt"), tmp); err != nil {
			t.Error(err)
		}
	}
	defer func() { tempCreated = func(string) {} }()
	_, _, err := upsertEnvFile(filepath.Join(dir, ".env"), []kv{{"REDME_SHIELD_SEED", "abc"}})
	if err == nil {
		t.Error("the write was reported as done")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "victim.txt")); fi.Mode().Perm() != 0o600 {
		t.Errorf("the mode of what the link points to was changed: %o", fi.Mode().Perm())
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "victim.txt")); string(raw) != "precious\n" {
		t.Errorf("what the link points to was written: %q", raw)
	}
	if lst, e := os.Lstat(filepath.Join(dir, ".env")); e != nil || !lst.Mode().IsRegular() {
		t.Errorf(".env is no longer a regular file: %v %v", lst, e)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, ".env")); string(raw) != "A=1\n" {
		t.Errorf(".env was changed: %q", raw)
	}
}

// A link put at .env after it was looked at is replaced by the rename, never written through.
func TestALinkPutAtEnvJustBeforeTheRenameIsReplacedAndNeverWrittenThrough(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	dir := t.TempDir()
	write(t, dir, "victim.txt", "precious\n", 0o600)
	write(t, dir, ".env", "A=1\n", 0o600)
	real := renameFile
	renameFile = func(from, to string) error {
		_ = os.Remove(to)
		if err := os.Symlink(filepath.Join(dir, "victim.txt"), to); err != nil {
			t.Error(err)
		}
		return real(from, to)
	}
	defer func() { renameFile = real }()
	if _, _, err := upsertEnvFile(filepath.Join(dir, ".env"), []kv{{"REDME_SHIELD_SEED", "abc"}}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "victim.txt")); string(raw) != "precious\n" {
		t.Errorf("what the link pointed to was written: %q", raw)
	}
	if lst, _ := os.Lstat(filepath.Join(dir, ".env")); !lst.Mode().IsRegular() {
		t.Errorf(".env is still a link")
	}
}

// Rewriting in place never reads or writes through a link.
func TestRewritingInPlaceRefusesALinkAndReadsNothingThroughIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links")
	}
	dir := t.TempDir()
	write(t, dir, "victim.txt", "precious\n", 0o600)
	if err := os.Symlink(filepath.Join(dir, "victim.txt"), filepath.Join(dir, ".env")); err != nil {
		t.Skip(err)
	}
	if err := rewriteInPlace(filepath.Join(dir, ".env"), []byte("new\n")); err == nil {
		t.Error("a link was rewritten")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "victim.txt")); string(raw) != "precious\n" {
		t.Errorf("what the link points to was written: %q", raw)
	}
}
