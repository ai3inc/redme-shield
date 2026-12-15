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
	if err := rewriteInPlace(filepath.Join(dir, ".env"), []byte("new\n"), nil); err == nil {
		t.Error("a link was rewritten")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "victim.txt")); string(raw) != "precious\n" {
		t.Errorf("what the link points to was written: %q", raw)
	}
}

// lstatOf describes a file the way the tool is handed it: as it was when it was read.
func lstatOf(t *testing.T, p string) os.FileInfo {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// A file put at .env after its content was read lends neither its mode nor its content to what is written: the new
// file has the mode of the file that was read, and in place nothing is written into a file that is not that one.
func TestAFilePutAtEnvAfterItWasReadLendsNeitherModeNorOwnerToTheNewContent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	write(t, dir, ".env", "A=1\n", 0o600)
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	read := lstatOf(t, p)
	// Someone swaps the file for one that everyone may read, after the tool read the first.
	if err := os.Rename(p, p+".aside"); err != nil {
		t.Fatal(err)
	}
	write(t, dir, ".env", "THEIRS=1\n", 0o644)
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(p, []byte("A=1\nREDME_SHIELD_SEED=\"abc\"\n"), 0o600, read); err != nil {
		t.Fatal(err)
	}
	if fi := lstatOf(t, p); fi.Mode().Perm() != 0o600 {
		t.Errorf("the new content took the mode of the file that was put there: %o", fi.Mode().Perm())
	}
	// In place (no rename possible): a file that is not the one that was read is left alone.
	write(t, dir, "b.env", "B=1\n", 0o600)
	pb := filepath.Join(dir, "b.env")
	readB := lstatOf(t, pb)
	if err := os.Rename(pb, pb+".aside"); err != nil { // kept, so that its file number is not given to the new one
		t.Fatal(err)
	}
	write(t, dir, "b.env", "THEIRS=1\n", 0o644)
	if err := rewriteInPlace(pb, []byte("B=1\nREDME_SHIELD_SEED=\"abc\"\n"), readB); err == nil {
		t.Error("a file that was not the one read was rewritten in place")
	}
	if raw, _ := os.ReadFile(pb); string(raw) != "THEIRS=1\n" {
		t.Errorf("the other file was written: %q", raw)
	}
	// Control: the file that was read is rewritten in place.
	write(t, dir, "c.env", "C=1\n", 0o600)
	pc := filepath.Join(dir, "c.env")
	if err := rewriteInPlace(pc, []byte("C=2\n"), lstatOf(t, pc)); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(pc); string(raw) != "C=2\n" {
		t.Errorf("%q", raw)
	}
}
