//go:build linux || darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Run as root, an existing .env keeps its owner, group and mode, and the account it belongs to still reads it.
func TestRunAsRootAnExistingEnvKeepsItsOwnerAndTheAccountItBelongsToStillReadsIt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the file belongs to another account")
	}
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []struct {
		mode     os.FileMode
		uid, gid int
	}{{0o644, 10001, 10001}, {0o640, 1000, 10001}, {0o600, 10001, 10001}, {0o644, 0, 0}} {
		p := filepath.Join(dir, "case"+strconv.Itoa(i)+".env")
		if err := os.WriteFile(p, []byte("DATABASE_URL=postgres://u:p@db/x\nKEEP_ME=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, c.uid, c.gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, c.mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := upsertEnvFile(p, []kv{{"REDME_SHIELD_SEED", "abc"}}); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(p)
		u, g, _, _ := fileOwner(fi)
		if fi.Mode().Perm() != c.mode || u != c.uid || g != c.gid {
			t.Errorf("mode, owner and group are not kept: want %o %d:%d, got %o %d:%d", c.mode, c.uid, c.gid, fi.Mode().Perm(), u, g)
		}
		cmd := exec.Command("cat", p)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 10001, Gid: 10001, NoSetGroups: false}}
		out, err := cmd.Output()
		mayRead := c.mode&0o004 != 0 || (c.mode&0o040 != 0 && c.gid == 10001) || (c.mode&0o400 != 0 && c.uid == 10001)
		if (err == nil) != mayRead {
			t.Errorf("uid 10001 reading %o %d:%d: err=%v, may read=%v", c.mode, c.uid, c.gid, err, mayRead)
		}
		if err == nil && !strings.Contains(string(out), "KEEP_ME=1") {
			t.Errorf("the file lost its content: %q", out)
		}
	}
	fresh := filepath.Join(dir, "new.env")
	if _, _, err := upsertEnvFile(fresh, []kv{{"REDME_SHIELD_SEED", "abc"}}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(fresh); fi.Mode().Perm() != 0o600 {
		t.Errorf("a new file is owner-only: %o", fi.Mode().Perm())
	}
}
