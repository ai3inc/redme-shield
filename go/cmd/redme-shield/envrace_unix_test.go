//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe where .env should be must not make the tool wait for a writer that never comes.
func TestAPipeWhereEnvShouldBeIsRefusedAndNeverWaitedFor(t *testing.T) {
	clearShieldEnv(t)
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan string, 4)
	go func() { st, _ := ensureSeed(p); done <- "seed:" + st }()
	go func() {
		_, _, err := upsertEnvFile(p, []kv{{"REDME_SHIELD_SEED", "abc"}})
		done <- map[bool]string{true: "upsert:error", false: "upsert:written"}[err != nil]
	}()
	go func() {
		_, ok := readSmall(p, 1024)
		done <- map[bool]string{true: "small:read", false: "small:refused"}[ok]
	}()
	got := map[string]bool{}
	for i := 0; i < 3; i++ {
		select {
		case r := <-done:
			got[r] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("waited for a writer of the pipe; finished so far: %v", got)
		}
	}
	for _, want := range []string{"seed:failed", "upsert:error", "small:refused"} {
		if !got[want] {
			t.Errorf("%s is missing: %v", want, got)
		}
	}
}
