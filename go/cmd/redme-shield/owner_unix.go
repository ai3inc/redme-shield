//go:build unix

package main

import (
	"os"
	"syscall"
)

// noFollow makes an open of a file fail when the last part of its path is a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// nonBlock makes an open of a pipe return at once instead of waiting for the other end; the file is then looked at
// before anything is read from it.
const nonBlock = syscall.O_NONBLOCK

// fileOwner is the numeric owner and group of a file and the number of names it has. ok is false where the platform
// does not say.
func fileOwner(fi os.FileInfo) (uid, gid int, links uint64, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, 0, false
	}
	return int(st.Uid), int(st.Gid), uint64(st.Nlink), true //nolint:unconvert // the field types differ between systems
}
