//go:build !unix

package main

import "os"

const noFollow = 0

const nonBlock = 0

func fileOwner(os.FileInfo) (uid, gid int, links uint64, ok bool) { return 0, 0, 0, false }
