// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package idms

import (
	"os"
	"syscall"
)

// inode is the file's inode number: a rename over the file (an atomic save) gives it a new one even when the
// modification time and the size come out the same.
func inode(st os.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino)
	}
	return 0
}
