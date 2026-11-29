//go:build unix

package ingest

import (
	"fmt"
	"os"
	"syscall"
)

// checkSpoolDir refuses a spool directory that is a symlink, not a
// directory or owned by another user (e.g. planted in a shared /tmp), and
// makes it private.
func checkSpoolDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return fmt.Errorf("%s belongs to another user (uid %d)", dir, sys.Uid)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return os.Chmod(dir, 0o700)
	}
	return nil
}
