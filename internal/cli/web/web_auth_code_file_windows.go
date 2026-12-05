//go:build windows

package web

import (
	"fmt"
	"os"
)

func openCodeFileNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("code file %s is a symlink; point --path at the file itself", path)
	}
	return os.Open(path)
}

// Windows has no group or world permission bits to check; the file inherits
// the access control of the directory it lives in.
func checkCodeFileInfo(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("code file %s is not a regular file", path)
	}
	return nil
}
