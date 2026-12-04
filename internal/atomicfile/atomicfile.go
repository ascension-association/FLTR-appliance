// Package atomicfile writes files so that a crash, reboot or power loss
// leaves either the old contents or the new, never an empty or partial file.
//
// Writing to a temporary file and renaming it over the target isn't enough
// on its own: ext4 flushes the data before such a rename only when it
// replaces an existing file. A file created for the first time, as every
// file is after a factory reset, can still come back empty after a power
// cut unless it is synced first. So Write syncs the data before the rename
// and the directory after it.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Write replaces path with b, durably: when Write returns nil, the new
// contents survive a power cut.
func Write(path string, b []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil { // an old .tmp kept its mode
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// SyncDir makes the creation, renaming and removal of files in dir durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
