package kalipinit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openRegularFileNoSymlinks opens an absolute regular file while refusing
// symlinks in every path component. Walking from an open root descriptor keeps
// protected inputs such as tokens and manifests from aliasing a destination
// through a differently spelled parent path.
func openRegularFileNoSymlinks(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return nil, errors.New("path must be a clean absolute file path")
	}

	rootFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	current := os.NewFile(uintptr(rootFD), "/")
	if current == nil {
		_ = unix.Close(rootFD)
		return nil, errors.New("open filesystem root: invalid descriptor")
	}

	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for index, component := range components {
		last := index == len(components)-1
		flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if last {
			flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		}
		nextFD, openErr := unix.Openat(int(current.Fd()), component, flags, 0)
		if openErr != nil {
			_ = current.Close()
			return nil, fmt.Errorf("open path component %q without following symlinks: %w", component, openErr)
		}
		next := os.NewFile(uintptr(nextFD), component)
		if next == nil {
			_ = unix.Close(nextFD)
			_ = current.Close()
			return nil, fmt.Errorf("open path component %q: invalid descriptor", component)
		}
		_ = current.Close()
		current = next
	}

	metadata, err := current.Stat()
	if err != nil {
		_ = current.Close()
		return nil, fmt.Errorf("inspect file: %w", err)
	}
	if !metadata.Mode().IsRegular() {
		_ = current.Close()
		return nil, errors.New("file must be a regular file")
	}
	if err := unix.SetNonblock(int(current.Fd()), false); err != nil {
		_ = current.Close()
		return nil, fmt.Errorf("restore blocking file access: %w", err)
	}
	return current, nil
}
