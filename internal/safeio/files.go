package safeio

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// OpenDirectoryRoot opens a directory and returns a handle-scoped filesystem root.
// The selected directory itself must not be a symlink. Symlinked ancestors in the
// caller's spelling are canonicalized before the handle is opened.
func OpenDirectoryRoot(directoryPath string) (*os.Root, error) {
	resolved, err := ResolveDirectoryPath(directoryPath)
	if err != nil {
		return nil, err
	}
	before, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
		return nil, fmt.Errorf("%s must be a real, non-symlink directory", directoryPath)
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	after, err := os.Lstat(resolved)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || after.Mode()&os.ModeSymlink != 0 ||
		!before.IsDir() || !opened.IsDir() || !after.IsDir() ||
		!os.SameFile(before, opened) || !os.SameFile(opened, after) {
		_ = root.Close()
		return nil, fmt.Errorf("%s changed while its directory root was being opened", directoryPath)
	}
	if err := validateParentsNoSymlink(resolved + string(os.PathSeparator) + "."); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

// LstatBeneathNoSymlinkParents performs an Lstat relative to root after checking
// each parent component without following symbolic links. The final component is
// returned as-is, including when it is a symlink, so callers can inventory links.
func LstatBeneathNoSymlinkParents(root *os.Root, relative string) (os.FileInfo, error) {
	if root == nil {
		return nil, fmt.Errorf("filesystem root is nil")
	}
	name, err := cleanRootRelativePath(relative)
	if err != nil {
		return nil, err
	}
	if name == "." {
		return root.Lstat(".")
	}
	parts := strings.Split(name, string(os.PathSeparator))
	current := root
	owned := false
	defer func() {
		if owned {
			_ = current.Close()
		}
	}()
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid relative path %q", relative)
		}
		info, statErr := current.Lstat(part)
		if statErr != nil {
			return nil, statErr
		}
		if index == len(parts)-1 {
			return info, nil
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("parent component %s is not a real directory", part)
		}
		next, openErr := current.OpenRoot(part)
		if openErr != nil {
			return nil, openErr
		}
		opened, statErr := next.Stat(".")
		after, afterErr := current.Lstat(part)
		if statErr != nil || afterErr != nil || after.Mode()&os.ModeSymlink != 0 || !after.IsDir() ||
			!os.SameFile(info, opened) || !os.SameFile(opened, after) {
			_ = next.Close()
			if statErr != nil {
				return nil, statErr
			}
			if afterErr != nil {
				return nil, afterErr
			}
			return nil, fmt.Errorf("parent component %s changed while it was being opened", part)
		}
		if owned {
			_ = current.Close()
		}
		current = next
		owned = true
	}
	return nil, fmt.Errorf("invalid relative path %q", relative)
}

// ReadRegularFileAt reads a regular file beneath an already-open root. expected
// should be the FileInfo captured when the caller inventoried the file; when it
// is non-nil, identity, type/mode, size and modification time must still match. The file is
// opened through the root handle and checked again before and after reading.
func ReadRegularFileAt(root *os.Root, relative string, expected os.FileInfo, maxBytes int64) ([]byte, error) {
	if maxBytes < 1 {
		return nil, fmt.Errorf("maximum file size must be greater than zero")
	}
	name, err := cleanRootRelativePath(relative)
	if err != nil || name == "." {
		if err == nil {
			err = fmt.Errorf("a file path is required")
		}
		return nil, err
	}
	before, err := LstatBeneathNoSymlinkParents(root, name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s must be a regular, non-symlink file", relative)
	}
	if expected != nil && !sameFileSnapshot(expected, before) {
		return nil, fmt.Errorf("%s changed after it was inventoried", relative)
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	afterOpen, err := LstatBeneathNoSymlinkParents(root, name)
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !afterOpen.Mode().IsRegular() ||
		!os.SameFile(before, opened) || !os.SameFile(opened, afterOpen) ||
		(expected != nil && !sameFileSnapshot(expected, opened)) {
		return nil, fmt.Errorf("%s changed while it was being opened", relative)
	}

	readLimit := maxBytes
	if maxBytes < int64(^uint64(0)>>1) {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(file, readLimit))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds the %d-byte read limit", relative, maxBytes)
	}

	readAfter, err := file.Stat()
	if err != nil {
		return nil, err
	}
	pathAfter, err := LstatBeneathNoSymlinkParents(root, name)
	if err != nil {
		return nil, err
	}
	if !readAfter.Mode().IsRegular() || !pathAfter.Mode().IsRegular() ||
		!os.SameFile(opened, readAfter) || !os.SameFile(readAfter, pathAfter) ||
		!sameFileSnapshot(opened, readAfter) || !sameFileSnapshot(opened, pathAfter) {
		return nil, fmt.Errorf("%s changed while it was being read", relative)
	}
	return data, nil
}

func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 1 {
		return nil, fmt.Errorf("maximum file size must be greater than zero")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	before, err := os.Lstat(absolute)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s must be a regular, non-symlink file", path)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	parent, err = filepath.Abs(parent)
	if err != nil {
		return nil, err
	}
	root, err := OpenDirectoryRoot(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return ReadRegularFileAt(root, filepath.Base(absolute), before, maxBytes)
}

// ResolveDirectoryPath rejects a symlink at the selected directory itself,
// resolves aliases in its parent path once, and returns the physical directory
// path. Internal traversal should use OpenDirectoryRoot on the returned path.
func ResolveDirectoryPath(directoryPath string) (string, error) {
	absolute, err := filepath.Abs(directoryPath)
	if err != nil {
		return "", err
	}
	before, err := os.Lstat(absolute)
	if err != nil {
		return "", err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
		return "", fmt.Errorf("%s must be a real, non-symlink directory", directoryPath)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	after, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if after.Mode()&os.ModeSymlink != 0 || !after.IsDir() || !os.SameFile(before, after) {
		return "", fmt.Errorf("%s changed while its directory path was being resolved", directoryPath)
	}
	if err := validateParentsNoSymlink(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// ValidateDirectoryPath verifies that a selected path names a real directory,
// not a symlink. Symlink aliases in its ancestors are accepted after canonicalization.
func ValidateDirectoryPath(directoryPath string) error {
	_, err := ResolveDirectoryPath(directoryPath)
	return err
}

// EnsureSafeParentDirectory creates missing parents one component at a time
// beneath a verified Root, without following a path that changes during creation.
func EnsureSafeParentDirectory(filePath string) error {
	root, err := openOrCreateParentRoot(filePath)
	if err != nil {
		return err
	}
	return root.Close()
}

// openOrCreateParentRoot resolves the caller-selected parent path once, then
// creates any missing descendants relative to an already-open Root. This avoids
// using MkdirAll through a parent path that an attacker could replace with a
// symlink between validation and creation.
func openOrCreateParentRoot(filePath string) (*os.Root, error) {
	absolute, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(absolute)
	current := parent
	missing := make([]string, 0)
	for {
		info, statErr := os.Lstat(current)
		if statErr == nil {
			if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				return nil, fmt.Errorf("parent component %s is not a directory", current)
			}
			break
		}
		if !os.IsNotExist(statErr) {
			return nil, statErr
		}
		base := filepath.Base(current)
		if base == "." || base == string(os.PathSeparator) || base == "" {
			return nil, fmt.Errorf("could not find an existing ancestor for %s", filePath)
		}
		missing = append(missing, base)
		next := filepath.Dir(current)
		if next == current {
			return nil, fmt.Errorf("could not find an existing ancestor for %s", filePath)
		}
		current = next
	}

	// An explicitly supplied symlinked parent is resolved once to preserve the
	// documented behavior of WritePrivateFile. All later operations are rooted
	// in the resolved directory handle.
	resolved, err := filepath.EvalSymlinks(current)
	if err != nil {
		return nil, err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, err
	}
	root, err := OpenDirectoryRoot(resolved)
	if err != nil {
		return nil, err
	}

	for index := len(missing) - 1; index >= 0; index-- {
		name := missing[index]
		if name == "." || name == ".." || filepath.IsAbs(name) || !filepath.IsLocal(name) {
			_ = root.Close()
			return nil, fmt.Errorf("invalid parent directory component %q", name)
		}
		info, statErr := root.Lstat(name)
		if os.IsNotExist(statErr) {
			if mkdirErr := root.Mkdir(name, 0700); mkdirErr != nil && !os.IsExist(mkdirErr) {
				_ = root.Close()
				return nil, mkdirErr
			}
			info, statErr = root.Lstat(name)
		}
		if statErr != nil {
			_ = root.Close()
			return nil, statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			_ = root.Close()
			return nil, fmt.Errorf("parent component %s is not a real directory", name)
		}
		nextRoot, openErr := root.OpenRoot(name)
		if openErr != nil {
			_ = root.Close()
			return nil, openErr
		}
		opened, statErr := nextRoot.Stat(".")
		after, afterErr := root.Lstat(name)
		if statErr != nil || afterErr != nil || after.Mode()&os.ModeSymlink != 0 || !after.IsDir() ||
			!os.SameFile(info, opened) || !os.SameFile(opened, after) {
			_ = nextRoot.Close()
			_ = root.Close()
			if statErr != nil {
				return nil, statErr
			}
			if afterErr != nil {
				return nil, afterErr
			}
			return nil, fmt.Errorf("parent component %s changed while it was being opened", name)
		}
		_ = root.Close()
		root = nextRoot
	}
	return root, nil
}

func WritePrivateFile(path string, data []byte) error {
	root, err := openOrCreateParentRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()

	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	base := filepath.Base(absolute)
	if base == "." || base == string(os.PathSeparator) || base == "" {
		return fmt.Errorf("invalid destination file path %q", path)
	}
	initial, initialErr := root.Lstat(base)
	if initialErr == nil {
		if !initial.Mode().IsRegular() || initial.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must be a regular, non-symlink file", path)
		}
	} else if !os.IsNotExist(initialErr) {
		return initialErr
	}

	var temporaryName string
	var temporary *os.File
	for attempt := 0; attempt < 8; attempt++ {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		temporaryName = ".buildveil-tmp-" + hex.EncodeToString(random[:])
		temporary, err = root.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return err
		}
	}
	if temporary == nil {
		return fmt.Errorf("could not allocate a unique temporary file for %s", path)
	}
	defer root.Remove(temporaryName)
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}

	current, currentErr := root.Lstat(base)
	if initialErr == nil {
		if currentErr != nil || !current.Mode().IsRegular() || current.Mode()&os.ModeSymlink != 0 || !sameFileSnapshot(initial, current) {
			return fmt.Errorf("%s changed before atomic replacement", path)
		}
	} else if !os.IsNotExist(currentErr) {
		return fmt.Errorf("%s appeared before atomic creation", path)
	}

	// Rename is performed relative to the already-open parent directory. A
	// raced destination symlink is replaced as a link, never followed to its target.
	if err := root.Rename(temporaryName, base); err != nil {
		return err
	}
	return nil
}

func cleanRootRelativePath(relative string) (string, error) {
	if relative == "" {
		return "", fmt.Errorf("relative path must not be empty")
	}
	name := filepath.Clean(filepath.FromSlash(relative))
	if name == "." {
		return name, nil
	}
	if filepath.IsAbs(name) || !filepath.IsLocal(name) || name == ".." || strings.HasPrefix(name, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path %q is not local to the filesystem root", relative)
	}
	return name, nil
}

func sameFileSnapshot(first os.FileInfo, second os.FileInfo) bool {
	return first != nil && second != nil && os.SameFile(first, second) &&
		first.Mode() == second.Mode() && first.Size() == second.Size() &&
		first.ModTime().Equal(second.ModTime())
}

// validateParentsNoSymlink is intentionally applied only to already-resolved
// physical paths. It catches path aliases in ancestors of a canonical directory.
func validateParentsNoSymlink(filePath string) error {
	absolute, err := filepath.Abs(filePath)
	if err != nil {
		return err
	}
	parent := filepath.Dir(absolute)
	volume := filepath.VolumeName(parent)
	rest := strings.TrimPrefix(parent, volume)
	separator := string(os.PathSeparator)
	current := volume + separator
	for _, part := range strings.Split(strings.Trim(rest, separator), separator) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if statErr != nil {
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("parent path component %s must be a real directory, not a symbolic link", current)
		}
	}
	return nil
}

// SameSnapshot reports whether two file metadata snapshots refer to the same
// filesystem object with unchanged size and modification time.
func SameSnapshot(first os.FileInfo, second os.FileInfo) bool {
	return sameFileSnapshot(first, second)
}

// WritePrivateFileAt atomically writes a file relative to an already-open
// filesystem root. Every parent component is opened and verified without
// following symlinks. expected is the destination snapshot captured earlier;
// nil means the destination must still be absent. Existing permission bits are
// preserved, while newly created files use mode 0600.
func WritePrivateFileAt(root *os.Root, relative string, data []byte, expected os.FileInfo, expectedContent []byte) error {
	if root == nil {
		return fmt.Errorf("filesystem root is nil")
	}
	name, err := cleanRootRelativePath(relative)
	if err != nil || name == "." {
		if err == nil {
			err = fmt.Errorf("a destination file path is required")
		}
		return err
	}
	parentName := filepath.Dir(name)
	base := filepath.Base(name)
	parentRoot, err := openRootDirectoryAt(root, parentName)
	if err != nil {
		return err
	}
	defer parentRoot.Close()

	initial, initialErr := parentRoot.Lstat(base)
	mode := os.FileMode(0600)
	if expected == nil {
		if initialErr == nil {
			return fmt.Errorf("%s appeared after it was inspected", relative)
		}
		if !os.IsNotExist(initialErr) {
			return initialErr
		}
	} else {
		if initialErr != nil {
			return fmt.Errorf("%s changed after it was inspected: %w", relative, initialErr)
		}
		if !initial.Mode().IsRegular() || initial.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must be a regular, non-symlink file", relative)
		}
		if !sameFileSnapshot(expected, initial) {
			return fmt.Errorf("%s changed after it was inspected", relative)
		}
		readLimit := int64(len(expectedContent))
		if readLimit < 1 {
			readLimit = 1
		}
		currentContent, readErr := ReadRegularFileAt(parentRoot, base, expected, readLimit)
		if readErr != nil || !bytes.Equal(currentContent, expectedContent) {
			return fmt.Errorf("%s content changed after it was inspected", relative)
		}
		mode = initial.Mode().Perm()
	}

	var temporaryName string
	var temporary *os.File
	for attempt := 0; attempt < 8; attempt++ {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		temporaryName = ".buildveil-tmp-" + hex.EncodeToString(random[:])
		temporary, err = parentRoot.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return err
		}
	}
	if temporary == nil {
		return fmt.Errorf("could not allocate a unique temporary file for %s", relative)
	}
	defer parentRoot.Remove(temporaryName)
	defer temporary.Close()
	if _, err := temporary.Write(data); err != nil {
		return err
	}
	// Keep the temporary file private until after the atomic rename. Applying
	// the destination's shared permission bits to the temporary path would
	// briefly expose the new content under a predictable directory listing.
	if err := temporary.Sync(); err != nil {
		return err
	}

	current, currentErr := parentRoot.Lstat(base)
	if expected == nil {
		if currentErr == nil {
			return fmt.Errorf("%s appeared before atomic creation", relative)
		}
		if !os.IsNotExist(currentErr) {
			return currentErr
		}
	} else if currentErr != nil || !current.Mode().IsRegular() || current.Mode()&os.ModeSymlink != 0 || !sameFileSnapshot(expected, current) {
		return fmt.Errorf("%s changed before atomic replacement", relative)
	} else {
		readLimit := int64(len(expectedContent))
		if readLimit < 1 {
			readLimit = 1
		}
		currentContent, readErr := ReadRegularFileAt(parentRoot, base, expected, readLimit)
		if readErr != nil || !bytes.Equal(currentContent, expectedContent) {
			return fmt.Errorf("%s content changed before atomic replacement", relative)
		}
	}

	if err := parentRoot.Rename(temporaryName, base); err != nil {
		return err
	}
	// Change permissions through the still-open file handle, not by pathname.
	// This avoids following a destination symlink swapped in immediately after
	// the rename.
	if err := temporary.Chmod(mode); err != nil {
		return fmt.Errorf("file was replaced securely but its original permission bits could not be restored: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return nil
}

func openRootDirectoryAt(root *os.Root, relative string) (*os.Root, error) {
	name, err := cleanRootRelativePath(relative)
	if err != nil {
		return nil, err
	}
	if name == "." {
		return root.OpenRoot(".")
	}
	parts := strings.Split(name, string(os.PathSeparator))
	current, err := root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = current.Close()
			return nil, fmt.Errorf("invalid parent directory path %q", relative)
		}
		before, statErr := current.Lstat(part)
		if statErr != nil {
			_ = current.Close()
			return nil, statErr
		}
		if before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
			_ = current.Close()
			return nil, fmt.Errorf("parent component %s is not a real directory", part)
		}
		next, openErr := current.OpenRoot(part)
		if openErr != nil {
			_ = current.Close()
			return nil, openErr
		}
		opened, statErr := next.Stat(".")
		after, afterErr := current.Lstat(part)
		if statErr != nil || afterErr != nil || after.Mode()&os.ModeSymlink != 0 || !after.IsDir() ||
			!sameFileSnapshot(before, opened) || !sameFileSnapshot(opened, after) {
			_ = next.Close()
			_ = current.Close()
			if statErr != nil {
				return nil, statErr
			}
			if afterErr != nil {
				return nil, afterErr
			}
			return nil, fmt.Errorf("parent component %s changed while it was being opened", part)
		}
		_ = current.Close()
		current = next
	}
	return current, nil
}
