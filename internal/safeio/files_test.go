package safeio

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadRegularFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "report.json")
	if err := os.WriteFile(path, []byte(`{"ok":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadRegularFile(path, 1024)
	if err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("unexpected read: %q %v", data, err)
	}
	if _, err := ReadRegularFile(path, 2); err == nil {
		t.Fatal("expected size limit error")
	}
}

func TestReadRegularFileRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "link")
	if err := os.WriteFile(target, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := ReadRegularFile(link, 1024); err == nil {
		t.Fatal("expected symlink rejection")
	}
}

func TestWritePrivateFileRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "link")
	if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := WritePrivateFile(link, []byte("changed")); err == nil {
		t.Fatal("expected symlink rejection")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "original" {
		t.Fatalf("target changed: %q %v", data, err)
	}
}

func TestWritePrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := WritePrivateFile(path, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("unexpected file: %q %v", data, err)
	}
}

func TestReadAndWriteResolveSymlinkedParentBeforeIO(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	link := filepath.Join(root, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	data, err := ReadRegularFile(filepath.Join(link, "secret.txt"), 1024)
	if err != nil || string(data) != "protected" {
		t.Fatalf("expected canonicalized parent read, got %q %v", data, err)
	}
	if err := WritePrivateFile(filepath.Join(link, "new.txt"), []byte("written")); err != nil {
		t.Fatalf("expected canonicalized parent write, got %v", err)
	}
	written, err := os.ReadFile(filepath.Join(outside, "new.txt"))
	if err != nil || string(written) != "written" {
		t.Fatalf("canonicalized write did not reach the resolved directory: %q %v", written, err)
	}
}

func TestWritePrivateFileAtomicallyReplacesExistingRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateFile(path, []byte("new")); err != nil {
		t.Fatalf("expected existing regular file to be replaced: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new" {
		t.Fatalf("unexpected replacement contents: %q %v", data, err)
	}
}

func TestReadRegularFileAtRejectsReplacementAfterInventory(t *testing.T) {
	rootPath := t.TempDir()
	filePath := filepath.Join(rootPath, "report.json")
	backupPath := filepath.Join(rootPath, "original.json")
	if err := os.WriteFile(filePath, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	expected, err := LstatBeneathNoSymlinkParents(root, "report.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filePath, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte(`{"version":2}`), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadRegularFileAt(root, "report.json", expected, 1024); err == nil {
		t.Fatal("expected a file replaced after inventory to be rejected")
	}
}

func TestReadRegularFileAtRejectsReplacedParentDirectory(t *testing.T) {
	rootPath := t.TempDir()
	originalDir := filepath.Join(rootPath, "app")
	movedDir := filepath.Join(rootPath, "app-original")
	if err := os.Mkdir(originalDir, 0700); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(originalDir, "config.json")
	if err := os.WriteFile(filePath, []byte(`{"safe":true}`), 0600); err != nil {
		t.Fatal(err)
	}

	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	expected, err := LstatBeneathNoSymlinkParents(root, filepath.Join("app", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(originalDir, movedDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(originalDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(originalDir, "config.json"), []byte(`{"safe":false}`), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadRegularFileAt(root, filepath.Join("app", "config.json"), expected, 1024); err == nil {
		t.Fatal("expected a replaced parent directory to be detected")
	}
}

func TestReadRegularFileAtRejectsPathTraversal(t *testing.T) {
	root, err := OpenDirectoryRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if _, err := ReadRegularFileAt(root, filepath.Join("..", "outside.txt"), nil, 1024); err == nil {
		t.Fatal("expected a path outside the rooted filesystem to be rejected")
	}
}

func TestWritePrivateFileCreatesNestedParentsThroughRootedDirectories(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "state", "baselines", "buildveil.json")
	if err := WritePrivateFile(path, []byte("{\"ok\":true}\n")); err != nil {
		t.Fatalf("write with missing parent directories failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{\"ok\":true}\n" {
		t.Fatalf("unexpected nested file contents: %q %v", data, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("temporary file was not cleaned up: %#v", entries)
	}
}

func TestLstatBeneathRejectsSymlinkedIntermediateComponent(t *testing.T) {
	rootPath := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootPath, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := LstatBeneathNoSymlinkParents(root, filepath.Join("linked", "secret.txt")); err == nil {
		t.Fatal("expected symlinked intermediate component to be rejected")
	}
}

func TestReadRegularFileAtRejectsPermissionChangeAfterInventory(t *testing.T) {
	rootPath := t.TempDir()
	filePath := filepath.Join(rootPath, "input.txt")
	if err := os.WriteFile(filePath, []byte("stable input\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	expected, err := LstatBeneathNoSymlinkParents(root, "input.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filePath, 0400); err != nil {
		t.Skipf("filesystem does not permit changing fixture permissions: %v", err)
	}
	changed, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if expected.Mode() == changed.Mode() {
		t.Skip("platform does not expose the permission change through FileInfo.Mode")
	}
	if _, err := ReadRegularFileAt(root, "input.txt", expected, 1024); err == nil {
		t.Fatal("expected a permission change after inventory to be rejected")
	}
}

func TestWritePrivateFileAtPreservesExistingModeAndUsesPrivateModeForNewFiles(t *testing.T) {
	rootPath := t.TempDir()
	path := filepath.Join(rootPath, ".dockerignore")
	if err := os.WriteFile(path, []byte("old\n"), 0640); err != nil {
		t.Fatal(err)
	}
	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	expected, err := LstatBeneathNoSymlinkParents(root, ".dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	wantMode := expected.Mode().Perm()
	if err := WritePrivateFileAt(root, ".dockerignore", []byte("new\n"), expected, []byte("old\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != wantMode {
		t.Fatalf("existing permission bits were not preserved: got %04o, want %04o", info.Mode().Perm(), wantMode)
	}
	entries, err := os.ReadDir(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != ".dockerignore" {
		t.Fatalf("temporary file was not cleaned up: %#v", entries)
	}
}

func TestWritePrivateFileAtRequiresExpectedAbsenceForNewFile(t *testing.T) {
	rootPath := t.TempDir()
	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := WritePrivateFileAt(root, ".dockerignore", []byte("first\n"), nil, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(rootPath, ".dockerignore"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("new file must use private permissions, got %04o", info.Mode().Perm())
	}
	if err := WritePrivateFileAt(root, ".dockerignore", []byte("overwrite\n"), nil, nil); err == nil {
		t.Fatal("expected a newly appeared destination to be rejected")
	}
}

func TestReadRegularFileAtConcurrentReplacementFailsClosed(t *testing.T) {
	rootPath := t.TempDir()
	filePath := filepath.Join(rootPath, "input.bin")
	original := make([]byte, 2<<20)
	for i := range original {
		original[i] = 'A'
	}
	if err := os.WriteFile(filePath, original, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	expected, err := LstatBeneathNoSymlinkParents(root, "input.bin")
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	mutatorDone := make(chan struct{})
	go func() {
		defer close(mutatorDone)
		<-start
		for index := 0; index < 40; index++ {
			length := len(original)
			if index%2 == 0 {
				length++
			}
			changed := make([]byte, length)
			for i := range changed {
				changed[i] = 'B'
			}
			if writeErr := os.WriteFile(filePath, changed, 0600); writeErr != nil {
				return
			}
		}
	}()
	close(start)
	rejected := 0
	for index := 0; index < 40; index++ {
		data, readErr := ReadRegularFileAt(root, "input.bin", expected, 4<<20)
		if readErr == nil && string(data) != string(original) {
			t.Fatal("concurrent file replacement returned bytes from a different file snapshot")
		}
		if readErr != nil {
			rejected++
		}
	}
	<-mutatorDone
	if rejected == 0 {
		t.Fatal("concurrent replacements were not detected")
	}
}
