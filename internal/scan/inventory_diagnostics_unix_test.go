//go:build darwin || linux

package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUnsupportedFIFOIsReportedAsIncomplete(t *testing.T) {
	root := t.TempDir()
	fifoPath := filepath.Join(root, "unsupported.pipe")

	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		t.Skipf("cannot create FIFO on this filesystem: %v", err)
	}

	result, err := Run(Options{
		Root:         root,
		ContextOnly:  true,
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	var fifo *FileEntry
	for index := range result.Files {
		if result.Files[index].Path == "unsupported.pipe" {
			fifo = &result.Files[index]
			break
		}
	}

	if fifo == nil {
		t.Fatal("FIFO is missing from the inventory")
	}
	if fifo.Type != "other" {
		t.Errorf("FIFO type = %q, want other", fifo.Type)
	}
	if !fifo.Included {
		t.Error("FIFO should be reported as included")
	}
	if fifo.Inspected {
		t.Error("FIFO must not be content-inspected")
	}
	if !strings.Contains(fifo.InspectionNote, "Non-regular") {
		t.Errorf("missing non-regular inspection note: %q", fifo.InspectionNote)
	}

	if result.Summary.IncludedFiles != 1 {
		t.Errorf("included entries = %d, want 1", result.Summary.IncludedFiles)
	}
	if result.Summary.FilesSkipped != 1 {
		t.Errorf("skipped entries = %d, want 1", result.Summary.FilesSkipped)
	}
	if result.Summary.FilesInspected != 0 {
		t.Errorf("inspected files = %d, want 0", result.Summary.FilesInspected)
	}
	if !result.Summary.Incomplete {
		t.Error("unsupported included entry must make the scan incomplete")
	}
	if countFindings(result, "scan-skipped-nonregular", "unsupported.pipe") != 1 {
		t.Errorf("missing non-regular finding: %#v", result.Findings)
	}
	if countFindings(result, "scan-incomplete", ".") != 1 {
		t.Errorf("missing scan-incomplete finding: %#v", result.Findings)
	}
}

func TestIgnoredUnsupportedFIFODoesNotMakeScanIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".dockerignore", "unsupported.pipe\n")

	fifoPath := filepath.Join(root, "unsupported.pipe")
	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		t.Skipf("cannot create FIFO on this filesystem: %v", err)
	}

	result, err := Run(Options{
		Root:         root,
		ContextOnly:  true,
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	var fifo *FileEntry
	for index := range result.Files {
		if result.Files[index].Path == "unsupported.pipe" {
			fifo = &result.Files[index]
			break
		}
	}

	if fifo == nil {
		t.Fatal("ignored FIFO is missing from the inventory")
	}
	if fifo.Type != "other" {
		t.Errorf("FIFO type = %q, want other", fifo.Type)
	}
	if fifo.Included {
		t.Error("FIFO should be excluded by .dockerignore")
	}

	if result.Summary.IncludedFiles != 1 {
		t.Errorf("included entries = %d, want 1 (.dockerignore metadata)", result.Summary.IncludedFiles)
	}
	if result.Summary.ExcludedFiles != 1 {
		t.Errorf("excluded entries = %d, want 1", result.Summary.ExcludedFiles)
	}
	if result.Summary.FilesSkipped != 0 {
		t.Errorf("skipped entries = %d, want 0", result.Summary.FilesSkipped)
	}
	if result.Summary.Incomplete {
		t.Error("an excluded unsupported entry must not make the scan incomplete")
	}
	if countFindings(result, "scan-skipped-nonregular", "unsupported.pipe") != 0 {
		t.Errorf("excluded FIFO must not produce a skipped-entry finding: %#v", result.Findings)
	}
	if countFindings(result, "scan-incomplete", ".") != 0 {
		t.Errorf("excluded FIFO must not produce an incomplete-scan finding: %#v", result.Findings)
	}
}
func TestUnreadableIncludedFileFailsClosedWithPathAndPermission(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "unreadable.txt", "sensitive content\n")

	path := filepath.Join(root, "unreadable.txt")
	if err := os.Chmod(path, 0000); err != nil {
		t.Fatalf("make fixture unreadable: %v", err)
	}

	probe, probeErr := os.Open(path)
	if probeErr == nil {
		_ = probe.Close()
		t.Skip("current process can read mode-000 files; permission denial cannot be tested")
	}
	if !errors.Is(probeErr, fs.ErrPermission) {
		t.Fatalf("expected permission denial from fixture, got: %v", probeErr)
	}

	result, scanErr := Run(Options{
		Root:         root,
		ContextOnly:  true,
		MaxFileBytes: 4096,
	})

	if scanErr == nil {
		t.Fatalf("expected unreadable file to fail closed, got result: %#v", result)
	}
	if !errors.Is(scanErr, fs.ErrPermission) {
		t.Errorf("scan error = %v, want a permission error", scanErr)
	}
	if !strings.Contains(scanErr.Error(), "unreadable.txt") {
		t.Errorf("scan error does not identify the unreadable path: %v", scanErr)
	}
}

func TestRunRejectsContextRootPathReplacementDuringInventory(t *testing.T) {
	root := t.TempDir()
	for index := 0; index < 4096; index++ {
		name := filepath.Join(root, "input", fmt.Sprintf("file-%05d.txt", index))
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("stable\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	moved := root + ".moved"
	start := make(chan struct{})
	mutationDone := make(chan error, 1)
	go func() {
		<-start
		time.Sleep(2 * time.Millisecond)
		if err := os.Rename(root, moved); err != nil {
			mutationDone <- err
			return
		}
		if err := os.Mkdir(root, 0700); err != nil {
			_ = os.Rename(moved, root)
			mutationDone <- err
			return
		}
		mutationDone <- nil
	}()
	close(start)
	_, scanErr := Run(Options{Root: root, ContextOnly: true, MaxFileBytes: 1024})
	mutationErr := <-mutationDone
	if mutationErr != nil {
		t.Skipf("filesystem did not permit concurrent context-root replacement: %v", mutationErr)
	}
	if scanErr == nil {
		t.Fatal("scan must fail closed when the path naming its rooted context is replaced during inventory")
	}
}
