package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncompleteScanReturnsExitCodeTwo(t *testing.T) {
	const helperEnv = "BUILDVEIL_TEST_INCOMPLETE_SCAN_HELPER"
	const rootEnv = "BUILDVEIL_TEST_INCOMPLETE_SCAN_ROOT"

	if os.Getenv(helperEnv) == "1" {
		root := os.Getenv(rootEnv)
		os.Args = []string{
			"buildveil",
			"scan",
			root,
			"--max-context-size",
			"1",
			"--fail-on",
			"none",
		}
		main()
		return
	}

	root := t.TempDir()
	files := map[string]string{
		"Dockerfile":  "FROM scratch\n",
		"payload.txt": "ordinary build input\n",
	}

	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestIncompleteScanReturnsExitCodeTwo$")
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		rootEnv+"="+root,
	)

	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("incomplete scan unexpectedly exited successfully:\n%s", output)
	}

	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("expected process exit error, got %T: %v\n%s", err, err, output)
	}

	if exitErr.ExitCode() != 2 {
		t.Errorf("exit code = %d, want 2; output:\n%s", exitErr.ExitCode(), output)
	}

	if !strings.Contains(string(output), "WARNING: scan is incomplete.") {
		t.Errorf("expected incomplete-scan warning in output:\n%s", output)
	}
}
