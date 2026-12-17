package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRetainsDefaultsForOmittedConfiguration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(file, []byte(`{"max_context_size_bytes":1000,"ignore_rules":["example-rule"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if config.MaxFileSizeBytes != 4<<20 || config.FailOn != "high" || !config.RequireNonRootUser {
		t.Fatalf("defaults were not retained: %#v", config)
	}
	if !config.Suppressed("EXAMPLE-RULE") {
		t.Fatal("expected configured rule suppression")
	}
}

func TestMeetsThreshold(t *testing.T) {
	if !MeetsThreshold("critical", "high") || !MeetsThreshold("warning", "medium") || MeetsThreshold("info", "high") || MeetsThreshold("high", "none") {
		t.Fatal("severity threshold evaluation is incorrect")
	}
}

func TestLoadRejectsUnknownConfigurationFields(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(file, []byte(`{"fail_on":"high","misspelled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}
}

func TestLoadRejectsInvalidLimitsAndThresholds(t *testing.T) {
	cases := []string{
		`{"max_file_size_bytes":-1}`,
		`{"max_file_size_bytes":67108865}`,
		`{"max_context_size_bytes":-1}`,
		`{"max_context_files":-1}`,
		`{"fail_on":"catastrophic"}`,
	}
	for _, content := range cases {
		t.Run(content, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "policy.json")
			if err := os.WriteFile(file, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(file); err == nil {
				t.Fatal("expected invalid policy to be rejected")
			}
		})
	}
}

func TestLoadRejectsTrailingConfigurationData(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(file, []byte(`{"fail_on":"high"} trailing`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file); err == nil {
		t.Fatal("expected trailing policy data to be rejected")
	}
}

func TestLoadAcceptsMaximumSupportedFileSize(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(file, []byte(`{"max_file_size_bytes":67108864}`), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if config.MaxFileSizeBytes != 64<<20 {
		t.Fatalf("expected 64 MiB limit, got %d", config.MaxFileSizeBytes)
	}
}
