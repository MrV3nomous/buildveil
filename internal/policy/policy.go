package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/safeio"
)

type Config struct {
	MaxFileSizeBytes    int64    `json:"max_file_size_bytes"`
	MaxContextSizeBytes int64    `json:"max_context_size_bytes"`
	MaxContextFiles     int      `json:"max_context_files"`
	FailOn              string   `json:"fail_on"`
	IgnoreRules         []string `json:"ignore_rules"`
	RequireDockerignore bool     `json:"require_dockerignore"`
	RequireNonRootUser  bool     `json:"require_non_root_user"`
	RequireHealthcheck  bool     `json:"require_healthcheck"`
	DenyLatestTag       bool     `json:"deny_latest_tag"`
}

const maxSupportedFileSizeBytes int64 = 64 << 20

type Baseline struct {
	SchemaVersion string   `json:"schema_version"`
	Fingerprints  []string `json:"fingerprints"`
}

func Default() Config {
	return Config{MaxFileSizeBytes: 4 << 20, FailOn: "high", RequireDockerignore: false, RequireNonRootUser: true, RequireHealthcheck: false, DenyLatestTag: false}
}

func Load(file string) (Config, error) {
	config := Default()
	if file == "" {
		return config, nil
	}
	data, err := safeio.ReadRegularFile(file, 1<<20)
	if err != nil {
		return Config{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("read policy configuration: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("read policy configuration: multiple JSON values are not allowed")
		}
		return Config{}, fmt.Errorf("read policy configuration: trailing data: %w", err)
	}
	if config.MaxFileSizeBytes == 0 {
		config.MaxFileSizeBytes = 4 << 20
	}
	if config.FailOn == "" {
		config.FailOn = "high"
	}
	if config.MaxFileSizeBytes < 1 {
		return Config{}, fmt.Errorf("max_file_size_bytes must be greater than zero")
	}
	if config.MaxFileSizeBytes > maxSupportedFileSizeBytes {
		return Config{}, fmt.Errorf("max_file_size_bytes cannot exceed %d bytes (64 MiB)", maxSupportedFileSizeBytes)
	}
	if config.MaxContextSizeBytes < 0 {
		return Config{}, fmt.Errorf("max_context_size_bytes cannot be negative")
	}
	if config.MaxContextFiles < 0 {
		return Config{}, fmt.Errorf("max_context_files cannot be negative")
	}
	if !ValidThreshold(config.FailOn) {
		return Config{}, fmt.Errorf("invalid fail_on threshold %q", config.FailOn)
	}
	return config, nil
}

func (c Config) Suppressed(rule string) bool {
	for _, ignored := range c.IgnoreRules {
		if strings.EqualFold(rule, ignored) {
			return true
		}
	}
	return false
}

func MeetsThreshold(severity string, threshold string) bool {
	levels := map[string]int{"none": 100, "info": 1, "low": 2, "medium": 3, "warning": 3, "high": 4, "error": 4, "critical": 5}
	if threshold == "" {
		threshold = "high"
	}
	minimum, exists := levels[strings.ToLower(threshold)]
	if !exists {
		return false
	}
	return levels[strings.ToLower(severity)] >= minimum
}

func ValidThreshold(threshold string) bool {
	levels := map[string]bool{"none": true, "info": true, "low": true, "medium": true, "warning": true, "high": true, "error": true, "critical": true}
	return levels[strings.ToLower(threshold)]
}
