package remediation

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/safeio"
	"github.com/MrV3nomous/buildveil/internal/scan"
)

type Change struct {
	Path string `json:"path"`
	Rule string `json:"rule"`
}

func Suggest(result scan.Result) []Change {
	changes := make([]Change, 0)
	seen := make(map[string]bool)
	for _, finding := range result.Findings {
		if finding.Suppressed {
			continue
		}
		if finding.Path == "." || finding.Path == "" || finding.Path == result.Dockerfile || finding.Path == result.IgnoreFile {
			continue
		}
		if strings.HasPrefix(finding.Rule, "dockerfile-") || strings.HasPrefix(finding.Rule, "BVF-") || strings.HasPrefix(finding.Rule, "scan-") {
			continue
		}
		if strings.HasPrefix(finding.Rule, "context-") && finding.Rule != "context-waste-directory" {
			continue
		}
		path := strings.TrimSuffix(strings.ReplaceAll(finding.Path, "\\", "/"), "/")
		if !safePath(path) {
			continue
		}
		if !seen[path] {
			seen[path] = true
			changes = append(changes, Change{Path: path, Rule: finding.Rule})
		}
	}
	return changes
}

func safePath(value string) bool {
	value = strings.ReplaceAll(value, "\\", "/")
	if value == "" || strings.HasPrefix(value, "!") || strings.HasPrefix(value, "#") || strings.HasPrefix(value, "/") {
		return false
	}
	clean := path.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return false
	}
	for _, character := range value {
		if character < 32 || character == 127 || strings.ContainsRune("*?[]", character) {
			return false
		}
	}
	return true
}

func Apply(ignoreFile string, changes []Change, dryRun bool) (string, error) {
	current, err := safeio.ReadRegularFile(ignoreFile, 1<<20)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	original := string(current)
	lineEnding := detectLineEnding(original)
	normalizedOriginal := strings.ReplaceAll(strings.ReplaceAll(original, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalizedOriginal, "\n")
	if original == "" {
		lines = nil
	} else if strings.HasSuffix(normalizedOriginal, "\n") && len(lines) > 0 {
		// strings.Split retains a trailing empty element. Remove that sentinel
		// so new rules are inserted before the final newline, not after an
		// artificial blank line.
		lines = lines[:len(lines)-1]
	}
	existing := make(map[string]bool)
	firstNegation := len(lines)
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "!") && firstNegation == len(lines) {
			firstNegation = index
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "!") {
			existing[normalizeRule(trimmed)] = true
		}
	}
	additions := make([]string, 0)
	for _, change := range changes {
		value := strings.ReplaceAll(change.Path, "\\", "/")
		if !safePath(value) {
			return "", fmt.Errorf("unsafe ignore-rule path %q", change.Path)
		}
		value = normalizeRule(value)
		if value != "" && !existing[value] {
			additions = append(additions, value)
			existing[value] = true
		}
	}
	if len(additions) == 0 {
		return "No new ignore rules required.", nil
	}
	updated := make([]string, 0, len(lines)+len(additions))
	updated = append(updated, lines[:firstNegation]...)
	updated = append(updated, additions...)
	updated = append(updated, lines[firstNegation:]...)
	content := strings.Join(updated, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if dryRun {
		return diff(ignoreFile, normalizedOriginal, content), nil
	}
	// Preserve the existing file's newline convention when writing. The
	// parser above uses LF internally, but rewriting a Windows CRLF file
	// with LF would create avoidable diffs and platform-specific churn.
	if lineEnding != "\n" {
		content = strings.ReplaceAll(content, "\n", lineEnding)
	}
	if err := safeio.WritePrivateFile(ignoreFile, []byte(content)); err != nil {
		return "", err
	}
	return fmt.Sprintf("Added %d ignore rules to %s", len(additions), ignoreFile), nil
}

func detectLineEnding(content string) string {
	for index := 0; index < len(content); index++ {
		switch content[index] {
		case '\r':
			if index+1 < len(content) && content[index+1] == '\n' {
				return "\r\n"
			}
			return "\r"
		case '\n':
			return "\n"
		}
	}
	return "\n"
}

func normalizeRule(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimLeft(value, "/")
	value = strings.TrimRight(value, "/")
	return value
}

func diff(filePath, before, after string) string {
	before = strings.ReplaceAll(before, "\r\n", "\n")
	before = strings.ReplaceAll(before, "\r", "\n")
	after = strings.ReplaceAll(after, "\r\n", "\n")
	after = strings.ReplaceAll(after, "\r", "\n")
	beforeLines := strings.Split(strings.TrimSuffix(before, "\n"), "\n")
	if before == "" {
		beforeLines = nil
	}
	existing := make(map[string]bool, len(beforeLines))
	for _, line := range beforeLines {
		existing[line] = true
	}
	name := filepath.ToSlash(filepath.Clean(filePath))
	if filepath.IsAbs(filePath) {
		name = filepath.Base(filePath)
	}
	if name == "." || name == "" {
		name = ".dockerignore"
	}
	var output strings.Builder
	fmt.Fprintf(&output, "--- a/%s\n+++ b/%s\n", name, name)
	for _, line := range strings.Split(strings.TrimSuffix(after, "\n"), "\n") {
		if line == "" {
			continue
		}
		if existing[line] {
			output.WriteString(" " + line + "\n")
		} else {
			output.WriteString("+" + line + "\n")
		}
	}
	return output.String()
}
