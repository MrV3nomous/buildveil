package remediation

import (
	"bytes"
	"crypto/sha256"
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
	content, additions, err := prepareIgnoreUpdate(ignoreFile, string(current), changes)
	if err != nil {
		return "", err
	}
	if additions == 0 {
		return "No new ignore rules required.", nil
	}
	if dryRun {
		return diff(ignoreFile, normalizeNewlines(string(current)), normalizeNewlines(content)), nil
	}
	if err := safeio.WritePrivateFile(ignoreFile, []byte(content)); err != nil {
		return "", err
	}
	return fmt.Sprintf("Added %d ignore rules to %s", additions, ignoreFile), nil
}

// ApplyAt applies ignore-file changes relative to the exact build-context root
// and file snapshots captured by the scan. It rejects a replaced context root,
// a changed or newly appeared ignore file, and symlinked path components.
func ApplyAt(rootPath, relativeIgnore string, changes []Change, dryRun bool, expectedRoot, expectedIgnore os.FileInfo, expectedIgnoreDigest []byte) (string, error) {
	if expectedRoot == nil {
		return "", fmt.Errorf("the scanned build-context snapshot is unavailable; refusing an unrooted remediation write")
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		return "", fmt.Errorf("open scanned build context for remediation: %w", err)
	}
	defer root.Close()
	rootInfo, err := root.Stat(".")
	if err != nil || !safeio.SameSnapshot(expectedRoot, rootInfo) {
		return "", fmt.Errorf("build context changed after scanning; refusing remediation")
	}

	currentInfo, statErr := safeio.LstatBeneathNoSymlinkParents(root, relativeIgnore)
	var original []byte
	if expectedIgnore == nil {
		if statErr == nil {
			return "", fmt.Errorf("ignore file appeared after scanning; refusing remediation")
		}
		if !os.IsNotExist(statErr) {
			return "", statErr
		}
	} else {
		if statErr != nil || !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 || !safeio.SameSnapshot(expectedIgnore, currentInfo) {
			return "", fmt.Errorf("ignore file changed after scanning; refusing remediation")
		}
		original, err = safeio.ReadRegularFileAt(root, relativeIgnore, expectedIgnore, 1<<20)
		if err != nil {
			return "", fmt.Errorf("read scanned ignore file safely: %w", err)
		}
		if len(expectedIgnoreDigest) != sha256.Size {
			return "", fmt.Errorf("the scanned ignore-file content snapshot is unavailable; refusing remediation")
		}
		actualDigest := sha256.Sum256(original)
		if !bytes.Equal(expectedIgnoreDigest, actualDigest[:]) {
			return "", fmt.Errorf("ignore-file content changed after scanning; refusing remediation")
		}
	}

	updated, additions, err := prepareIgnoreUpdate(relativeIgnore, string(original), changes)
	if err != nil {
		return "", err
	}
	if additions == 0 {
		return "No new ignore rules required.", nil
	}
	if dryRun {
		return diff(relativeIgnore, normalizeNewlines(string(original)), normalizeNewlines(updated)), nil
	}
	if err := safeio.WritePrivateFileAt(root, relativeIgnore, []byte(updated), expectedIgnore, original); err != nil {
		return "", fmt.Errorf("write ignore file within scanned build context: %w", err)
	}
	return fmt.Sprintf("Added %d ignore rules to %s", additions, relativeIgnore), nil
}

func prepareIgnoreUpdate(ignoreFile, original string, changes []Change) (string, int, error) {
	lineEnding := detectLineEnding(original)
	normalizedOriginal := normalizeNewlines(original)
	lines := strings.Split(normalizedOriginal, "\n")
	if original == "" {
		lines = nil
	} else if strings.HasSuffix(normalizedOriginal, "\n") && len(lines) > 0 {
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
			existing[canonicalRule(trimmed)] = true
		}
	}
	additions := make([]string, 0)
	for _, change := range changes {
		value := strings.ReplaceAll(change.Path, "\\", "/")
		if !safePath(value) {
			return "", 0, fmt.Errorf("unsafe ignore-rule path %q", change.Path)
		}
		value = normalizeRule(value)
		key := canonicalRule(value)
		if key != "" && !existing[key] {
			additions = append(additions, value)
			existing[key] = true
		}
	}
	if len(additions) == 0 {
		return "", 0, nil
	}
	updated := make([]string, 0, len(lines)+len(additions))
	updated = append(updated, lines[:firstNegation]...)
	updated = append(updated, additions...)
	updated = append(updated, lines[firstNegation:]...)
	content := strings.Join(updated, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if lineEnding != "\n" {
		content = strings.ReplaceAll(content, "\n", lineEnding)
	}
	return content, len(additions), nil
}

func normalizeNewlines(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")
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
	if value == "" {
		return ""
	}
	directory := strings.HasSuffix(value, "/")
	value = path.Clean(strings.TrimRight(value, "/"))
	if value == "." {
		return ""
	}
	if directory {
		value += "/"
	}
	return value
}

// canonicalRule removes Docker-ignore's optional path delimiters for duplicate
// detection. normalizeRule retains an explicit trailing slash in the emitted
// rule so directory suggestions remain visibly scoped as directory entries.
func canonicalRule(value string) string {
	return strings.Trim(value, "/")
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
