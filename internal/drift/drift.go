package drift

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/MrV3nomous/buildveil/internal/safeio"
	"github.com/MrV3nomous/buildveil/internal/scan"
	"github.com/MrV3nomous/buildveil/internal/secret"
)

type Finding struct {
	Boundary    string `json:"boundary"`
	Path        string `json:"path"`
	Rule        string `json:"rule"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	Fingerprint string `json:"fingerprint"`
	Suppressed  bool   `json:"suppressed,omitempty"`
}

type Report struct {
	SchemaVersion  string    `json:"schema_version"`
	GitRoot        string    `json:"git_root,omitempty"`
	GitAvailable   bool      `json:"git_available"`
	NPMAvailable   bool      `json:"npm_available"`
	DockerIgnored  int       `json:"docker_ignored_by_git"`
	NPMIgnored     int       `json:"npm_included_but_git_ignored"`
	TrackedIgnored int       `json:"tracked_but_git_ignored"`
	Incomplete     bool      `json:"incomplete"`
	Warnings       []string  `json:"warnings"`
	Findings       []Finding `json:"findings"`
}

type commandRunner func(context.Context, string, string, []string, []byte, int) ([]byte, error)

func Audit(root string, result scan.Result) (Report, error) {
	return audit(root, result, runCommand)
}

func audit(root string, result scan.Result, run commandRunner) (Report, error) {
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return Report{}, err
	}
	absoluteRoot, err = safeio.ResolveDirectoryPath(absoluteRoot)
	if err != nil {
		return Report{}, fmt.Errorf("drift audit root must be a real directory: %w", err)
	}
	contextFS, err := safeio.OpenDirectoryRoot(absoluteRoot)
	if err != nil {
		return Report{}, fmt.Errorf("drift audit root could not be safely anchored: %w", err)
	}
	defer contextFS.Close()
	report := Report{SchemaVersion: "1.0", Warnings: []string{}, Findings: []Finding{}}
	if result.Summary.Incomplete {
		markIncomplete(&report, "The Buildveil filesystem scan was incomplete; Git/npm boundary results may be incomplete.")
	}
	gitOutput, err := runWithLimit(run, "git", absoluteRoot, []string{"rev-parse", "--show-toplevel"}, nil, 1<<20, 15*time.Second)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			markIncomplete(&report, "Git is not installed; Git boundary checks were skipped.")
		} else {
			markIncomplete(&report, "The selected context is not inside an accessible Git worktree; Git boundary checks were skipped.")
		}
		return report, nil
	}
	gitRoot := strings.TrimSpace(string(gitOutput))
	if gitRoot == "" {
		markIncomplete(&report, "Git returned an empty worktree root; Git boundary checks were skipped.")
		return report, nil
	}
	report.GitAvailable = true
	report.GitRoot = gitRoot
	paths := make([]string, 0, len(result.Files))
	included := make(map[string]bool)
	for _, item := range result.Files {
		if item.Type != "file" && item.Type != "symlink" {
			continue
		}
		contextPath := filepath.Join(absoluteRoot, filepath.FromSlash(item.Path))
		relative, relErr := filepath.Rel(gitRoot, contextPath)
		if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		relative = filepath.ToSlash(relative)
		paths = append(paths, relative)
		if item.Included {
			included[relative] = true
		}
	}
	ignored, err := gitIgnoredPaths(run, gitRoot, paths)
	if err != nil {
		markIncomplete(&report, "Git ignore evaluation failed; Docker/Git drift findings are incomplete.")
	} else {
		for path := range ignored {
			severity, sensitive := pathSeverity(path)
			message := "Git ignores this path, but Docker's effective build context includes it."
			if sensitive {
				message = "Git ignores a sensitive-looking path, but Docker's effective build context includes it."
			}
			if included[path] {
				report.Findings = append(report.Findings, newFinding("docker-git", path, "docker-git-drift", severity, message))
				report.DockerIgnored++
			}
		}
	}
	trackedOutput, trackedErr := runWithLimit(run, "git", gitRoot, []string{"ls-files", "--cached", "-z"}, nil, 32<<20, 30*time.Second)
	if trackedErr == nil && len(trackedOutput) > 0 {
		tracked := filterToContext(splitNUL(trackedOutput), gitRoot, absoluteRoot)
		trackedIgnored, checkErr := gitIgnoredPaths(run, gitRoot, tracked)
		if checkErr == nil {
			for path := range trackedIgnored {
				severity, sensitive := pathSeverity(path)
				message := "This file is tracked by Git; the matching ignore rule does not remove it from the repository."
				if sensitive {
					message = "A sensitive-looking file is already tracked by Git; an ignore rule does not remove it from the repository history."
				}
				report.Findings = append(report.Findings, newFinding("git-index", path, "git-tracked-ignored", severity, message))
				report.TrackedIgnored++
			}
		} else {
			markIncomplete(&report, "Git tracked-file ignore evaluation failed.")
		}
	} else if trackedErr != nil {
		markIncomplete(&report, "Git tracked-file inventory could not be read.")
	}
	if packageInfo, statErr := safeio.LstatBeneathNoSymlinkParents(contextFS, "package.json"); statErr == nil {
		if packageInfo.Mode()&os.ModeSymlink != 0 || !packageInfo.Mode().IsRegular() {
			markIncomplete(&report, "package.json is not a regular file; npm boundary checks were skipped.")
		} else if _, readErr := safeio.ReadRegularFileAt(contextFS, "package.json", packageInfo, 1<<20); readErr != nil {
			markIncomplete(&report, "package.json could not be safely read; npm boundary checks were skipped.")
		} else {
			npmOutput, npmErr := runWithLimit(run, "npm", absoluteRoot, []string{"pack", "--dry-run", "--json", "--ignore-scripts"}, nil, 32<<20, 2*time.Minute)
			if npmErr == nil {
				report.NPMAvailable = true
				npmPaths, parseErr := parseNPMFiles(npmOutput)
				if parseErr != nil {
					markIncomplete(&report, "npm pack returned an unrecognized inventory; npm boundary checks were skipped.")
				} else {
					npmIgnored, checkErr := gitIgnoredPaths(run, gitRoot, joinGitRoot(absoluteRoot, gitRoot, npmPaths))
					if checkErr != nil {
						markIncomplete(&report, "Git/npm boundary evaluation failed.")
					} else {
						for path := range npmIgnored {
							severity, sensitive := pathSeverity(path)
							message := "npm includes this path even though Git ignores it."
							if sensitive {
								message = "npm includes a sensitive-looking path even though Git ignores it."
							}
							report.Findings = append(report.Findings, newFinding("npm-git", path, "npm-git-drift", severity, message))
							report.NPMIgnored++
						}
					}
				}
			} else if errors.Is(npmErr, exec.ErrNotFound) {
				markIncomplete(&report, "npm is not installed; package-boundary checks were skipped.")
			} else {
				markIncomplete(&report, "npm pack could not produce a local package inventory; npm boundary checks were skipped.")
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		markIncomplete(&report, "package.json could not be inspected; npm boundary checks were skipped.")
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Boundary != report.Findings[j].Boundary {
			return report.Findings[i].Boundary < report.Findings[j].Boundary
		}
		return report.Findings[i].Path < report.Findings[j].Path
	})
	return report, nil
}

func markIncomplete(report *Report, warning string) {
	report.Incomplete = true
	report.Warnings = append(report.Warnings, warning)
	for _, finding := range report.Findings {
		if finding.Rule == "drift-incomplete" {
			return
		}
	}
	report.Findings = append(report.Findings, newFinding("audit", ".", "drift-incomplete", "high", "One or more Git/npm boundary checks could not be completed; this drift report is not a clean result."))
}

func newFinding(boundary string, path string, rule string, severity string, message string) Finding {
	value := boundary + "\x00" + path + "\x00" + rule
	sum := sha256.Sum256([]byte(value))
	return Finding{Boundary: boundary, Path: path, Rule: rule, Severity: severity, Message: message, Fingerprint: hex.EncodeToString(sum[:])}
}

func runCommand(ctx context.Context, name string, directory string, args []string, input []byte, limit int) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Dir = directory
	if input != nil {
		command.Stdin = bytes.NewReader(input)
	}
	var output limitedBuffer
	output.limit = limit
	command.Stdout = &output
	command.Stderr = &limitedBuffer{limit: 1 << 20}
	if err := command.Run(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func runWithLimit(run commandRunner, name string, directory string, args []string, input []byte, limit int, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return run(ctx, name, directory, args, input, limit)
}

func gitIgnoredPaths(run commandRunner, root string, paths []string) (map[string]bool, error) {
	unique := make(map[string]bool)
	for _, path := range paths {
		path = filepath.ToSlash(filepath.Clean(path))
		if path != "." && path != "" {
			unique[path] = true
		}
	}
	values := make([]string, 0, len(unique))
	for path := range unique {
		values = append(values, path)
	}
	sort.Strings(values)
	if len(values) == 0 {
		return map[string]bool{}, nil
	}
	input := []byte(strings.Join(values, "\x00") + "\x00")
	output, err := runWithLimit(run, "git", root, []string{"check-ignore", "--no-index", "-z", "--stdin"}, input, 32<<20, 30*time.Second)
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) && exitError.ExitCode() == 1 {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	ignored := make(map[string]bool)
	for _, path := range splitNUL(output) {
		ignored[filepath.ToSlash(path)] = true
	}
	return ignored, nil
}

func parseNPMFiles(input []byte) ([]string, error) {
	var packages []struct {
		Files []struct {
			Path string `json:"path"`
		} `json:"files"`
	}
	if err := json.Unmarshal(input, &packages); err != nil {
		return nil, fmt.Errorf("invalid npm pack JSON: %w", err)
	}
	if len(packages) != 1 || packages[0].Files == nil {
		return nil, errors.New("npm pack must return one package record with a files array")
	}
	paths := make([]string, 0, len(packages[0].Files))
	seen := make(map[string]bool, len(packages[0].Files))
	for _, item := range packages[0].Files {
		value := strings.ReplaceAll(item.Path, "\\", "/")
		if !validPackagePath(value) {
			return nil, fmt.Errorf("npm pack returned an unsafe or invalid package path")
		}
		cleaned := path.Clean(value)
		if !seen[cleaned] {
			seen[cleaned] = true
			paths = append(paths, cleaned)
		}
	}
	if len(paths) == 0 {
		return nil, errors.New("npm pack returned an empty file inventory")
	}
	return paths, nil
}

func validPackagePath(value string) bool {
	if value == "" || strings.IndexByte(value, 0) >= 0 || path.IsAbs(value) {
		return false
	}
	if len(value) >= 2 && ((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) && value[1] == ':' {
		return false
	}
	cleaned := path.Clean(value)
	return cleaned != "." && cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}

func filterToContext(paths []string, gitRoot string, contextRoot string) []string {
	prefix, err := filepath.Rel(gitRoot, contextRoot)
	if err != nil {
		return nil
	}
	prefix = filepath.ToSlash(prefix)
	if prefix == "." {
		return paths
	}
	filtered := make([]string, 0)
	for _, path := range paths {
		path = filepath.ToSlash(path)
		if strings.HasPrefix(path, prefix+"/") {
			filtered = append(filtered, path)
		}
	}
	return filtered
}

func joinGitRoot(contextRoot string, gitRoot string, paths []string) []string {
	output := make([]string, 0, len(paths))
	for _, path := range paths {
		absolute := filepath.Join(contextRoot, filepath.FromSlash(path))
		relative, err := filepath.Rel(gitRoot, absolute)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			output = append(output, filepath.ToSlash(relative))
		}
	}
	return output
}

func pathSeverity(path string) (string, bool) {
	matches := secret.DetectPath(path)
	if len(matches) > 0 {
		return "high", true
	}
	return "medium", false
}

func splitNUL(data []byte) []string {
	parts := bytes.Split(data, []byte{0})
	output := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) > 0 {
			output = append(output, string(part))
		}
	}
	return output
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (buffer *limitedBuffer) Write(value []byte) (int, error) {
	if len(value)+buffer.Len() > buffer.limit {
		return 0, fmt.Errorf("command output exceeded %d bytes", buffer.limit)
	}
	return buffer.Buffer.Write(value)
}

func Text(report Report) string {
	var output strings.Builder
	fmt.Fprintf(&output, "Buildveil boundary drift\nGit root: %s\nGit ignored but Docker included: %d\nGit ignored but npm included: %d\nTracked but Git ignored: %d\nIncomplete: %t\n", escapePlain(report.GitRoot), report.DockerIgnored, report.NPMIgnored, report.TrackedIgnored, report.Incomplete)
	for _, warning := range report.Warnings {
		fmt.Fprintf(&output, "WARNING: %s\n", escapePlain(warning))
	}
	for _, finding := range report.Findings {
		fmt.Fprintf(&output, "[%s] %s %s: %s\n", strings.ToUpper(escapePlain(finding.Severity)), escapePlain(finding.Rule), escapePlain(finding.Path), escapePlain(finding.Message))
	}
	if len(report.Findings) == 0 && !report.Incomplete {
		output.WriteString("No Git, Docker or npm boundary drift detected.\n")
	} else if len(report.Findings) == 0 && report.Incomplete {
		output.WriteString("Boundary audit incomplete; results are not clean.\n")
	}
	return output.String()
}

func Markdown(report Report) string {
	var output strings.Builder
	output.WriteString("# Buildveil boundary drift\n\n")
	if report.Incomplete {
		output.WriteString("> This audit is incomplete. Do not treat it as a clean boundary review.\n\n")
	}
	fmt.Fprintf(&output, "| Boundary | Findings |\n|---|---:|\n| Git ignored, Docker included | %d |\n| Git ignored, npm included | %d |\n| Tracked but Git ignored | %d |\n\n", report.DockerIgnored, report.NPMIgnored, report.TrackedIgnored)
	if len(report.Warnings) > 0 {
		output.WriteString("## Warnings\n\n")
		for _, warning := range report.Warnings {
			fmt.Fprintf(&output, "- %s\n", escapeMarkdown(warning))
		}
		output.WriteString("\n")
	}
	output.WriteString("## Findings\n\n| Severity | Rule | Boundary | Path | Description |\n|---|---|---|---|---|\n")
	active := 0
	for _, finding := range report.Findings {
		if finding.Suppressed {
			continue
		}
		active++
		fmt.Fprintf(&output, "| %s | %s | %s | %s | %s |\n", escapeMarkdown(finding.Severity), escapeMarkdown(finding.Rule), escapeMarkdown(finding.Boundary), escapeMarkdown(finding.Path), escapeMarkdown(finding.Message))
	}
	if active == 0 {
		output.WriteString("| — | — | — | — | No boundary drift detected. |\n")
	}
	return output.String()
}

func escapePlain(value string) string {
	var output strings.Builder
	for _, character := range value {
		if character < 32 || character == 127 {
			fmt.Fprintf(&output, "\\u%04x", character)
		} else {
			output.WriteRune(character)
		}
	}
	return output.String()
}

func escapeMarkdown(value string) string {
	value = escapePlain(value)
	replacer := strings.NewReplacer("\\", "\\\\", "|", "\\|", "`", "\\`", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]")
	return replacer.Replace(value)
}
