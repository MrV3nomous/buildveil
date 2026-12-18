package compose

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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MrV3nomous/buildveil/internal/dockerfile"
	"github.com/MrV3nomous/buildveil/internal/scan"
	"github.com/MrV3nomous/buildveil/internal/secret"
)

type ServiceDefinition struct {
	Name               string
	Context            string
	Dockerfile         string
	DockerfileInline   string
	AdditionalContexts map[string]string
	buildArguments     []string
}

type ContextResult struct {
	Name   string      `json:"name"`
	Path   string      `json:"path"`
	Result scan.Result `json:"result"`
}

type ServiceResult struct {
	Name               string          `json:"name"`
	Context            string          `json:"context"`
	Dockerfile         string          `json:"dockerfile"`
	Result             scan.Result     `json:"result"`
	AdditionalContexts []ContextResult `json:"additional_contexts"`
	Warnings           []string        `json:"warnings"`
}

type Report struct {
	SchemaVersion string          `json:"schema_version"`
	ProjectDir    string          `json:"project_dir"`
	ComposeFiles  []string        `json:"compose_files"`
	Services      []ServiceResult `json:"services"`
	Warnings      []string        `json:"warnings"`
	Combined      scan.Result     `json:"combined_result"`
}

type composeProject struct {
	Services map[string]json.RawMessage `json:"services"`
}

type serviceConfig struct {
	Build json.RawMessage `json:"build"`
}

type buildConfig struct {
	Context            string          `json:"context"`
	Dockerfile         string          `json:"dockerfile"`
	DockerfileInline   string          `json:"dockerfile_inline"`
	AdditionalContexts json.RawMessage `json:"additional_contexts"`
	Args               json.RawMessage `json:"args"`
}

type configRunner func(context.Context, string, []string) ([]byte, error)

type resolver func(string, []string) ([]ServiceDefinition, []string, error)

func Resolve(projectDir string, composeFiles []string) ([]ServiceDefinition, []string, error) {
	return resolve(projectDir, composeFiles, runDockerCompose)
}

func resolve(projectDir string, composeFiles []string, run configRunner) ([]ServiceDefinition, []string, error) {
	if len(composeFiles) == 0 {
		return nil, nil, fmt.Errorf("at least one Compose file is required")
	}
	absoluteProject, err := filepath.Abs(projectDir)
	if err != nil {
		return nil, nil, err
	}
	args := []string{"compose"}
	for _, file := range composeFiles {
		resolved := file
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(absoluteProject, resolved)
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil {
			return nil, nil, err
		}
		args = append(args, "-f", resolved)
	}
	args = append(args, "config", "--format", "json")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := run(ctx, absoluteProject, args)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("docker compose config timed out: %w", ctx.Err())
		}
		return nil, nil, fmt.Errorf("docker compose config failed; tool output was omitted to avoid exposing interpolated configuration values: %w", err)
	}
	var project composeProject
	if err := json.Unmarshal(output, &project); err != nil {
		return nil, nil, fmt.Errorf("docker compose returned invalid JSON: %w", err)
	}
	if project.Services == nil {
		return nil, nil, errors.New("docker compose config did not contain a services object")
	}
	services := make([]ServiceDefinition, 0)
	warnings := make([]string, 0)
	names := make([]string, 0, len(project.Services))
	for name := range project.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var config serviceConfig
		if err := json.Unmarshal(project.Services[name], &config); err != nil {
			return nil, warnings, fmt.Errorf("service %s has an unreadable Compose configuration: %w", name, err)
		}
		if len(config.Build) == 0 || string(config.Build) == "null" {
			continue
		}
		definition := ServiceDefinition{Name: name, Dockerfile: "Dockerfile", AdditionalContexts: map[string]string{}}
		var contextValue string
		if err := json.Unmarshal(config.Build, &contextValue); err == nil {
			definition.Context = contextValue
		} else {
			var build buildConfig
			if err := json.Unmarshal(config.Build, &build); err != nil {
				return nil, warnings, fmt.Errorf("service %s build configuration could not be parsed: %w", name, err)
			}
			definition.Context = build.Context
			if build.Dockerfile != "" {
				definition.Dockerfile = build.Dockerfile
			}
			definition.DockerfileInline = build.DockerfileInline
			if len(build.Args) > 0 && string(build.Args) != "null" {
				definition.buildArguments, err = parseBuildArguments(build.Args)
				if err != nil {
					return nil, warnings, fmt.Errorf("service %s build args could not be parsed: %w", name, err)
				}
			}
			if len(build.AdditionalContexts) > 0 {
				if err := parseAdditionalContexts(build.AdditionalContexts, definition.AdditionalContexts); err != nil {
					return nil, warnings, fmt.Errorf("service %s additional contexts could not be parsed: %w", name, err)
				}
			}
		}
		if definition.Context == "" {
			definition.Context = "."
		}
		definition.Context = resolveLocalPath(absoluteProject, definition.Context)
		services = append(services, definition)
	}
	return services, warnings, nil
}

func runDockerCompose(ctx context.Context, directory string, args []string) ([]byte, error) {
	command := exec.CommandContext(ctx, "docker", args...)
	command.Dir = directory
	var stdout limitedBuffer
	var stderr limitedBuffer
	stdout.limit = 16 << 20
	stderr.limit = 1 << 20
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}

func Run(projectDir string, composeFiles []string, options scan.Options) (Report, error) {
	return runProject(projectDir, composeFiles, options, Resolve)
}

func runProject(projectDir string, composeFiles []string, options scan.Options, resolveServices resolver) (Report, error) {
	definitions, warnings, err := resolveServices(projectDir, composeFiles)
	if err != nil {
		return Report{}, err
	}
	absoluteProject, err := filepath.Abs(projectDir)
	if err != nil {
		return Report{}, err
	}
	report := Report{SchemaVersion: "1.0", ProjectDir: absoluteProject, ComposeFiles: make([]string, len(composeFiles)), Services: make([]ServiceResult, 0), Warnings: warnings}
	for index, file := range composeFiles {
		resolved := file
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(absoluteProject, resolved)
		}
		report.ComposeFiles[index], err = filepath.Abs(resolved)
		if err != nil {
			return Report{}, err
		}
	}
	for _, definition := range definitions {
		service := ServiceResult{Name: definition.Name, Context: definition.Context, Dockerfile: definition.Dockerfile, AdditionalContexts: make([]ContextResult, 0), Warnings: make([]string, 0)}
		buildArgumentFindings := make([]scan.Finding, 0)
		for _, argument := range definition.buildArguments {
			for _, match := range secret.Detect(argument) {
				parts := strings.SplitN(argument, "=", 2)
				key := parts[0]
				buildArgumentFindings = append(buildArgumentFindings, composeFinding("<compose build args>/"+key, 0, match.Rule, match.Severity, "Potential secret in Compose build argument; value is redacted."))
			}
			parts := strings.SplitN(argument, "=", 2)
			if len(parts) >= 1 && regexpSecretKey(parts[0]) {
				buildArgumentFindings = append(buildArgumentFindings, composeFinding("<compose build args>/"+parts[0], 0, "compose-build-arg-secret", "high", "Secret-like Compose build argument name detected; value is redacted."))
			}
		}
		if definition.Context == "" {
			service.Warnings = append(service.Warnings, "Remote or non-local build contexts are not downloaded or scanned.")
			service.Result = scan.Result{Dockerfile: definition.Dockerfile, Findings: []scan.Finding{}, Summary: scan.Summary{Incomplete: true}}
			service.Result.Findings = append(service.Result.Findings, composeFinding(definition.Name, 0, "compose-context-unscanned", "high", "Build context is remote or non-local and was not scanned; security status is incomplete."))
		} else {
			serviceOptions := options
			serviceOptions.Root = definition.Context
			serviceOptions.Dockerfile = definition.Dockerfile
			if definition.DockerfileInline != "" {
				serviceOptions.Dockerfile = ""
				serviceOptions.ContextOnly = true
			}
			service.Result, err = scan.Run(serviceOptions)
			if err != nil {
				service.Warnings = append(service.Warnings, "Primary context scan failed; this service was not security-scanned.")
				service.Result = scan.Result{Root: definition.Context, Dockerfile: definition.Dockerfile, Findings: []scan.Finding{}, Summary: scan.Summary{Incomplete: true}}
				service.Result.Findings = append(service.Result.Findings, composeFinding(definition.Name, 0, "compose-context-scan-failed", "high", "Primary build context could not be scanned; security status is incomplete."))
			} else if definition.DockerfileInline != "" {
				if err := analyzeInlineDockerfile(&service.Result, definition.DockerfileInline); err != nil {
					service.Warnings = append(service.Warnings, "Inline Dockerfile analysis failed; this service scan is incomplete.")
					service.Result.Summary.Incomplete = true
					service.Result.Findings = append(service.Result.Findings, composeFinding(definition.Name, 0, "compose-inline-dockerfile-failed", "high", "Inline Dockerfile could not be analyzed; security status is incomplete."))
				}
			}
		}
		contextNames := make([]string, 0, len(definition.AdditionalContexts))
		for name := range definition.AdditionalContexts {
			contextNames = append(contextNames, name)
		}
		sort.Strings(contextNames)
		for _, name := range contextNames {
			path := resolveLocalPath(absoluteProject, definition.AdditionalContexts[name])
			if path == "" {
				service.Warnings = append(service.Warnings, fmt.Sprintf("Additional context %s is remote or service-based and was not locally scanned.", name))
				service.Result.Summary.Incomplete = true
				service.Result.Findings = append(service.Result.Findings, composeFinding("additional/"+name, 0, "compose-additional-context-unscanned", "high", "Additional build context is remote or service-based and was not scanned."))
				continue
			}
			info, statErr := os.Lstat(path)
			if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				service.Warnings = append(service.Warnings, fmt.Sprintf("Additional context %s is not an accessible, non-symlink local directory.", name))
				service.Result.Summary.Incomplete = true
				service.Result.Findings = append(service.Result.Findings, composeFinding("additional/"+name, 0, "compose-additional-context-scan-failed", "high", "Additional build context is not an accessible, safe local directory."))
				continue
			}
			contextOptions := options
			contextOptions.Root = path
			contextOptions.Dockerfile = ""
			contextOptions.ContextOnly = true
			contextResult, scanErr := scan.Run(contextOptions)
			if scanErr != nil {
				service.Warnings = append(service.Warnings, fmt.Sprintf("Additional context %s scan failed.", name))
				service.Result.Summary.Incomplete = true
				service.Result.Findings = append(service.Result.Findings, composeFinding("additional/"+name, 0, "compose-additional-context-scan-failed", "high", "Additional build context could not be scanned; security status is incomplete."))
				continue
			}
			service.AdditionalContexts = append(service.AdditionalContexts, ContextResult{Name: name, Path: path, Result: contextResult})
		}
		service.Result.Findings = append(service.Result.Findings, buildArgumentFindings...)
		report.Services = append(report.Services, service)
	}
	report.Combined = Combine(report)
	return report, nil
}

func analyzeInlineDockerfile(result *scan.Result, content string) error {
	instructions, err := dockerfile.ParseContent(content)
	if err != nil {
		return err
	}
	included := make(map[string]bool)
	excluded := make(map[string]bool)
	for _, file := range result.Files {
		path := strings.TrimSuffix(file.Path, "/")
		if file.Included {
			included[path] = true
		} else {
			excluded[path] = true
		}
	}
	for lineNumber, line := range strings.Split(content, "\n") {
		for _, match := range secret.Detect(line) {
			result.Findings = append(result.Findings, composeFinding("<inline Dockerfile>", lineNumber+1, match.Rule, match.Severity, "Potential secret value in inline Dockerfile; matched content is redacted."))
		}
	}
	metadataPaths := map[string]bool{
		".dockerignore": true,
	}

	if result.IgnoreFile != "" {
		metadataPaths[result.IgnoreFile] = true
	}

	for _, check := range dockerfile.CheckSourcesWithMetadata(instructions, included, excluded, metadataPaths) {
		result.CopyChecks = append(result.CopyChecks, scan.CopyCheck{Line: check.Line, Instruction: check.Instruction, Source: check.Source, Status: check.Status, Reason: check.Reason})
		switch check.Status {
		case "EXCLUDED", "MISSING", "METADATA":
			result.Findings = append(result.Findings, composeFinding("<inline Dockerfile>", check.Line, "dockerfile-source-"+strings.ToLower(check.Status), "high", check.Reason))
		case "UNCHECKED":
			result.Findings = append(result.Findings, composeFinding("<inline Dockerfile>", check.Line, "dockerfile-source-unchecked", "medium", check.Reason))
		}

	}
	diagnostics := dockerfile.AnalyzeInstructions(instructions)
	result.Diagnostics = append(result.Diagnostics, diagnostics...)
	for _, diagnostic := range diagnostics {
		result.Findings = append(result.Findings, composeFinding("<inline Dockerfile>", diagnostic.Line, diagnostic.Rule, diagnostic.Severity, diagnostic.Message))
	}
	return nil
}

func composeFinding(path string, line int, rule string, severity string, message string) scan.Finding {
	return scan.Finding{Path: path, Line: line, Rule: rule, Severity: severity, Message: message, Fingerprint: fingerprint(path, line, rule)}
}

func fingerprint(path string, line int, rule string) string {
	value := fmt.Sprintf("%s\x00%d\x00%s", path, line, rule)
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func parseAdditionalContexts(raw json.RawMessage, output map[string]string) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err == nil && values != nil {
		for name, value := range values {
			if !validContextName(name) || strings.TrimSpace(value) == "" {
				return fmt.Errorf("additional context contains an empty or invalid name/value")
			}
			output[name] = value
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return fmt.Errorf("additional contexts must be a mapping or name=value array")
	}
	for _, value := range list {
		parts := strings.SplitN(value, "=", 2)
		if len(parts) != 2 || !validContextName(parts[0]) || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("additional context entries must use a valid name=value form")
		}
		if _, exists := output[parts[0]]; exists {
			return fmt.Errorf("additional context name %q is duplicated", parts[0])
		}
		output[parts[0]] = parts[1]
	}
	return nil
}

func validContextName(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\\/\r\n\x00") || value == "." || value == ".." {
		return false
	}
	for _, character := range value {
		if character <= 32 || character == 127 {
			return false
		}
	}
	return true
}

func parseBuildArguments(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var mapping map[string]json.RawMessage
	if err := json.Unmarshal(raw, &mapping); err == nil && mapping != nil {
		keys := make([]string, 0, len(mapping))
		for key := range mapping {
			if strings.TrimSpace(key) != key || key == "" || strings.ContainsAny(key, "=\r\n\x00") {
				return nil, fmt.Errorf("build argument contains an invalid name")
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		arguments := make([]string, 0, len(keys))
		for _, key := range keys {
			value := mapping[key]
			var text string
			if err := json.Unmarshal(value, &text); err == nil {
				arguments = append(arguments, key+"="+text)
				continue
			}
			if string(value) == "null" {
				arguments = append(arguments, key)
				continue
			}
			var scalar json.Number
			if err := json.Unmarshal(value, &scalar); err == nil {
				arguments = append(arguments, key+"="+scalar.String())
				continue
			}
			var boolean bool
			if err := json.Unmarshal(value, &boolean); err == nil {
				arguments = append(arguments, key+"="+strconv.FormatBool(boolean))
				continue
			}
			return nil, fmt.Errorf("build argument %q must be a string, number, boolean or null", key)
		}
		return arguments, nil
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err == nil && values != nil {
		for _, value := range values {
			if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") {
				return nil, fmt.Errorf("build argument list contains an empty or invalid entry")
			}
		}
		return values, nil
	}
	return nil, fmt.Errorf("build args must be a mapping or string array")
}

func regexpSecretKey(value string) bool {
	value = strings.ToLower(value)
	for _, token := range []string{"password", "passwd", "secret", "token", "api_key", "api-key", "access_key", "access-key"} {
		if strings.Contains(value, token) {
			return true
		}
	}
	return false
}

func resolveLocalPath(projectDir string, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "service:") || strings.HasPrefix(value, "git@") || strings.Contains(value, "://") {
		return ""
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(projectDir, value)
	}
	resolved, err := filepath.Abs(value)
	if err != nil {
		return ""
	}
	return resolved
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(value []byte) (int, error) {
	if len(value)+b.Len() > b.limit {
		return 0, fmt.Errorf("command output exceeded %d bytes", b.limit)
	}
	return b.Buffer.Write(value)
}

// SyncSuppressions copies suppression state from the combined, prefixed report
// back to each service and additional-context result. This keeps JSON output
// consistent with the combined report after a baseline has been applied.
func SyncSuppressions(input *Report, combined scan.Result) {
	suppressed := make(map[string]bool)
	for _, finding := range combined.Findings {
		if finding.Suppressed {
			suppressed[finding.Fingerprint] = true
		}
	}
	for serviceIndex := range input.Services {
		service := &input.Services[serviceIndex]
		syncResultSuppressions(&service.Result, service.Name, suppressed)
		for contextIndex := range service.AdditionalContexts {
			additional := &service.AdditionalContexts[contextIndex]
			syncResultSuppressions(&additional.Result, service.Name+"/additional/"+additional.Name, suppressed)
		}
	}
}

func syncResultSuppressions(result *scan.Result, prefix string, suppressed map[string]bool) {
	for index := range result.Findings {
		finding := &result.Findings[index]
		combinedFingerprint := fingerprint(prefix+"/"+finding.Path, finding.Line, finding.Rule)
		finding.Suppressed = finding.Suppressed || suppressed[combinedFingerprint]
	}
}

func Combine(input Report) scan.Result {
	combined := scan.Result{SchemaVersion: "1.0", Root: input.ProjectDir, Dockerfile: "multiple", IgnoreFile: "multiple", Files: make([]scan.FileEntry, 0), CopyChecks: make([]scan.CopyCheck, 0), Findings: make([]scan.Finding, 0), Diagnostics: make([]dockerfile.Diagnostic, 0)}
	for _, service := range input.Services {
		appendResult(&combined, service.Name, service.Result)
		for _, additional := range service.AdditionalContexts {
			appendResult(&combined, service.Name+"/additional/"+additional.Name, additional.Result)
		}
		for _, warning := range service.Warnings {
			combined.Findings = append(combined.Findings, composeFinding(service.Name, 0, "compose-service-warning", "warning", warning))
		}
	}
	for _, warning := range input.Warnings {
		combined.Findings = append(combined.Findings, composeFinding(input.ProjectDir, 0, "compose-warning", "warning", warning))
	}
	combined.Summary.LargestFiles = sortLargest(combined.Summary.LargestFiles, 10)
	combined.Summary.LargestDirectories = sortLargest(combined.Summary.LargestDirectories, 10)
	return combined
}

func appendResult(target *scan.Result, prefix string, source scan.Result) {
	target.Summary.IncludedFiles += source.Summary.IncludedFiles
	target.Summary.ExcludedFiles += source.Summary.ExcludedFiles
	target.Summary.IncludedBytes += source.Summary.IncludedBytes
	target.Summary.ExcludedBytes += source.Summary.ExcludedBytes
	target.Summary.FilesInspected += source.Summary.FilesInspected
	target.Summary.FilesSkipped += source.Summary.FilesSkipped
	target.Summary.DirectoriesPruned += source.Summary.DirectoriesPruned
	target.Summary.ContextLimitExceeded = target.Summary.ContextLimitExceeded || source.Summary.ContextLimitExceeded
	target.Summary.Incomplete = target.Summary.Incomplete || source.Summary.Incomplete
	for _, file := range source.Files {
		file.Path = prefix + "/" + file.Path
		target.Files = append(target.Files, file)
	}
	for _, finding := range source.Findings {
		finding.Path = prefix + "/" + finding.Path
		finding.Fingerprint = fingerprint(finding.Path, finding.Line, finding.Rule)
		target.Findings = append(target.Findings, finding)
	}
	for _, check := range source.CopyChecks {
		check.Source = prefix + "/" + check.Source
		target.CopyChecks = append(target.CopyChecks, check)
	}
	target.Diagnostics = append(target.Diagnostics, source.Diagnostics...)
	for _, file := range source.Summary.LargestFiles {
		file.Path = prefix + "/" + file.Path
		target.Summary.LargestFiles = append(target.Summary.LargestFiles, file)
	}
	for _, directory := range source.Summary.LargestDirectories {
		directory.Path = prefix + "/" + directory.Path
		target.Summary.LargestDirectories = append(target.Summary.LargestDirectories, directory)
	}
}

func sortLargest(entries []scan.LargestEntry, limit int) []scan.LargestEntry {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Bytes == entries[j].Bytes {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Bytes > entries[j].Bytes
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}
