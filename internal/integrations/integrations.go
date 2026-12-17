package integrations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/MrV3nomous/buildveil/internal/safeio"
	"github.com/MrV3nomous/buildveil/internal/scan"
	"github.com/MrV3nomous/buildveil/internal/secret"
)

type Tool struct {
	Name         string   `json:"name"`
	Command      string   `json:"command"`
	Capabilities []string `json:"capabilities"`
}

type ToolStatus struct {
	Tool
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
}

type Finding struct {
	Tool     string `json:"tool"`
	Target   string `json:"target,omitempty"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

type ToolRun struct {
	Tool       string    `json:"tool"`
	Available  bool      `json:"available"`
	ExitCode   int       `json:"exit_code"`
	DurationMS int64     `json:"duration_ms"`
	Findings   []Finding `json:"findings"`
	Summary    string    `json:"summary,omitempty"`
	Error      string    `json:"error,omitempty"`
}

type ImageReport struct {
	SchemaVersion string       `json:"schema_version"`
	Image         string       `json:"image"`
	RiskScore     int          `json:"risk_score"`
	RiskLevel     string       `json:"risk_level"`
	RiskFactors   []RiskFactor `json:"risk_factors"`
	Tools         []ToolRun    `json:"tools"`
	Findings      []Finding    `json:"findings"`
}

type RiskFactor struct {
	Code     string `json:"code"`
	Score    int    `json:"score"`
	Evidence string `json:"evidence"`
}

type catalogEntry struct {
	Tool
	Timeout time.Duration
	Args    func(string) []string
	Parse   func(string, string) ([]Finding, string, error)
}

var catalog = []catalogEntry{
	{Tool: Tool{Name: "trivy", Command: "trivy", Capabilities: []string{"image vulnerabilities", "image secrets", "image misconfiguration", "licence analysis", "SBOM generation", "filesystem scanning"}}, Timeout: 5 * time.Minute, Args: func(target string) []string {
		return []string{"image", "--scanners", "vuln,secret,misconfig,license", "--format", "json", target}
	}, Parse: parseTrivy},
	{Tool: Tool{Name: "dockle", Command: "dockle", Capabilities: []string{"CIS Docker Benchmark checks", "image security best practices", "image configuration hygiene"}}, Timeout: 3 * time.Minute, Args: func(target string) []string { return []string{"--format", "json", target} }, Parse: parseDockle},
	{Tool: Tool{Name: "docker-scout", Command: "docker", Capabilities: []string{"image CVEs", "package and layer attribution", "multi-stage analysis", "SBOM generation", "VEX and policy workflows"}}, Timeout: 5 * time.Minute, Args: func(target string) []string {
		return []string{"scout", "cves", "--format", "sarif", "--locations", "--multi-stage", target}
	}, Parse: parseSARIF},
	{Tool: Tool{Name: "dive", Command: "dive", Capabilities: []string{"image layer inspection", "image size efficiency", "wasted image space"}}, Timeout: 5 * time.Minute, Args: func(target string) []string { return []string{"--ci", target} }, Parse: parseDive},
}

func Discover() []ToolStatus {
	statuses := make([]ToolStatus, 0, len(catalog)+5)
	for _, entry := range catalog {
		path, err := exec.LookPath(entry.Command)
		installed := err == nil
		if installed && entry.Name == "docker-scout" {
			installed = dockerSubcommandAvailable("scout", "version")
		}
		status := ToolStatus{Tool: entry.Tool, Installed: installed}
		if installed {
			status.Path = path
		}
		statuses = append(statuses, status)
	}
	for _, entry := range []Tool{
		{Name: "docker-buildx", Command: "docker", Capabilities: []string{"Docker-native build checks", "Dockerfile validation without executing a build"}},
		{Name: "hadolint", Command: "hadolint", Capabilities: []string{"Dockerfile linting", "ShellCheck analysis of RUN commands"}},
		{Name: "syft", Command: "syft", Capabilities: []string{"CycloneDX SBOM", "SPDX SBOM", "package inventory"}},
		{Name: "docksec", Command: "docksec", Capabilities: []string{"EPSS vulnerability prioritization", "exploit-chain correlation", "multi-LLM remediation", "HTML, PDF, JSON, CSV, SARIF and CycloneDX reporting", "baseline and waiver workflows"}},
		{Name: "dockerdna", Command: "dockerdna", Capabilities: []string{"CIS Docker Benchmark mapping", "regex and entropy secret detection", "Docker Compose auditing", "layer attribution", "CycloneDX SBOM", "supply-chain risk scoring"}},
		{Name: "docker-doctor", Command: "docker-doctor", Capabilities: []string{"Dockerfile and Compose best-practice checks", "security and performance rules", "health scoring", "remediation guidance"}},
	} {
		installed := false
		if entry.Name == "docker-buildx" {
			installed = dockerSubcommandAvailable("buildx", "version")
		} else {
			_, err := exec.LookPath(entry.Command)
			installed = err == nil
		}
		path, pathErr := exec.LookPath(entry.Command)
		status := ToolStatus{Tool: entry, Installed: installed}
		if installed && pathErr == nil {
			status.Path = path
		}
		statuses = append(statuses, status)
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
	return statuses
}

func RunTool(name string, arguments []string) (int, error) {
	commands := map[string]struct {
		command string
		prefix  []string
	}{
		"docksec":       {command: "docksec"},
		"dockerdna":     {command: "dockerdna"},
		"docker-doctor": {command: "docker-doctor"},
		"trivy":         {command: "trivy"},
		"dockle":        {command: "dockle"},
		"hadolint":      {command: "hadolint"},
		"dive":          {command: "dive"},
		"syft":          {command: "syft"},
		"docker":        {command: "docker"},
		"docker-scout":  {command: "docker", prefix: []string{"scout"}},
		"docker-buildx": {command: "docker", prefix: []string{"buildx"}},
	}
	entry, exists := commands[name]
	if !exists {
		return 2, fmt.Errorf("unsupported external tool %q; use buildveil tools to list supported integrations", name)
	}
	if len(arguments) == 0 {
		return 2, fmt.Errorf("arguments are required; run the upstream %s help command", name)
	}
	path, err := exec.LookPath(entry.command)
	if err != nil {
		return 2, fmt.Errorf("%s is not installed", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, path, append(entry.prefix, arguments...)...)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	err = command.Run()
	if ctx.Err() != nil {
		return 2, fmt.Errorf("%s exceeded the 30-minute execution limit", name)
	}
	if err == nil {
		return 0, nil
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		return exitError.ExitCode(), nil
	}
	return 2, fmt.Errorf("%s could not be executed", name)
}

func validateImageReference(image string) error {
	if image == "" || image != strings.TrimSpace(image) || strings.HasPrefix(image, "-") {
		return errors.New("a valid image reference is required")
	}
	for _, character := range image {
		if character <= 32 || character == 127 || strings.ContainsRune("\\\"'`,;|", character) {
			return errors.New("image reference contains unsupported characters")
		}
	}
	if strings.Contains(image, "@@") {
		return errors.New("image reference contains an invalid digest separator")
	}
	return nil
}

func ScanImage(image string, requested []string) (ImageReport, error) {
	if err := validateImageReference(image); err != nil {
		return ImageReport{}, err
	}
	selected := make([]catalogEntry, 0)
	if len(requested) == 0 {
		for _, entry := range catalog {
			if toolAvailable(entry.Name, entry.Command) {
				selected = append(selected, entry)
			}
		}
	} else {
		seen := make(map[string]bool, len(requested))
		for _, name := range requested {
			if seen[name] {
				return ImageReport{}, fmt.Errorf("scanner %q was requested more than once", name)
			}
			seen[name] = true
			found := false
			for _, entry := range catalog {
				if entry.Name == name {
					if !toolAvailable(entry.Name, entry.Command) {
						return ImageReport{}, fmt.Errorf("requested scanner %q is not installed or not available", name)
					}
					selected = append(selected, entry)
					found = true
					break
				}
			}
			if !found {
				return ImageReport{}, fmt.Errorf("unknown image scanner %q", name)
			}
		}
	}
	if len(selected) == 0 {
		return ImageReport{}, fmt.Errorf("no supported image scanners are installed; install Trivy, Dockle, Docker Scout or dive")
	}
	report := ImageReport{SchemaVersion: "1.0", Image: image, Tools: make([]ToolRun, 0, len(selected)), Findings: make([]Finding, 0)}
	for _, entry := range selected {
		run := run(entry, image)
		report.Tools = append(report.Tools, run)
		report.Findings = append(report.Findings, run.Findings...)
	}
	report.RiskScore, report.RiskLevel, report.RiskFactors = assessImageRisk(image, report.Findings)
	return report, nil
}

func ScanContext(root string, files []scan.FileEntry, maxFileBytes int64) (ToolRun, error) {
	trivyPath, err := exec.LookPath("trivy")
	if err != nil {
		return ToolRun{}, errors.New("Trivy is not installed")
	}
	if maxFileBytes < 1 {
		return ToolRun{}, errors.New("context scan file limit must be greater than zero")
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return ToolRun{}, err
	}
	absoluteRoot, err = safeio.ResolveDirectoryPath(absoluteRoot)
	if err != nil {
		return ToolRun{}, fmt.Errorf("Trivy context root must be a real directory and not itself a symlink: %w", err)
	}
	contextFS, err := safeio.OpenDirectoryRoot(absoluteRoot)
	if err != nil {
		return ToolRun{}, fmt.Errorf("Trivy context root could not be safely anchored: %w", err)
	}
	defer contextFS.Close()
	const maxStagedBytes int64 = 256 << 20
	const maxStagedFiles = 100000
	staging, err := os.MkdirTemp("", "buildveil-trivy-context-")
	if err != nil {
		return ToolRun{}, err
	}
	defer os.RemoveAll(staging)
	stagedFiles := 0
	var stagedBytes int64
	for _, entry := range files {
		if !entry.Included || entry.Type != "file" {
			continue
		}
		if entry.Size > maxFileBytes {
			return ToolRun{}, fmt.Errorf("context file %s exceeds the Trivy staging file-size limit", entry.Path)
		}
		if stagedFiles >= maxStagedFiles || entry.Size < 0 || stagedBytes > maxStagedBytes-entry.Size {
			return ToolRun{}, errors.New("context exceeds the Trivy staging resource budget (256 MiB or 100,000 files)")
		}
		relative := filepath.Clean(filepath.FromSlash(entry.Path))
		if !filepath.IsLocal(relative) || relative == "." {
			return ToolRun{}, fmt.Errorf("unsafe context inventory path %q", entry.Path)
		}
		relative = filepath.ToSlash(relative)
		info, infoErr := safeio.LstatBeneathNoSymlinkParents(contextFS, relative)
		if infoErr != nil {
			return ToolRun{}, fmt.Errorf("context changed or became unsafe before Trivy staging: %s", entry.Path)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ToolRun{}, fmt.Errorf("context entry is no longer a regular non-symlink file: %s", entry.Path)
		}
		if info.Size() != entry.Size {
			return ToolRun{}, fmt.Errorf("context file changed size during scan: %s", entry.Path)
		}
		expected := entry.SourceInfo
		if expected != nil && !safeio.SameSnapshot(expected, info) {
			return ToolRun{}, fmt.Errorf("context file changed after Buildveil inventory: %s", entry.Path)
		}
		if expected == nil {
			expected = info
		}
		destination := filepath.Join(staging, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return ToolRun{}, err
		}
		data, readErr := safeio.ReadRegularFileAt(contextFS, relative, expected, maxFileBytes)
		if readErr != nil {
			return ToolRun{}, fmt.Errorf("context file changed or became unsafe before Trivy staging: %s", entry.Path)
		}
		if int64(len(data)) != entry.Size {
			return ToolRun{}, fmt.Errorf("context file changed size during scan: %s", entry.Path)
		}
		if err := os.WriteFile(destination, data, 0600); err != nil {
			return ToolRun{}, err
		}
		stagedBytes += int64(len(data))
		stagedFiles++
	}
	if stagedFiles == 0 {
		return ToolRun{Tool: "trivy-fs", Available: true, Findings: []Finding{}, Summary: "No included regular files were eligible for Trivy filesystem scanning."}, nil
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, trivyPath, "fs", "--scanners", "vuln,secret,misconfig,license", "--format", "json", staging)
	var stdout limitedBuffer
	var stderr limitedBuffer
	stdout.limit = 64 << 20
	stderr.limit = 2 << 20
	command.Stdout = &stdout
	command.Stderr = &stderr
	run := ToolRun{Tool: "trivy-fs", Available: true, Findings: []Finding{}}
	err = command.Run()
	run.DurationMS = time.Since(started).Milliseconds()
	if ctx.Err() != nil {
		run.Error = "Trivy filesystem scan timed out."
		return run, nil
	}
	if stdout.overflow {
		run.Error = "Trivy filesystem output exceeded the configured 64 MiB limit."
		return run, nil
	}
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			run.ExitCode = exitError.ExitCode()
		} else {
			run.Error = "Trivy filesystem scan could not be executed."
			return run, nil
		}
	}
	findings, summary, parseErr := parseTrivy(stdout.String(), staging)
	if parseErr != nil {
		run.Error = "Trivy filesystem scan returned unrecognized JSON output."
		return run, nil
	}
	for index := range findings {
		findings[index].Tool = "trivy-fs"
		findings[index].Target = normalizeStagedTarget(staging, findings[index].Target)
	}
	run.Findings = findings
	run.Summary = summary
	if run.ExitCode != 0 && len(findings) == 0 {
		run.Error = fmt.Sprintf("Trivy filesystem scan exited with status %d without structured findings.", run.ExitCode)
	}
	return run, nil
}

func normalizeStagedTarget(staging string, target string) string {
	if target == "" || target == "." {
		return target
	}
	clean := filepath.Clean(target)
	if filepath.IsAbs(clean) {
		if relative, err := filepath.Rel(staging, clean); err == nil && filepath.IsLocal(relative) {
			return filepath.ToSlash(relative)
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(strings.TrimPrefix(clean, "./"), staging+string(filepath.Separator)))
}

func LintDockerfile(file string) (ToolRun, error) {
	if _, err := exec.LookPath("hadolint"); err != nil {
		return ToolRun{}, errors.New("hadolint is not installed")
	}
	data, err := safeio.ReadRegularFile(file, 4<<20)
	if err != nil {
		return ToolRun{}, fmt.Errorf("Dockerfile is not a safe regular file: %w", err)
	}
	staging, err := os.MkdirTemp("", "buildveil-hadolint-")
	if err != nil {
		return ToolRun{}, err
	}
	defer os.RemoveAll(staging)
	stagedFile := filepath.Join(staging, "Dockerfile")
	if err := os.WriteFile(stagedFile, data, 0600); err != nil {
		return ToolRun{}, err
	}
	entry := catalogEntry{Tool: Tool{Name: "hadolint", Command: "hadolint"}, Timeout: 2 * time.Minute, Args: func(target string) []string { return []string{"--format", "json", target} }, Parse: parseHadolint}
	run := run(entry, stagedFile)
	for index := range run.Findings {
		run.Findings[index].Target = filepath.ToSlash(file)
	}
	return run, nil
}

func GenerateSBOM(image string, tool string, format string, output string) error {
	if err := validateImageReference(image); err != nil {
		return err
	}
	if output == "" {
		return fmt.Errorf("an output path is required")
	}
	if format != "cyclonedx-json" && format != "spdx-json" {
		return fmt.Errorf("format must be cyclonedx-json or spdx-json")
	}
	absoluteOutput, err := filepath.Abs(output)
	if err != nil {
		return err
	}
	staging, err := os.MkdirTemp("", ".buildveil-sbom-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	stagedOutput := filepath.Join(staging, "sbom.json")

	var command string
	var args []string
	switch tool {
	case "syft":
		command = "syft"
		args = []string{image, "-o", format}
	case "trivy":
		command = "trivy"
		trivyFormat := "cyclonedx"
		if format == "spdx-json" {
			trivyFormat = "spdx-json"
		}
		args = []string{"image", "--format", trivyFormat, "--output", stagedOutput, image}
	case "docker-scout":
		command = "docker"
		scoutFormat := "cyclonedx"
		if format == "spdx-json" {
			scoutFormat = "spdx"
		}
		args = []string{"scout", "sbom", image, "--format", scoutFormat, "--output", stagedOutput}
	default:
		return fmt.Errorf("SBOM tool must be syft, trivy or docker-scout")
	}
	if command == "docker" && !dockerSubcommandAvailable("scout", "version") {
		return errors.New("Docker Scout CLI is not installed or available")
	}
	if _, err := exec.LookPath(command); err != nil {
		return fmt.Errorf("%s is not installed", command)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	var stdout limitedBuffer
	var stderr limitedBuffer
	stdout.limit = 128 << 20
	stderr.limit = 1 << 20
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("SBOM generation timed out: %w", ctx.Err())
		}
		return fmt.Errorf("%s SBOM generation failed; sensitive command output was not copied into the error", command)
	}

	var data []byte
	if tool == "syft" {
		data = stdout.Bytes()
	} else {
		data, err = safeio.ReadRegularFile(stagedOutput, 128<<20)
		if err != nil {
			return fmt.Errorf("SBOM output was not created as a safe regular file: %w", err)
		}
	}
	if err := validateSBOM(data, format); err != nil {
		return err
	}
	if err := safeio.WritePrivateFile(absoluteOutput, data); err != nil {
		return err
	}
	return nil
}

func validateSBOM(data []byte, format string) error {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("SBOM output is not valid JSON: %w", err)
	}
	if format == "cyclonedx-json" {
		var bomFormat, specVersion string
		if err := json.Unmarshal(value["bomFormat"], &bomFormat); err != nil || !strings.EqualFold(bomFormat, "CycloneDX") {
			return errors.New("SBOM output does not identify itself as a CycloneDX document")
		}
		if err := json.Unmarshal(value["specVersion"], &specVersion); err != nil || strings.TrimSpace(specVersion) == "" {
			return errors.New("CycloneDX output is missing a specification version")
		}
		return nil
	}
	var spdxVersion, spdxID string
	if err := json.Unmarshal(value["spdxVersion"], &spdxVersion); err != nil || !strings.HasPrefix(spdxVersion, "SPDX-") {
		return errors.New("SBOM output does not identify itself as an SPDX document")
	}
	if err := json.Unmarshal(value["SPDXID"], &spdxID); err != nil || strings.TrimSpace(spdxID) == "" {
		return errors.New("SPDX output is missing its document SPDXID")
	}
	return nil
}

func run(entry catalogEntry, target string) ToolRun {
	started := time.Now()
	path, err := exec.LookPath(entry.Command)
	if err != nil {
		return ToolRun{Tool: entry.Name, Available: false, Error: "Executable not found."}
	}
	ctx, cancel := context.WithTimeout(context.Background(), entry.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, entry.Args(target)...)
	var stdout limitedBuffer
	var stderr limitedBuffer
	stdout.limit = 64 << 20
	stderr.limit = 2 << 20
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	run := ToolRun{Tool: entry.Name, Available: true, Findings: []Finding{}}
	err = cmd.Run()
	run.DurationMS = time.Since(started).Milliseconds()
	if ctx.Err() != nil {
		run.Error = "Scanner timed out."
		return run
	}
	if stdout.overflow {
		run.Error = "Scanner output exceeded the configured 64 MiB limit."
		return run
	}
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			run.ExitCode = exitError.ExitCode()
		} else {
			run.Error = "Scanner could not be executed."
			return run
		}
	}
	findings, summary, parseErr := entry.Parse(stdout.String(), target)
	if parseErr != nil {
		run.Error = "Scanner completed but its output could not be validated or parsed."
		return run
	}
	run.Findings = findings
	run.Summary = summary
	if run.ExitCode != 0 && len(findings) == 0 {
		run.Error = fmt.Sprintf("Scanner exited with status %d and produced no structured findings.", run.ExitCode)
	}
	if run.Summary == "" && stderr.Len() > 0 && run.ExitCode != 0 {
		run.Summary = "Scanner returned a non-zero status; sensitive stderr content was not copied into the report."
	}
	return run
}

func assessImageRisk(image string, findings []Finding) (int, string, []RiskFactor) {
	factors := make([]RiskFactor, 0, len(findings)+1)
	risk := 0
	for _, finding := range findings {
		weight := 0
		switch strings.ToLower(finding.Severity) {
		case "critical":
			weight = 25
		case "high":
			weight = 15
		case "medium", "warning":
			weight = 5
		case "low":
			weight = 1
		}
		if weight == 0 {
			continue
		}
		risk += weight
		factors = append(factors, RiskFactor{Code: "scanner-finding/" + finding.Rule, Score: weight, Evidence: strings.ToUpper(finding.Severity) + " finding from " + finding.Tool})
	}
	if !strings.Contains(strings.ToLower(image), "@sha256:") {
		tag := imageTag(image)
		weight := 5
		code := "mutable-image-reference"
		evidence := "Image reference is not pinned to an immutable digest."
		if tag == "latest" || tag == "" {
			weight = 10
			evidence = "Image reference uses the implicit or explicit latest tag."
		}
		risk += weight
		factors = append(factors, RiskFactor{Code: code, Score: weight, Evidence: evidence})
	}
	if risk > 100 {
		risk = 100
	}
	level := "minimal"
	switch {
	case risk >= 75:
		level = "critical"
	case risk >= 50:
		level = "high"
	case risk >= 20:
		level = "medium"
	case risk > 0:
		level = "low"
	}
	return risk, level, factors
}

func imageTag(image string) string {
	value := strings.SplitN(image, "@", 2)[0]
	slash := strings.LastIndex(value, "/")
	colon := strings.LastIndex(value, ":")
	if colon <= slash {
		return ""
	}
	return value[colon+1:]
}

func parseTrivy(output string, target string) ([]Finding, string, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &envelope); err != nil {
		return nil, "", fmt.Errorf("invalid Trivy JSON: %w", err)
	}
	if envelope == nil {
		return nil, "", errors.New("Trivy JSON root must be an object")
	}
	resultsRaw, hasResults := envelope["Results"]
	if !hasResults || len(resultsRaw) == 0 || string(resultsRaw) == "null" {
		return nil, "", errors.New("Trivy JSON is missing a valid Results array")
	}
	var resultsShape []json.RawMessage
	if err := json.Unmarshal(resultsRaw, &resultsShape); err != nil || resultsShape == nil {
		return nil, "", errors.New("Trivy Results must be a JSON array")
	}
	var value struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID string `json:"VulnerabilityID"`
				PkgName         string `json:"PkgName"`
				Severity        string `json:"Severity"`
				Title           string `json:"Title"`
				FixedVersion    string `json:"FixedVersion"`
			} `json:"Vulnerabilities"`
			Secrets []struct {
				RuleID    string `json:"RuleID"`
				Title     string `json:"Title"`
				Severity  string `json:"Severity"`
				StartLine int    `json:"StartLine"`
			} `json:"Secrets"`
			Misconfigurations []struct {
				ID            string `json:"ID"`
				Title         string `json:"Title"`
				Severity      string `json:"Severity"`
				Message       string `json:"Message"`
				CauseMetadata struct {
					Resource  string `json:"Resource"`
					StartLine int    `json:"StartLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
			Licenses []struct {
				Name     string `json:"Name"`
				Severity string `json:"Severity"`
				PkgName  string `json:"PkgName"`
			} `json:"Licenses"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(output), &value); err != nil {
		return nil, "", fmt.Errorf("invalid Trivy result structure: %w", err)
	}
	findings := make([]Finding, 0)
	for _, result := range value.Results {
		if strings.TrimSpace(result.Target) == "" {
			return nil, "", errors.New("Trivy result is missing its target")
		}
		for _, item := range result.Vulnerabilities {
			if item.VulnerabilityID == "" || item.PkgName == "" {
				return nil, "", errors.New("Trivy vulnerability is missing its identifier or package")
			}
			message := item.VulnerabilityID + " in " + item.PkgName
			if item.Title != "" {
				message += ": " + item.Title
			}
			if item.FixedVersion != "" {
				message += " (fixed in " + item.FixedVersion + ")"
			}
			findings = append(findings, Finding{Tool: "trivy", Target: result.Target, Rule: item.VulnerabilityID, Severity: normalizeSeverity(item.Severity), Message: safeExternalMessage(message)})
		}
		for _, item := range result.Secrets {
			if item.RuleID == "" {
				return nil, "", errors.New("Trivy secret result is missing its rule identifier")
			}
			findings = append(findings, Finding{Tool: "trivy", Target: result.Target, Rule: item.RuleID, Severity: normalizeSeverity(item.Severity), Line: item.StartLine, Message: "Secret-pattern finding identified; matched value and source snippet are redacted."})
		}
		for _, item := range result.Misconfigurations {
			if item.ID == "" {
				return nil, "", errors.New("Trivy misconfiguration is missing its identifier")
			}
			findings = append(findings, Finding{Tool: "trivy", Target: result.Target + ":" + item.CauseMetadata.Resource, Rule: item.ID, Severity: normalizeSeverity(item.Severity), Line: item.CauseMetadata.StartLine, Message: safeExternalMessage(item.Title + ": " + item.Message)})
		}
		for _, item := range result.Licenses {
			if item.Name == "" {
				return nil, "", errors.New("Trivy license result is missing its name")
			}
			findings = append(findings, Finding{Tool: "trivy", Target: result.Target, Rule: "license-" + item.Name, Severity: normalizeSeverity(item.Severity), Message: safeExternalMessage(item.PkgName + " uses " + item.Name)})
		}
	}
	return findings, fmt.Sprintf("Trivy reported %d findings across %d targets.", len(findings), len(value.Results)), nil
}

func parseDockle(output string, target string) ([]Finding, string, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &envelope); err != nil {
		return nil, "", fmt.Errorf("invalid Dockle JSON: %w", err)
	}
	if envelope == nil {
		return nil, "", errors.New("Dockle JSON root must be an object")
	}
	detailsRaw, detailsOK := envelope["details"]
	summaryRaw, summaryOK := envelope["summary"]
	if !detailsOK || len(detailsRaw) == 0 || string(detailsRaw) == "null" {
		return nil, "", errors.New("Dockle JSON is missing a details array")
	}
	if !summaryOK || len(summaryRaw) == 0 || string(summaryRaw) == "null" {
		return nil, "", errors.New("Dockle JSON is missing a summary object")
	}
	var detailShape []json.RawMessage
	if err := json.Unmarshal(detailsRaw, &detailShape); err != nil || detailShape == nil {
		return nil, "", errors.New("Dockle details must be a JSON array")
	}
	var summaryShape map[string]json.RawMessage
	if err := json.Unmarshal(summaryRaw, &summaryShape); err != nil || summaryShape == nil {
		return nil, "", errors.New("Dockle summary must be a JSON object")
	}
	for _, key := range []string{"fatal", "warn", "info", "pass"} {
		if len(summaryShape[key]) == 0 {
			return nil, "", fmt.Errorf("Dockle summary is missing %s", key)
		}
	}
	var value struct {
		Details []struct {
			Code   string   `json:"code"`
			Title  string   `json:"title"`
			Level  string   `json:"level"`
			Alerts []string `json:"alerts"`
		} `json:"details"`
		Summary struct {
			Fatal int `json:"fatal"`
			Warn  int `json:"warn"`
			Info  int `json:"info"`
			Pass  int `json:"pass"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(output), &value); err != nil {
		return nil, "", fmt.Errorf("invalid Dockle result structure: %w", err)
	}
	findings := make([]Finding, 0)
	if value.Summary.Fatal < 0 || value.Summary.Warn < 0 || value.Summary.Info < 0 || value.Summary.Pass < 0 {
		return nil, "", errors.New("Dockle summary contains a negative count")
	}
	for _, item := range value.Details {
		level := strings.ToLower(item.Level)
		if item.Code == "" || item.Title == "" || (level != "pass" && level != "skip" && level != "fatal" && level != "warn" && level != "info") {
			return nil, "", errors.New("Dockle detail is missing a code, title or recognized level")
		}
		if level == "pass" || level == "skip" {
			continue
		}
		findings = append(findings, Finding{Tool: "dockle", Target: target, Rule: item.Code, Severity: normalizeSeverity(level), Message: safeExternalMessage(item.Title)})
	}
	return findings, fmt.Sprintf("Dockle reported %d findings (%d fatal, %d warnings, %d informational).", len(findings), value.Summary.Fatal, value.Summary.Warn, value.Summary.Info), nil
}

func parseHadolint(output string, target string) ([]Finding, string, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" || !strings.HasPrefix(trimmed, "[") {
		return nil, "", errors.New("Hadolint output must be a JSON array")
	}
	var items []struct {
		Line    int    `json:"line"`
		Level   string `json:"level"`
		Code    string `json:"code"`
		Message string `json:"message"`
		File    string `json:"file"`
	}
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return nil, "", fmt.Errorf("invalid Hadolint JSON: %w", err)
	}
	if items == nil {
		return nil, "", errors.New("Hadolint returned null instead of a diagnostics array")
	}
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		if item.Code == "" && item.Message == "" {
			return nil, "", errors.New("Hadolint returned a diagnostic without an identifier or message")
		}
		findings = append(findings, Finding{Tool: "hadolint", Target: item.File, Rule: item.Code, Severity: normalizeSeverity(item.Level), Line: item.Line, Message: safeExternalMessage(item.Message)})
	}
	return findings, fmt.Sprintf("Hadolint reported %d Dockerfile diagnostics.", len(findings)), nil
}

func parseSARIF(output string, target string) ([]Finding, string, error) {
	var envelope struct {
		Version string          `json:"version"`
		Runs    json.RawMessage `json:"runs"`
	}
	if err := json.Unmarshal([]byte(output), &envelope); err != nil {
		return nil, "", fmt.Errorf("invalid SARIF JSON: %w", err)
	}
	if envelope.Version != "2.1.0" || len(envelope.Runs) == 0 || string(envelope.Runs) == "null" {
		return nil, "", errors.New("Docker Scout output is not a complete SARIF 2.1.0 document")
	}
	var value struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(output), &value); err != nil {
		return nil, "", fmt.Errorf("invalid SARIF result structure: %w", err)
	}
	findings := make([]Finding, 0)
	if len(value.Runs) == 0 {
		return nil, "", errors.New("SARIF document must contain at least one run")
	}
	for _, run := range value.Runs {
		if strings.TrimSpace(run.Tool.Driver.Name) == "" || run.Results == nil {
			return nil, "", errors.New("SARIF run is missing tool.driver.name or a results array")
		}
		for _, item := range run.Results {
			if item.RuleID == "" {
				return nil, "", errors.New("SARIF result is missing ruleId")
			}
			finding := Finding{Tool: "docker-scout", Target: target, Rule: item.RuleID, Severity: normalizeSeverity(item.Level), Message: safeExternalMessage(item.Message.Text)}
			if len(item.Locations) > 0 {
				location := item.Locations[0].PhysicalLocation
				if location.ArtifactLocation.URI != "" && IsWithin(".", location.ArtifactLocation.URI) {
					finding.Target = location.ArtifactLocation.URI
				}
				finding.Line = location.Region.StartLine
			}
			findings = append(findings, finding)
		}
	}
	return findings, fmt.Sprintf("Docker Scout reported %d SARIF findings.", len(findings)), nil
}

var buildxRulePattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9]+)\s+-\s+(.+)$`)
var buildxLinePattern = regexp.MustCompile(`Dockerfile:(\d+)`)

func BuildxCheckDockerfile(contextRoot string, dockerfilePath string) (ToolRun, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return ToolRun{}, errors.New("Docker CLI is not installed")
	}
	if !dockerSubcommandAvailable("buildx", "version") {
		return ToolRun{}, errors.New("Docker Buildx is not installed or available")
	}
	absoluteContext, err := filepath.Abs(contextRoot)
	if err != nil {
		return ToolRun{}, err
	}

	// Calculate the relative path before canonicalizing the context.
	// Both caller-supplied paths may share an ancestor alias on Windows.
	absoluteDockerfile, err := filepath.Abs(dockerfilePath)
	if err != nil {
		return ToolRun{}, err
	}

	relativeDockerfile, relErr := filepath.Rel(absoluteContext, absoluteDockerfile)
	if relErr != nil {
		return ToolRun{}, fmt.Errorf("Buildx Dockerfile path cannot be related to its context: %w", relErr)
	}
	if !filepath.IsLocal(relativeDockerfile) {
		return ToolRun{}, fmt.Errorf("Buildx Dockerfile %q is outside the supplied context", dockerfilePath)
	}

	absoluteContext, err = safeio.ResolveDirectoryPath(absoluteContext)
	if err != nil {
		return ToolRun{}, fmt.Errorf("Buildx context must be a real directory: %w", err)
	}

	contextFS, err := safeio.OpenDirectoryRoot(absoluteContext)
	if err != nil {
		return ToolRun{}, fmt.Errorf("Buildx context could not be safely anchored: %w", err)
	}
	defer contextFS.Close()

	relativeDockerfile = filepath.ToSlash(relativeDockerfile)

	dockerfileInfo, infoErr := safeio.LstatBeneathNoSymlinkParents(contextFS, relativeDockerfile)
	if infoErr != nil {
		return ToolRun{}, fmt.Errorf("Buildx Dockerfile could not be safely inspected: %w", infoErr)
	}
	if dockerfileInfo.Mode()&os.ModeSymlink != 0 || !dockerfileInfo.Mode().IsRegular() {
		return ToolRun{}, fmt.Errorf("Buildx Dockerfile %q is not a regular, non-symlink file", dockerfilePath)
	}

	if _, readErr := safeio.ReadRegularFileAt(contextFS, relativeDockerfile, dockerfileInfo, 4<<20); readErr != nil {
		return ToolRun{}, fmt.Errorf("Buildx Dockerfile changed or is unsafe: %w", readErr)
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "docker", "buildx", "build", "--check", "--progress=plain", "--file", absoluteDockerfile, absoluteContext)
	var stdout limitedBuffer
	var stderr limitedBuffer
	stdout.limit = 16 << 20
	stderr.limit = 4 << 20
	command.Stdout = &stdout
	command.Stderr = &stderr
	err = command.Run()
	run := ToolRun{Tool: "docker-buildx", Available: true, Findings: []Finding{}, DurationMS: time.Since(started).Milliseconds()}
	if ctx.Err() != nil {
		run.Error = "Docker Buildx check timed out."
		return run, nil
	}
	dockerfileAfter, verifyErr := safeio.LstatBeneathNoSymlinkParents(contextFS, relativeDockerfile)
	if verifyErr != nil || !safeio.SameSnapshot(dockerfileInfo, dockerfileAfter) {
		run.Error = "Dockerfile or its parent path changed while Buildx was running."
		return run, nil
	}
	if stdout.overflow || stderr.overflow {
		run.Error = "Docker Buildx output exceeded its configured size limit."
		return run, nil
	}
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			run.ExitCode = exitError.ExitCode()
		} else {
			run.Error = "Docker Buildx check could not be executed."
			return run, nil
		}
	}
	combined := stdout.String() + "\n" + stderr.String()
	run.Findings = parseBuildxDiagnostics(combined)
	run.Summary = fmt.Sprintf("Docker Buildx reported %d build-check diagnostics.", len(run.Findings))
	if run.ExitCode != 0 && len(run.Findings) == 0 {
		run.Error = fmt.Sprintf("Docker Buildx check exited with status %d without structured diagnostics.", run.ExitCode)
	}
	return run, nil
}

func parseBuildxDiagnostics(output string) []Finding {
	lines := strings.Split(output, "\n")
	findings := make([]Finding, 0)
	for index, line := range lines {
		line = strings.TrimSpace(line)
		match := buildxRulePattern.FindStringSubmatch(line)
		if len(match) != 3 {
			continue
		}
		lineNumber := 0
		for offset := index + 1; offset < len(lines) && offset <= index+8; offset++ {
			lineMatch := buildxLinePattern.FindStringSubmatch(lines[offset])
			if len(lineMatch) == 2 {
				fmt.Sscanf(lineMatch[1], "%d", &lineNumber)
				break
			}
		}
		findings = append(findings, Finding{Tool: "docker-buildx", Rule: match[1], Severity: "medium", Line: lineNumber, Message: "Docker Buildx build check reported a Dockerfile diagnostic; original console excerpt omitted."})
	}
	return findings
}

func toolAvailable(name string, command string) bool {
	if _, err := exec.LookPath(command); err != nil {
		return false
	}
	if name == "docker-scout" {
		return dockerSubcommandAvailable("scout", "version")
	}
	return true
}

func dockerSubcommandAvailable(arguments ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "docker", arguments...)
	return command.Run() == nil
}

func parseGenericJSON(output string, target string) ([]Finding, string, error) {
	var value any
	if err := json.Unmarshal([]byte(output), &value); err != nil {
		return nil, "", fmt.Errorf("invalid scanner JSON: %w", err)
	}
	if value == nil {
		return nil, "", errors.New("scanner returned empty JSON data")
	}
	findings := make([]Finding, 0)
	walkJSON(value, target, &findings)
	if len(findings) == 0 {
		return nil, "", errors.New("scanner JSON contained no recognized finding structure")
	}
	return findings, fmt.Sprintf("Scanner output contains %d structured findings.", len(findings)), nil
}

func walkJSON(value any, target string, findings *[]Finding) {
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			walkJSON(item, target, findings)
		}
	case map[string]any:
		severity := stringValue(typed, "severity", "Severity", "level", "Level")
		code := stringValue(typed, "id", "ID", "code", "Code", "vulnerabilityID", "VulnerabilityID")
		message := stringValue(typed, "title", "Title", "message", "Message", "description", "Description")
		if severity != "" && (code != "" || message != "") {
			*findings = append(*findings, Finding{Tool: "docker-scout", Target: target, Rule: code, Severity: normalizeSeverity(severity), Message: safeExternalMessage(message)})
		}
		for key, item := range typed {
			lower := strings.ToLower(key)
			if lower == "match" || lower == "snippet" || lower == "code" && key != "Code" {
				continue
			}
			walkJSON(item, target, findings)
		}
	}
}

func parseDive(output string, target string) ([]Finding, string, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return nil, "", errors.New("Dive returned empty output")
	}
	efficiency := regexp.MustCompile(`(?i)efficiency:\s*([0-9]+(?:\.[0-9]+)?)\s*%`).FindStringSubmatch(trimmed)
	wasted := regexp.MustCompile(`(?i)wastedBytes:\s*([0-9]+)`).FindStringSubmatch(trimmed)
	result := regexp.MustCompile(`(?i)Result:\s*(PASS|FAIL)`).FindStringSubmatch(trimmed)
	if len(result) != 2 {
		return nil, "", errors.New("Dive output did not contain a recognized CI Result status")
	}
	if result[1] == "FAIL" {
		message := "Dive image-efficiency policy failed."
		if len(efficiency) == 2 {
			message += " Reported efficiency: " + efficiency[1] + "%."
		}
		if len(wasted) == 2 {
			message += " Potentially wasted bytes: " + wasted[1] + "."
		}
		return []Finding{{Tool: "dive", Target: target, Rule: "DIVE-EFFICIENCY-001", Severity: "medium", Message: message}}, "Dive image-efficiency checks failed.", nil
	}
	message := "Dive image-efficiency policy passed."
	if len(efficiency) == 2 {
		message += " Efficiency: " + efficiency[1] + "%."
	}
	if len(wasted) == 2 {
		message += " Potentially wasted bytes: " + wasted[1] + "."
	}
	return nil, message, nil
}

func stringValue(value map[string]any, names ...string) string {
	for _, name := range names {
		if item, exists := value[name]; exists {
			if text, ok := item.(string); ok && text != "" {
				return text
			}
		}
	}
	return ""
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(value) {
	case "critical", "fatal":
		return "critical"
	case "high", "error":
		return "high"
	case "medium", "moderate", "warning", "warn":
		return "medium"
	case "low":
		return "low"
	default:
		// Unknown or missing third-party severities must not be silently
		// downgraded to informational findings that pass normal CI thresholds.
		return "high"
	}
}

func safeExternalMessage(value string) string {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", " "), "\n", " ")
	if len(secret.Detect(value)) > 0 {
		return "External scanner detail was redacted because it resembled sensitive material."
	}
	if len(value) > 500 {
		value = value[:500]
	}
	return value
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (buffer *limitedBuffer) Write(value []byte) (int, error) {
	if len(value)+buffer.Len() > buffer.limit {
		buffer.overflow = true
		return 0, fmt.Errorf("command output exceeded %d bytes", buffer.limit)
	}
	return buffer.Buffer.Write(value)
}

func IsNotInstalled(err error) bool {
	return errors.Is(err, exec.ErrNotFound)
}

func IsRegularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func IsWithin(root string, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
