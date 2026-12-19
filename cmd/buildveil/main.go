package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"unicode"

	"github.com/MrV3nomous/buildveil/internal/ai"
	"github.com/MrV3nomous/buildveil/internal/compare"
	"github.com/MrV3nomous/buildveil/internal/compose"
	"github.com/MrV3nomous/buildveil/internal/drift"
	"github.com/MrV3nomous/buildveil/internal/integrations"
	"github.com/MrV3nomous/buildveil/internal/policy"
	"github.com/MrV3nomous/buildveil/internal/remediation"
	"github.com/MrV3nomous/buildveil/internal/report"
	"github.com/MrV3nomous/buildveil/internal/safeio"
	"github.com/MrV3nomous/buildveil/internal/scan"
)

var version = "dev"

func resolveBuildVersion(linkerVersion, moduleVersion string) string {
	if linkerVersion != "" && linkerVersion != "dev" && linkerVersion != "(devel)" {
		return strings.TrimPrefix(linkerVersion, "v")
	}

	if moduleVersion != "" && moduleVersion != "(devel)" {
		return strings.TrimPrefix(moduleVersion, "v")
	}

	return "dev"
}

func currentVersion() string {
	moduleVersion := ""

	if info, ok := debug.ReadBuildInfo(); ok && info != nil {
		moduleVersion = info.Main.Version
	}

	return resolveBuildVersion(version, moduleVersion)
}

type stringList []string

func (s *stringList) String() string {
	return strings.Join(*s, ",")
}

func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func normalizeCommandArgs(args []string) []string {
	if len(args) == 0 {
		return []string{"scan", "."}
	}
	if strings.HasPrefix(args[0], "-") {
		return append([]string{"scan"}, args...)
	}
	return args
}

func main() {
	normalizedArgs := normalizeCommandArgs(os.Args[1:])

	if len(normalizedArgs) > 0 && normalizedArgs[0] == "help" {
		usage()
		return
	}

	os.Args = append([]string{os.Args[0]}, normalizedArgs...)
	if len(os.Args) >= 3 && os.Args[1] == "ai" && os.Args[2] == "explain" {
		runAIExplain(os.Args[3:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "ignore" && len(os.Args) >= 3 && os.Args[2] == "compare" {
		runIgnoreCompare(os.Args[3:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "tools" {
		runTools(os.Args[2:])
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "tool" {
		runTool(os.Args[2:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "image" && len(os.Args) >= 3 && os.Args[2] == "scan" {
		runImageScan(os.Args[3:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "sbom" {
		runSBOM(os.Args[2:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "dockerfile" && len(os.Args) >= 3 && os.Args[2] == "lint" {
		runDockerfileLint(os.Args[3:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "compose" {
		runCompose(os.Args[2:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "drift" {
		runDrift(os.Args[2:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "version" {
		fmt.Println("Buildveil", currentVersion())
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		usage()
		os.Exit(2)
	}
	flags := flag.NewFlagSet("buildveil scan", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	format := flags.String("format", "text", "Output format: text, json, sarif, markdown, html or github")
	jsonOutput := flags.Bool("json", false, "Write machine-readable JSON")
	githubOutput := flags.Bool("github", false, "Write GitHub Actions workflow annotations")
	strict := flags.Bool("strict", false, "Fail when any unsuppressed finding exists")
	failOn := flags.String("fail-on", "high", "Failure threshold: none, info, low, medium, high or critical")
	dockerfile := flags.String("file", "Dockerfile", "Dockerfile path relative to the build context")
	maxFileSize := flags.Int64("max-file-size", 4<<20, "Maximum bytes inspected in an individual file")
	maxContextSize := flags.Int64("max-context-size", 0, "Maximum included logical bytes, including Dockerfile/ignore metadata; 0 disables the limit")
	maxContextFiles := flags.Int("max-files", 0, "Maximum included non-directory entries, including Dockerfile/ignore metadata and symlink/special entries; 0 disables the limit")
	top := flags.Int("top", 10, "Number of largest files and directories to show")
	listMode := flags.String("list", "", "List included, excluded or all context paths")
	explainPath := flags.String("explain", "", "Explain the effective ignore decision for a path")
	configFile := flags.String("config", "", "Load policy configuration from a JSON file")
	baselineFile := flags.String("baseline", "", "Suppress findings already present in a baseline")
	writeBaseline := flags.String("write-baseline", "", "Write current finding fingerprints to a baseline file")
	fix := flags.Bool("fix", false, "Apply safe suggested .dockerignore additions")
	dryRun := flags.Bool("dry-run", false, "Preview suggested .dockerignore additions without writing")
	trivyFS := flags.Bool("trivy", false, "Run the installed Trivy filesystem scanner on included context files")
	var ignoredRules stringList
	flags.Var(&ignoredRules, "ignore", "Suppress a finding rule identifier; repeatable")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: buildveil scan [context] [flags]")
		flags.PrintDefaults()
	}
	args := os.Args[2:]
	root := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root = args[0]
		args = args[1:]
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "buildveil: unexpected positional arguments")
		os.Exit(2)
	}
	if *jsonOutput {
		*format = "json"
	}
	if *githubOutput {
		*format = "github"
	}
	if *format != "text" && *format != "json" && *format != "sarif" && *format != "markdown" && *format != "html" && *format != "github" {
		fail(fmt.Errorf("unsupported output format %q", *format))
	}
	if *listMode != "" && *listMode != "all" && *listMode != "included" && *listMode != "excluded" {
		fail(fmt.Errorf("list must be all, included or excluded"))
	}
	if *dryRun && !*fix {
		fail(fmt.Errorf("--dry-run requires --fix"))
	}
	config, err := policy.Load(*configFile)
	if err != nil {
		fail(err)
	}
	visited := make(map[string]bool)
	flags.Visit(func(item *flag.Flag) { visited[item.Name] = true })
	if !visited["max-file-size"] {
		*maxFileSize = config.MaxFileSizeBytes
	}
	if !visited["max-context-size"] {
		*maxContextSize = config.MaxContextSizeBytes
	}
	if !visited["max-files"] {
		*maxContextFiles = config.MaxContextFiles
	}
	if !visited["fail-on"] {
		*failOn = config.FailOn
	}
	config.IgnoreRules = append(config.IgnoreRules, ignoredRules...)
	if *strict {
		*failOn = "info"
	}
	if !policy.ValidThreshold(*failOn) {
		fail(fmt.Errorf("invalid failure threshold %q", *failOn))
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		fail(err)
	}
	options := scan.Options{Root: absoluteRoot, Dockerfile: *dockerfile, MaxFileBytes: *maxFileSize, MaxContextBytes: *maxContextSize, MaxContextFiles: *maxContextFiles, Top: *top, IncludeExcluded: *listMode == "all" || *listMode == "excluded"}
	result, err := scan.Run(options)
	if err != nil {
		fail(err)
	}
	if *trivyFS {
		external, scanErr := integrations.ScanContext(absoluteRoot, result.Files, *maxFileSize)
		if scanErr != nil {
			fail(scanErr)
		}
		if external.Error != "" {
			fail(fmt.Errorf("Trivy filesystem scan: %s", external.Error))
		}
		appendIntegrationFindings(&result, external, ".")
	}
	applyPolicy(&result, config)
	if *baselineFile != "" {
		if err := applyBaseline(&result, *baselineFile); err != nil {
			fail(err)
		}
	}
	fixOutput := ""
	if *fix {
		changes := remediation.Suggest(result)
		fixOutput, err = remediation.ApplyAt(result.Root, result.IgnoreFile, changes, *dryRun, result.RootInfo, result.IgnoreInfo, result.IgnoreDigest)
		if err != nil {
			fail(err)
		}
		if !*dryRun {
			result, err = scan.Run(options)
			if err != nil {
				fail(err)
			}
			applyPolicy(&result, config)
			if *trivyFS {
				external, scanErr := integrations.ScanContext(absoluteRoot, result.Files, *maxFileSize)
				if scanErr != nil {
					fail(scanErr)
				}
				if external.Error != "" {
					fail(fmt.Errorf("Trivy filesystem scan after remediation: %s", external.Error))
				}
				appendIntegrationFindings(&result, external, ".")
			}
			if *baselineFile != "" {
				if err := applyBaseline(&result, *baselineFile); err != nil {
					fail(err)
				}
			}
		}
	}
	if *explainPath != "" {
		if err := printExplanation(result, *explainPath); err != nil {
			fail(err)
		}
	}
	if *writeBaseline != "" {
		if err := saveBaseline(result, *writeBaseline); err != nil {
			fail(err)
		}
	}
	if fixOutput != "" {
		fmt.Fprintln(os.Stderr, fixOutput)
	}
	var output []byte
	switch *format {
	case "json":
		output, err = report.JSON(result)
	case "sarif":
		output, err = report.SARIF(result)
	case "markdown":
		output = []byte(report.Markdown(result))
	case "html":
		var html string
		html, err = report.HTML(result)
		output = []byte(html)
	case "github":
		output = []byte(report.GitHub(result))
	default:
		output = []byte(report.Text(result, *listMode))
	}
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		fail(err)
	}
	if *format != "json" && *format != "sarif" && *format != "html" && !strings.HasSuffix(string(output), "\n") {
		fmt.Println()
	}
	if result.Summary.Incomplete {
		os.Exit(2)
	}
	for _, finding := range result.Findings {
		if !finding.Suppressed && policy.MeetsThreshold(finding.Severity, *failOn) {
			os.Exit(1)
		}
	}
}

func runIgnoreCompare(args []string) {
	flags := flag.NewFlagSet("buildveil ignore compare", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	format := flags.String("format", "text", "Output format: text, json or markdown")
	proposedFile := flags.String("ignore-file", "", "Proposed .dockerignore file to compare")
	dockerfilePath := flags.String("file", "Dockerfile", "Dockerfile path relative to the build context")
	maxFileSize := flags.Int64("max-file-size", 4<<20, "Maximum bytes inspected in an individual file")
	failOn := flags.String("fail-on", "high", "Failure threshold: none, info, low, medium, high or critical")
	root := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root = args[0]
		args = args[1:]
	}
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if flags.NArg() > 0 {
		fail(fmt.Errorf("unexpected positional arguments"))
	}
	if *proposedFile == "" {
		fail(fmt.Errorf("--ignore-file is required"))
	}
	if *format != "text" && *format != "json" && *format != "markdown" {
		fail(fmt.Errorf("unsupported format %q", *format))
	}
	if !policy.ValidThreshold(*failOn) {
		fail(fmt.Errorf("invalid failure threshold %q", *failOn))
	}
	proposed, err := safeio.ReadRegularFile(*proposedFile, 1<<20)
	if err != nil {
		fail(fmt.Errorf("read proposed ignore file safely: %w", err))
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		fail(err)
	}
	comparison, err := compare.Ignore(absoluteRoot, scan.Options{Dockerfile: *dockerfilePath, MaxFileBytes: *maxFileSize, Top: 10}, string(proposed))
	if err != nil {
		fail(err)
	}
	var output []byte
	switch *format {
	case "json":
		output, err = json.MarshalIndent(comparison, "", "  ")
	case "markdown":
		output = []byte(compare.Markdown(comparison))
	default:
		output = []byte(compare.Text(comparison))
	}
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		fail(err)
	}
	if !strings.HasSuffix(string(output), "\n") {
		fmt.Println()
	}
	if comparison.Incomplete {
		os.Exit(2)
	}
	for _, finding := range comparison.NewFindings {
		if policy.MeetsThreshold(finding.Severity, *failOn) {
			os.Exit(1)
		}
	}
	if len(comparison.NewlyBrokenCopySources) > 0 && policy.MeetsThreshold("high", *failOn) {
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Buildveil scans Docker build inputs for accidental secret exposure.")
	fmt.Fprintln(os.Stderr, "\nUsage:\n  buildveil [scan flags] (current directory)\n  buildveil scan [context] [flags]\n  buildveil ignore compare [context] --ignore-file proposed.dockerignore [flags]\n  buildveil drift [context] [flags]\n  buildveil compose [project] --file compose.yaml [flags]\n  buildveil dockerfile lint [context] [flags]\n  buildveil image scan IMAGE [flags]\n  buildveil sbom IMAGE [flags]\n  buildveil ai explain --report buildveil.json --provider ollama --model MODEL [flags]\n  buildveil tool NAME [upstream arguments]\n  buildveil tools\n  buildveil version")
}

func applyPolicy(result *scan.Result, config policy.Config) {
	filtered := make([]scan.Finding, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if config.Suppressed(finding.Rule) {
			finding.Suppressed = true
		}
		switch finding.Rule {
		case "BVF-USER-001":
			if !config.RequireNonRootUser {
				finding.Suppressed = true
			} else {
				finding.Severity = "high"
				finding.Message = "Policy violation: the final Dockerfile stage must declare a non-root USER."
			}
		case "BVF-HEALTHCHECK-001":
			if !config.RequireHealthcheck {
				finding.Suppressed = true
			} else {
				finding.Severity = "high"
				finding.Message = "Policy violation: the final Dockerfile stage must declare a HEALTHCHECK."
			}
		case "BVF-BASE-001":
			if !config.DenyLatestTag {
				finding.Suppressed = true
			} else {
				finding.Severity = "high"
				finding.Message = "Policy violation: mutable latest base-image tags are not allowed."
			}
		}
		filtered = append(filtered, finding)
	}
	if config.RequireDockerignore {
		policyPath := result.IgnoreFile
		if policyPath == "" {
			policyPath = ".dockerignore"
		}
		if result.Root == "" {
			filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The effective Docker ignore file could not be verified because the build context was not scanned.", config.Suppressed("policy-dockerignore-unverifiable")))
		} else {
			root, rootErr := safeio.OpenDirectoryRoot(result.Root)
			if rootErr != nil {
				filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The build context changed or could not be safely reopened; the effective ignore file could not satisfy policy.", config.Suppressed("policy-dockerignore-unverifiable")))
			} else {
				rootInfo, rootStatErr := root.Stat(".")
				if rootStatErr != nil || result.RootInfo == nil || !safeio.SameSnapshot(result.RootInfo, rootInfo) {
					filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The build context changed after scanning; the effective ignore file could not satisfy policy.", config.Suppressed("policy-dockerignore-unverifiable")))
				} else {
					info, statErr := safeio.LstatBeneathNoSymlinkParents(root, policyPath)
					switch {
					case errors.Is(statErr, os.ErrNotExist) && result.IgnoreInfo == nil:
						filtered = append(filtered, policyFinding(policyPath, "policy-require-dockerignore", "Policy requires an effective Docker ignore file.", config.Suppressed("policy-require-dockerignore")))
					case errors.Is(statErr, os.ErrNotExist) && result.IgnoreInfo != nil:
						filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The effective Docker ignore file disappeared after scanning and could not satisfy policy.", config.Suppressed("policy-dockerignore-unverifiable")))
					case statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0:
						filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The effective Docker ignore file is not a safe regular file and could not satisfy policy.", config.Suppressed("policy-dockerignore-unverifiable")))
					case result.IgnoreInfo == nil || !safeio.SameSnapshot(result.IgnoreInfo, info) || len(result.IgnoreDigest) != sha256.Size:
						filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The effective Docker ignore file appeared or changed after scanning and could not satisfy policy.", config.Suppressed("policy-dockerignore-unverifiable")))
					default:
						data, readErr := safeio.ReadRegularFileAt(root, policyPath, info, 1<<20)
						actualDigest := sha256.Sum256(data)
						if readErr != nil || !bytes.Equal(result.IgnoreDigest, actualDigest[:]) {
							filtered = append(filtered, policyFinding(policyPath, "policy-dockerignore-unverifiable", "The effective Docker ignore file content changed after scanning and could not satisfy policy.", config.Suppressed("policy-dockerignore-unverifiable")))
						}
					}
				}
				_ = root.Close()
			}
		}
	}
	result.Findings = filtered
}

func policyFinding(path string, rule string, message string, suppressed bool) scan.Finding {
	value := fmt.Sprintf("%s\x00%d\x00%s", path, 0, rule)
	sum := sha256.Sum256([]byte(value))
	return scan.Finding{Path: path, Rule: rule, Severity: "high", Message: message, Fingerprint: hex.EncodeToString(sum[:]), Suppressed: suppressed}
}

func applyBaseline(result *scan.Result, file string) error {
	data, err := safeio.ReadRegularFile(file, 8<<20)
	if err != nil {
		return err
	}
	var baseline policy.Baseline
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&baseline); err != nil {
		return fmt.Errorf("invalid baseline: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return fmt.Errorf("invalid baseline: multiple JSON values are not allowed")
		}
		return fmt.Errorf("invalid baseline: trailing data: %w", err)
	}
	if baseline.SchemaVersion != "1.0" {
		return fmt.Errorf("unsupported baseline schema version %q", baseline.SchemaVersion)
	}
	known := make(map[string]bool, len(baseline.Fingerprints))
	for _, fingerprint := range baseline.Fingerprints {
		decoded, decodeErr := hex.DecodeString(fingerprint)
		if decodeErr != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("baseline contains an invalid finding fingerprint")
		}
		known[strings.ToLower(fingerprint)] = true
	}
	for index := range result.Findings {
		if known[strings.ToLower(result.Findings[index].Fingerprint)] {
			result.Findings[index].Suppressed = true
		}
	}
	return nil
}

func saveBaseline(result scan.Result, file string) error {
	if result.Summary.Incomplete {
		return fmt.Errorf("refusing to write a baseline from an incomplete scan")
	}
	seen := make(map[string]bool, len(result.Findings))
	fingerprints := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if finding.Suppressed || finding.Fingerprint == "" || seen[finding.Fingerprint] {
			continue
		}
		seen[finding.Fingerprint] = true
		fingerprints = append(fingerprints, finding.Fingerprint)
	}
	sort.Strings(fingerprints)
	data, err := json.MarshalIndent(policy.Baseline{SchemaVersion: "1.0", Fingerprints: fingerprints}, "", "  ")
	if err != nil {
		return err
	}
	return safeio.WritePrivateFile(file, append(data, '\n'))
}

func printExplanation(result scan.Result, requested string) error {
	cleaned := filepath.ToSlash(filepath.Clean(requested))
	for _, item := range result.Files {
		if strings.TrimSuffix(item.Path, "/") != strings.TrimSuffix(cleaned, "/") {
			continue
		}
		state := "included"
		if !item.Included {
			state = "excluded"
		}
		fmt.Fprintf(os.Stderr, "%s: %s (%s, %d bytes)\n", safeTerminalText(item.Path, 1024), state, safeTerminalText(item.Type, 64), item.Size)
		if len(item.MatchingRules) == 0 {
			fmt.Fprintln(os.Stderr, "No ignore rule matched this path.")
		} else {
			fmt.Fprintln(os.Stderr, "Matching ignore rules:")
			for _, decision := range item.MatchingRules {
				status := "include"
				if decision.Ignored {
					status = "exclude"
				}
				fmt.Fprintf(os.Stderr, "  line %d: %q -> %s\n", decision.Line, decision.Pattern, status)
			}
			last := item.MatchingRules[len(item.MatchingRules)-1]
			fmt.Fprintf(os.Stderr, "Last matching rule decides: line %d.\n", last.Line)
		}
		if item.Metadata {
			fmt.Fprintln(os.Stderr, "This path is Docker build metadata and is not an ordinary COPY source.")
		}
		return nil
	}
	return fmt.Errorf("path %q was not found in the context inventory", requested)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "buildveil:", err)
	os.Exit(2)
}

func runCompose(args []string) {
	flags := flag.NewFlagSet("buildveil compose", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	format := flags.String("format", "text", "Output format: text, json, sarif, markdown, html or github")
	failOn := flags.String("fail-on", "high", "Failure threshold: none, info, low, medium, high or critical")
	strict := flags.Bool("strict", false, "Fail when any unsuppressed finding exists")
	maxFileSize := flags.Int64("max-file-size", 4<<20, "Maximum bytes inspected in an individual file")
	maxContextSize := flags.Int64("max-context-size", 0, "Maximum included logical bytes, including Dockerfile/ignore metadata; 0 disables the limit")
	maxFiles := flags.Int("max-files", 0, "Maximum included non-directory entries, including Dockerfile/ignore metadata and symlink/special entries; 0 disables the limit")
	top := flags.Int("top", 10, "Number of largest files and directories to show")
	configFile := flags.String("config", "", "Load policy configuration from a JSON file")
	baselineFile := flags.String("baseline", "", "Suppress findings already present in a baseline")
	writeBaseline := flags.String("write-baseline", "", "Write current finding fingerprints to a baseline file")
	trivyFS := flags.Bool("trivy", false, "Run Trivy filesystem scanning on each local Compose build context")
	var ignoredRules stringList
	var composeFiles stringList
	flags.Var(&composeFiles, "file", "Compose file to load; repeat for overlays")
	flags.Var(&composeFiles, "f", "Compose file to load; repeat for overlays")
	flags.Var(&ignoredRules, "ignore", "Suppress a finding rule identifier; repeatable")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: buildveil compose [project] --file compose.yaml [flags]")
		flags.PrintDefaults()
	}
	project := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		project = args[0]
		args = args[1:]
	}
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if flags.NArg() > 0 {
		fail(fmt.Errorf("unexpected positional arguments"))
	}
	if len(composeFiles) == 0 {
		for _, candidate := range []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"} {
			if _, err := os.Stat(filepath.Join(project, candidate)); err == nil {
				composeFiles = append(composeFiles, candidate)
				break
			}
		}
	}
	if len(composeFiles) == 0 {
		fail(fmt.Errorf("no Compose file found; provide --file"))
	}
	if *format != "text" && *format != "json" && *format != "sarif" && *format != "markdown" && *format != "html" && *format != "github" {
		fail(fmt.Errorf("unsupported format %q", *format))
	}
	config, err := policy.Load(*configFile)
	if err != nil {
		fail(err)
	}
	visited := make(map[string]bool)
	flags.Visit(func(item *flag.Flag) { visited[item.Name] = true })
	if !visited["max-file-size"] {
		*maxFileSize = config.MaxFileSizeBytes
	}
	if !visited["max-context-size"] {
		*maxContextSize = config.MaxContextSizeBytes
	}
	if !visited["max-files"] {
		*maxFiles = config.MaxContextFiles
	}
	if !visited["fail-on"] {
		*failOn = config.FailOn
	}
	if *strict {
		*failOn = "info"
	}
	if !policy.ValidThreshold(*failOn) {
		fail(fmt.Errorf("invalid failure threshold %q", *failOn))
	}
	config.IgnoreRules = append(config.IgnoreRules, ignoredRules...)
	options := scan.Options{MaxFileBytes: *maxFileSize, MaxContextBytes: *maxContextSize, MaxContextFiles: *maxFiles, Top: *top}
	composition, err := compose.Run(project, composeFiles, options)
	if err != nil {
		fail(err)
	}
	for serviceIndex := range composition.Services {
		service := &composition.Services[serviceIndex]
		if *trivyFS && service.Result.Root != "" {
			external, scanErr := integrations.ScanContext(service.Result.Root, service.Result.Files, *maxFileSize)
			if scanErr != nil {
				fail(scanErr)
			}
			if external.Error != "" {
				fail(fmt.Errorf("Trivy filesystem scan for Compose service %s: %s", service.Name, external.Error))
			}
			appendIntegrationFindings(&service.Result, external, service.Name)
		}
		applyPolicy(&service.Result, config)
		for contextIndex := range service.AdditionalContexts {
			additional := &service.AdditionalContexts[contextIndex]
			if *trivyFS {
				external, scanErr := integrations.ScanContext(additional.Result.Root, additional.Result.Files, *maxFileSize)
				if scanErr != nil {
					fail(scanErr)
				}
				if external.Error != "" {
					fail(fmt.Errorf("Trivy filesystem scan for Compose additional context %s: %s", additional.Name, external.Error))
				}
				appendIntegrationFindings(&additional.Result, external, service.Name+"/additional/"+additional.Name)
			}
			applyPolicy(&additional.Result, config)
		}
	}
	composition.Combined = compose.Combine(composition)
	result := composition.Combined
	if *baselineFile != "" {
		if err := applyBaseline(&result, *baselineFile); err != nil {
			fail(err)
		}
	}
	if *writeBaseline != "" {
		if err := saveBaseline(result, *writeBaseline); err != nil {
			fail(err)
		}
	}
	compose.SyncSuppressions(&composition, result)
	composition.Combined = result
	var output []byte
	switch *format {
	case "json":
		output, err = json.MarshalIndent(composition, "", "  ")
	case "sarif":
		output, err = report.SARIF(result)
	case "markdown":
		output = []byte(report.Markdown(result))
	case "html":
		var html string
		html, err = report.HTML(result)
		output = []byte(html)
	case "github":
		output = []byte(report.GitHub(result))
	default:
		output = []byte(report.Text(result, ""))
	}
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		fail(err)
	}
	if *format != "json" && *format != "sarif" && *format != "html" && !strings.HasSuffix(string(output), "\n") {
		fmt.Println()
	}
	if result.Summary.Incomplete {
		os.Exit(2)
	}
	for _, finding := range result.Findings {
		if !finding.Suppressed && policy.MeetsThreshold(finding.Severity, *failOn) {
			os.Exit(1)
		}
	}
}

func runDrift(args []string) {
	flags := flag.NewFlagSet("buildveil drift", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	format := flags.String("format", "text", "Output format: text, json, markdown, sarif, html or github")
	failOn := flags.String("fail-on", "high", "Failure threshold: none, info, low, medium, high or critical")
	strict := flags.Bool("strict", false, "Fail when any unsuppressed finding exists")
	maxFileSize := flags.Int64("max-file-size", 4<<20, "Maximum bytes inspected in an individual file")
	maxContextSize := flags.Int64("max-context-size", 0, "Maximum included logical bytes, including Dockerfile/ignore metadata; 0 disables the limit")
	maxFiles := flags.Int("max-files", 0, "Maximum included non-directory entries, including Dockerfile/ignore metadata and symlink/special entries; 0 disables the limit")
	top := flags.Int("top", 10, "Number of largest files and directories to show")
	configFile := flags.String("config", "", "Load policy configuration from a JSON file")
	baselineFile := flags.String("baseline", "", "Suppress findings already present in a baseline")
	writeBaseline := flags.String("write-baseline", "", "Write current finding fingerprints to a baseline file")
	var ignoredRules stringList
	flags.Var(&ignoredRules, "ignore", "Suppress a finding rule identifier; repeatable")
	root := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root = args[0]
		args = args[1:]
	}
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if flags.NArg() > 0 {
		fail(fmt.Errorf("unexpected positional arguments"))
	}
	if *format != "text" && *format != "json" && *format != "markdown" && *format != "sarif" && *format != "html" && *format != "github" {
		fail(fmt.Errorf("unsupported output format %q", *format))
	}
	config, err := policy.Load(*configFile)
	if err != nil {
		fail(err)
	}
	applyDriftConfigDefaults(flags, maxFileSize, failOn, config)
	applyDriftContextDefaults(flags, maxContextSize, maxFiles, config)
	if *strict {
		*failOn = "info"
	}
	if !policy.ValidThreshold(*failOn) {
		fail(fmt.Errorf("invalid failure threshold %q", *failOn))
	}
	config.IgnoreRules = append(config.IgnoreRules, ignoredRules...)
	root, err = filepath.Abs(root)
	if err != nil {
		fail(err)
	}
	contextResult, err := scan.Run(scan.Options{Root: root, MaxFileBytes: *maxFileSize, MaxContextBytes: *maxContextSize, MaxContextFiles: *maxFiles, Top: *top, ContextOnly: true})
	if err != nil {
		fail(err)
	}
	boundaryReport, err := drift.Audit(root, contextResult)
	if err != nil {
		fail(err)
	}
	result := scan.Result{SchemaVersion: "1.0", Root: root, Files: []scan.FileEntry{}, CopyChecks: []scan.CopyCheck{}, Findings: []scan.Finding{}}
	result.Summary.Incomplete = boundaryReport.Incomplete
	for _, finding := range boundaryReport.Findings {
		result.Findings = append(result.Findings, scan.Finding{Path: finding.Path, Rule: finding.Rule, Severity: finding.Severity, Message: finding.Message, Fingerprint: finding.Fingerprint})
	}
	applyPolicy(&result, config)
	for index := range boundaryReport.Findings {
		for _, finding := range result.Findings {
			if finding.Fingerprint == boundaryReport.Findings[index].Fingerprint {
				boundaryReport.Findings[index].Suppressed = finding.Suppressed
				break
			}
		}
	}
	if *baselineFile != "" {
		if err := applyBaseline(&result, *baselineFile); err != nil {
			fail(err)
		}
		for index := range boundaryReport.Findings {
			for _, finding := range result.Findings {
				if finding.Fingerprint == boundaryReport.Findings[index].Fingerprint {
					boundaryReport.Findings[index].Suppressed = finding.Suppressed
					break
				}
			}
		}
	}
	if *writeBaseline != "" {
		if err := saveBaseline(result, *writeBaseline); err != nil {
			fail(err)
		}
	}
	var output []byte
	switch *format {
	case "json":
		output, err = json.MarshalIndent(boundaryReport, "", "  ")
	case "markdown":
		output = []byte(drift.Markdown(boundaryReport))
	case "sarif":
		output, err = report.SARIF(result)
	case "html":
		var html string
		html, err = report.HTML(result)
		output = []byte(html)
	case "github":
		output = []byte(report.GitHub(result))
	default:
		output = []byte(drift.Text(boundaryReport))
	}
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		fail(err)
	}
	if *format != "json" && *format != "sarif" && *format != "html" && !strings.HasSuffix(string(output), "\n") {
		fmt.Println()
	}
	if boundaryReport.Incomplete || contextResult.Summary.Incomplete {
		os.Exit(2)
	}
	for _, finding := range result.Findings {
		if !finding.Suppressed && policy.MeetsThreshold(finding.Severity, *failOn) {
			os.Exit(1)
		}
	}
}

func applyDriftContextDefaults(flags *flag.FlagSet, maxContextSize *int64, maxFiles *int, config policy.Config) {
	visited := make(map[string]bool)
	flags.Visit(func(item *flag.Flag) { visited[item.Name] = true })
	if !visited["max-context-size"] {
		*maxContextSize = config.MaxContextSizeBytes
	}
	if !visited["max-files"] {
		*maxFiles = config.MaxContextFiles
	}
}

func applyDriftConfigDefaults(flags *flag.FlagSet, maxFileSize *int64, failOn *string, config policy.Config) {
	visited := make(map[string]bool)
	flags.Visit(func(item *flag.Flag) { visited[item.Name] = true })
	if !visited["max-file-size"] {
		*maxFileSize = config.MaxFileSizeBytes
	}
	if !visited["fail-on"] {
		*failOn = config.FailOn
	}
}

func runAIExplain(args []string) {
	flags := flag.NewFlagSet("buildveil ai explain", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	reportPath := flags.String("report", "", "Redacted Buildveil JSON report to explain")
	provider := flags.String("provider", "ollama", "AI provider: ollama, openai, anthropic or google")
	model := flags.String("model", "", "Model name required by the selected provider")
	baseURL := flags.String("base-url", "", "Optional provider base URL")
	outputPath := flags.String("output", "", "Write Markdown guidance to a file instead of stdout")
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if flags.NArg() != 0 {
		fail(fmt.Errorf("unexpected positional arguments"))
	}
	if *reportPath == "" || *model == "" {
		fail(fmt.Errorf("--report and --model are required"))
	}
	data, err := safeio.ReadRegularFile(*reportPath, 8<<20)
	if err != nil {
		fail(fmt.Errorf("read report safely: %w", err))
	}
	guidance, err := ai.Generate(context.Background(), data, ai.Options{Provider: *provider, Model: *model, BaseURL: *baseURL})
	if err != nil {
		fail(err)
	}
	if *outputPath == "" {
		fmt.Print(safeTerminalDocument(guidance, 64<<10))
		return
	}
	if err := safeio.WritePrivateFile(*outputPath, []byte(guidance+"\n")); err != nil {
		fail(err)
	}
	fmt.Printf("AI remediation guidance written to %s.\n", safeTerminalText(*outputPath, 1024))
}

func runTool(args []string) {
	if len(args) < 1 {
		fail(fmt.Errorf("provide an integration name; run buildveil tools to list available integrations"))
	}
	status, err := integrations.RunTool(args[0], args[1:])
	if err != nil {
		fail(err)
	}
	if status != 0 {
		os.Exit(status)
	}
}

func runTools(args []string) {
	flags := flag.NewFlagSet("buildveil tools", flag.ContinueOnError)
	format := flags.String("format", "text", "Output format: text or json")
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	statuses := integrations.Discover()
	if *format == "json" {
		writeJSON(statuses)
		return
	}
	if *format != "text" {
		fail(fmt.Errorf("unsupported format %q", *format))
	}
	for _, status := range statuses {
		state := "not installed"
		if status.Installed {
			state = status.Path
		}
		fmt.Printf("%-14s %s\n", status.Name, state)
		for _, capability := range status.Capabilities {
			fmt.Printf("  - %s\n", capability)
		}
	}
}

func runImageScan(args []string) {
	image := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		image = args[0]
		args = args[1:]
	}
	flags := flag.NewFlagSet("buildveil image scan", flag.ContinueOnError)
	format := flags.String("format", "text", "Output format: text, json, sarif, markdown or html")
	failOn := flags.String("fail-on", "high", "Failure threshold: none, info, low, medium, high or critical")
	strict := flags.Bool("strict", false, "Fail when any finding exists")
	var tools stringList
	flags.Var(&tools, "tool", "Image scanner: trivy, dockle, docker-scout or dive; repeatable")
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if image == "" && flags.NArg() == 1 {
		image = flags.Arg(0)
	} else if flags.NArg() > 0 {
		fail(fmt.Errorf("provide exactly one image reference"))
	}
	if image == "" {
		fail(fmt.Errorf("provide exactly one image reference"))
	}
	if *strict {
		*failOn = "info"
	}
	if !policy.ValidThreshold(*failOn) {
		fail(fmt.Errorf("invalid failure threshold %q", *failOn))
	}
	result, err := integrations.ScanImage(image, tools)
	if err != nil {
		fail(err)
	}
	var output []byte
	switch *format {
	case "json":
		output, err = json.MarshalIndent(result, "", "  ")
	case "sarif":
		output, err = report.SARIF(integrationScanResult(result))
	case "markdown":
		output = []byte(report.Markdown(integrationScanResult(result)))
	case "html":
		var html string
		html, err = report.HTML(integrationScanResult(result))
		output = []byte(html)
	case "text":
		output = []byte(renderImageText(result))
	default:
		fail(fmt.Errorf("unsupported format %q", *format))
	}
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		fail(err)
	}
	for _, tool := range result.Tools {
		if tool.Error != "" {
			os.Exit(2)
		}
	}
	for _, finding := range result.Findings {
		if policy.MeetsThreshold(finding.Severity, *failOn) {
			os.Exit(1)
		}
	}
}

func runSBOM(args []string) {
	image := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		image = args[0]
		args = args[1:]
	}
	flags := flag.NewFlagSet("buildveil sbom", flag.ContinueOnError)
	tool := flags.String("tool", "", "SBOM generator: syft, trivy or docker-scout")
	format := flags.String("format", "cyclonedx-json", "SBOM format: cyclonedx-json or spdx-json")
	output := flags.String("output", "", "Output SBOM file path")
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if image == "" && flags.NArg() == 1 {
		image = flags.Arg(0)
	} else if flags.NArg() > 0 {
		fail(fmt.Errorf("provide exactly one image reference"))
	}
	if image == "" {
		fail(fmt.Errorf("provide exactly one image reference"))
	}
	if *format != "cyclonedx-json" && *format != "spdx-json" {
		fail(fmt.Errorf("format must be cyclonedx-json or spdx-json"))
	}
	selectedTool := *tool
	if selectedTool == "" {
		if _, err := exec.LookPath("syft"); err == nil {
			selectedTool = "syft"
		} else {
			selectedTool = "trivy"
		}
	}
	outputPath := *output
	if outputPath == "" {
		var safeName strings.Builder
		for _, character := range strings.ToLower(image) {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.' {
				safeName.WriteRune(character)
			} else if safeName.Len() == 0 || !strings.HasSuffix(safeName.String(), "-") {
				safeName.WriteByte('-')
			}
		}
		imageName := strings.Trim(safeName.String(), "-._")
		if imageName == "" {
			imageName = "image"
		}
		if len(imageName) > 64 {
			imageName = imageName[:64]
		}
		digest := sha256.Sum256([]byte(image))
		outputPath = fmt.Sprintf("%s-%x-sbom.%s.json", imageName, digest[:5], *format)
	}
	if err := integrations.GenerateSBOM(image, selectedTool, *format, outputPath); err != nil {
		fail(err)
	}
	fmt.Printf("SBOM written to %s (%s, %s).\n", safeTerminalText(outputPath, 1024), safeTerminalText(selectedTool, 64), *format)
}

func runDockerfileLint(args []string) {
	contextDir := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		contextDir = args[0]
		args = args[1:]
	}
	flags := flag.NewFlagSet("buildveil dockerfile lint", flag.ContinueOnError)
	format := flags.String("format", "text", "Output format: text, json, sarif, markdown or html")
	file := flags.String("file", "Dockerfile", "Dockerfile path relative to the build context")
	maxFileSize := flags.Int64("max-file-size", 4<<20, "Maximum bytes inspected in an individual file")
	failOn := flags.String("fail-on", "high", "Failure threshold: none, info, low, medium, high or critical")
	strict := flags.Bool("strict", false, "Fail when any unsuppressed finding exists")
	hadolint := flags.Bool("hadolint", false, "Run the external Hadolint analyzer when installed")
	buildx := flags.Bool("buildx", false, "Run Docker Buildx build checks without executing the build")
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if flags.NArg() > 0 {
		fail(fmt.Errorf("unexpected positional arguments"))
	}
	result, err := scan.Run(scan.Options{Root: contextDir, Dockerfile: *file, MaxFileBytes: *maxFileSize, Top: 10})
	if err != nil {
		fail(err)
	}
	if *hadolint {
		external, lintErr := integrations.LintDockerfile(filepath.Join(result.Root, filepath.FromSlash(*file)))
		if lintErr != nil {
			fail(lintErr)
		}
		appendIntegrationFindings(&result, external, *file)
		if external.Error != "" {
			fail(fmt.Errorf("Hadolint: %s", external.Error))
		}
	}
	if *buildx {
		external, checkErr := integrations.BuildxCheckDockerfile(result.Root, filepath.Join(result.Root, filepath.FromSlash(*file)))
		if checkErr != nil {
			fail(checkErr)
		}
		appendIntegrationFindings(&result, external, *file)
		if external.Error != "" {
			fail(fmt.Errorf("Docker Buildx: %s", external.Error))
		}
	}
	if *strict {
		*failOn = "info"
	}
	if !policy.ValidThreshold(*failOn) {
		fail(fmt.Errorf("invalid failure threshold %q", *failOn))
	}
	writeScanOutput(result, *format, "")
	if result.Summary.Incomplete {
		os.Exit(2)
	}
	for _, finding := range result.Findings {
		if policy.MeetsThreshold(finding.Severity, *failOn) {
			os.Exit(1)
		}
	}
}

func appendIntegrationFindings(result *scan.Result, external integrations.ToolRun, defaultPath string) {
	for _, finding := range external.Findings {
		path := finding.Target
		if path == "" {
			path = defaultPath
		}
		hash := sha256.Sum256([]byte(finding.Tool + "\x00" + path + "\x00" + finding.Rule + "\x00" + fmt.Sprint(finding.Line)))
		result.Findings = append(result.Findings, scan.Finding{Path: path, Line: finding.Line, Rule: finding.Rule, Severity: finding.Severity, Message: finding.Message, Fingerprint: hex.EncodeToString(hash[:])})
	}
}

func integrationScanResult(input integrations.ImageReport) scan.Result {
	result := scan.Result{SchemaVersion: "1.0", Root: input.Image, Dockerfile: "", IgnoreFile: "", Files: []scan.FileEntry{}, Findings: []scan.Finding{}}
	for _, finding := range input.Findings {
		path := finding.Target
		if path == "" {
			path = input.Image
		}
		hash := sha256.Sum256([]byte(finding.Tool + "\x00" + path + "\x00" + finding.Rule + "\x00" + fmt.Sprint(finding.Line)))
		result.Findings = append(result.Findings, scan.Finding{Path: path, Line: finding.Line, Rule: finding.Rule, Severity: finding.Severity, Message: finding.Message, Fingerprint: hex.EncodeToString(hash[:])})
	}
	return result
}

func renderImageText(input integrations.ImageReport) string {
	var output strings.Builder
	fmt.Fprintf(&output, "Buildveil image security: %s\n", safeTerminalText(input.Image, 512))
	fmt.Fprintf(&output, "Heuristic risk score: %d/100 (%s)\n", input.RiskScore, safeTerminalText(input.RiskLevel, 64))
	for _, tool := range input.Tools {
		fmt.Fprintf(&output, "\n%s · exit %d · %d ms\n", safeTerminalText(tool.Tool, 64), tool.ExitCode, tool.DurationMS)
		if tool.Error != "" {
			fmt.Fprintf(&output, "  Error: %s\n", safeTerminalText(tool.Error, 1000))
		}
		if tool.Summary != "" {
			fmt.Fprintf(&output, "  %s\n", safeTerminalText(tool.Summary, 1000))
		}
	}
	if len(input.Findings) == 0 {
		output.WriteString("\nNo structured findings were returned by the selected tools.\n")
	}
	for _, finding := range input.Findings {
		fmt.Fprintf(&output, "[%s] %s %s: %s\n", safeTerminalText(strings.ToUpper(finding.Severity), 32), safeTerminalText(finding.Tool, 64), safeTerminalText(finding.Target, 512), safeTerminalText(finding.Message, 1000))
	}
	return output.String()
}

// safeTerminalText prevents untrusted scanner output from injecting terminal
// control sequences, line breaks, or unbounded text into human-readable output.
func safeTerminalText(value string, maxBytes int) string {
	var output strings.Builder
	for _, character := range value {
		if unicode.IsControl(character) {
			if character <= 0xFF {
				fmt.Fprintf(&output, "\\x%02x", character)
			} else {
				fmt.Fprintf(&output, "\\u%04x", character)
			}
		} else {
			output.WriteRune(character)
		}
		if output.Len() >= maxBytes {
			output.WriteString("…")
			break
		}
	}
	return output.String()
}

// safeTerminalDocument preserves Markdown line breaks while removing terminal
// control characters from provider-generated text before printing it to a TTY.
func safeTerminalDocument(value string, maxBytes int) string {
	var output strings.Builder
	for _, character := range value {
		if unicode.IsControl(character) && character != '\n' && character != '\t' {
			if character <= 0xFF {
				fmt.Fprintf(&output, "\\x%02x", character)
			} else {
				fmt.Fprintf(&output, "\\u%04x", character)
			}
		} else {
			output.WriteRune(character)
		}
		if output.Len() >= maxBytes {
			output.WriteString("\n\n[Output truncated by Buildveil.]\n")
			break
		}
	}
	return output.String()
}

func writeScanOutput(result scan.Result, format string, listMode string) {
	var output []byte
	var err error
	switch format {
	case "json":
		output, err = report.JSON(result)
	case "sarif":
		output, err = report.SARIF(result)
	case "markdown":
		output = []byte(report.Markdown(result))
	case "html":
		var html string
		html, err = report.HTML(result)
		output = []byte(html)
	case "github":
		output = []byte(report.GitHub(result))
	case "text":
		output = []byte(report.Text(result, listMode))
	default:
		fail(fmt.Errorf("unsupported format %q", format))
	}
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		fail(err)
	}
	if format != "json" && format != "sarif" && format != "html" && !strings.HasSuffix(string(output), "\n") {
		fmt.Println()
	}
}

func writeJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fail(err)
	}
}
