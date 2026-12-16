package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

var version = "dev"

type sarifReport struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool    `json:"tool"`
	Results []sarifIssue `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID string `json:"id"`
}

type sarifIssue struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func main() {
	flags := flag.NewFlagSet("buildveil", flag.ContinueOnError)
	jsonOutput := flags.Bool("json", false, "Write machine-readable JSON")
	format := flags.String("format", "text", "Output format: text, json or sarif")
	strict := flags.Bool("strict", false, "Return a failing status when findings exist")
	dockerfile := flags.String("file", "Dockerfile", "Dockerfile path relative to the build context")
	maxBytes := flags.Int64("max-file-size", 4<<20, "Maximum file size to inspect")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Buildveil scans Docker build inputs for accidental secret exposure.")
		fmt.Fprintln(flags.Output(), "\nUsage:\n  buildveil scan [path] [flags]")
		fmt.Fprintln(flags.Output(), "\nFlags:")
		flags.PrintDefaults()
	}
	if len(os.Args) >= 2 && os.Args[1] == "version" {
		fmt.Println("Buildveil", version)
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		flags.Usage()
		os.Exit(2)
	}
	args := os.Args[2:]
	root := "."
	if len(args) > 0 && args[0][0] != '-' {
		root = args[0]
		args = args[1:]
	}
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}
	if *jsonOutput {
		*format = "json"
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		fail(fmt.Errorf("unsupported output format %q", *format))
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		fail(err)
	}
	result, err := scan.Run(scan.Options{Root: absoluteRoot, Dockerfile: *dockerfile, MaxFileBytes: *maxBytes})
	if err != nil {
		fail(err)
	}
	switch *format {
	case "json":
		writeJSON(result)
	case "sarif":
		writeSARIF(result)
	default:
		printText(result)
	}
	if *strict && len(result.Findings) > 0 {
		os.Exit(1)
	}
}

func writeJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fail(err)
	}
}

func writeSARIF(result scan.Result) {
	rules := make(map[string]bool)
	issues := make([]sarifIssue, 0, len(result.Findings))
	for _, finding := range result.Findings {
		rules[finding.Rule] = true
		level := "warning"
		if finding.Severity == "critical" || finding.Severity == "high" {
			level = "error"
		}
		location := sarifLocation{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: finding.Path}}}
		if finding.Line > 0 {
			location.PhysicalLocation.Region = &sarifRegion{StartLine: finding.Line}
		}
		issues = append(issues, sarifIssue{RuleID: finding.Rule, Level: level, Message: sarifMessage{Text: "Potential secret exposure detected."}, Locations: []sarifLocation{location}})
	}
	definitions := make([]sarifRule, 0, len(rules))
	ruleNames := make([]string, 0, len(rules))
	for rule := range rules {
		ruleNames = append(ruleNames, rule)
	}
	sort.Strings(ruleNames)
	for _, rule := range ruleNames {
		definitions = append(definitions, sarifRule{ID: rule})
	}
	writeJSON(sarifReport{Version: "2.1.0", Schema: "https://json.schemastore.org/sarif-2.1.0.json", Runs: []sarifRun{{Tool: sarifTool{Driver: sarifDriver{Name: "Buildveil", Rules: definitions}}, Results: issues}}})
}

func printText(result scan.Result) {
	fmt.Printf("Buildveil scan: %s\n", result.Root)
	fmt.Printf("Dockerfile: %s | Ignore rules: %s\n", result.Dockerfile, result.IgnoreFile)
	fmt.Printf("Files inspected: %d | Files skipped: %d | Directories pruned: %d | Findings: %d\n", result.FilesInspected, result.FilesSkipped, result.DirectoriesPruned, len(result.Findings))
	for _, finding := range result.Findings {
		location := finding.Path
		if finding.Line > 0 {
			location = fmt.Sprintf("%s:%d", location, finding.Line)
		}
		fmt.Printf("%s  %s  %s\n", finding.Severity, finding.Rule, location)
	}
	if len(result.Findings) == 0 {
		fmt.Println("No supported secret patterns detected.")
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "buildveil:", err)
	os.Exit(2)
}
