package compare

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/safeio"
	"github.com/MrV3nomous/buildveil/internal/scan"
)

type PathChange struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type Comparison struct {
	SchemaVersion          string           `json:"schema_version"`
	Incomplete             bool             `json:"incomplete"`
	Current                scan.Summary     `json:"current"`
	Proposed               scan.Summary     `json:"proposed"`
	NewlyIncluded          []PathChange     `json:"newly_included"`
	NewlyExcluded          []PathChange     `json:"newly_excluded"`
	NewFindings            []scan.Finding   `json:"new_findings"`
	ResolvedFindings       []scan.Finding   `json:"resolved_findings"`
	NewlyBrokenCopySources []scan.CopyCheck `json:"newly_broken_copy_sources"`
	ResolvedCopySources    []scan.CopyCheck `json:"resolved_copy_sources"`
}

func Ignore(root string, options scan.Options, proposed string) (Comparison, error) {
	currentOptions := options
	currentOptions.Root = root
	currentOptions.IgnoreContents = nil
	currentOptions.TrackPrunedDirectories = true
	current, err := scan.Run(currentOptions)
	if err != nil {
		return Comparison{}, fmt.Errorf("scan current context: %w", err)
	}
	proposedOptions := options
	proposedOptions.Root = root
	proposedOptions.IgnoreContents = &proposed
	proposedOptions.TrackPrunedDirectories = true
	next, err := scan.Run(proposedOptions)
	if err != nil {
		return Comparison{}, fmt.Errorf("scan proposed context: %w", err)
	}
	if current.RootInfo == nil || next.RootInfo == nil || !safeio.SameSnapshot(current.RootInfo, next.RootInfo) {
		return Comparison{}, fmt.Errorf("build context changed between current and proposed ignore scans")
	}
	if (current.IgnoreInfo == nil) != (next.IgnoreInfo == nil) ||
		(current.IgnoreInfo != nil && !safeio.SameSnapshot(current.IgnoreInfo, next.IgnoreInfo)) ||
		!bytes.Equal(current.IgnoreDigest, next.IgnoreDigest) {
		return Comparison{}, fmt.Errorf("effective Docker ignore file changed between current and proposed scans")
	}
	comparison := Comparison{
		SchemaVersion:          "1.0",
		Incomplete:             current.Summary.Incomplete || next.Summary.Incomplete,
		Current:                current.Summary,
		Proposed:               next.Summary,
		NewlyIncluded:          []PathChange{},
		NewlyExcluded:          []PathChange{},
		NewFindings:            []scan.Finding{},
		ResolvedFindings:       []scan.Finding{},
		NewlyBrokenCopySources: []scan.CopyCheck{},
		ResolvedCopySources:    []scan.CopyCheck{},
	}
	currentFiles := fileStates(current)
	nextFiles := fileStates(next)
	allPaths := make(map[string]struct{}, len(currentFiles)+len(nextFiles))
	for path := range currentFiles {
		allPaths[path] = struct{}{}
	}
	for path := range nextFiles {
		allPaths[path] = struct{}{}
	}
	currentPruned := prunedDirectorySet(current.PrunedDirectories)
	nextPruned := prunedDirectorySet(next.PrunedDirectories)
	for path := range allPaths {
		before, beforeKnown := effectiveFileState(currentFiles, currentPruned, path)
		after, afterKnown := effectiveFileState(nextFiles, nextPruned, path)
		if !beforeKnown || !afterKnown || before.Included == after.Included {
			continue
		}
		if after.Included {
			comparison.NewlyIncluded = append(comparison.NewlyIncluded, PathChange{Path: path, Size: after.Size})
		} else {
			comparison.NewlyExcluded = append(comparison.NewlyExcluded, PathChange{Path: path, Size: before.Size})
		}
	}
	currentFindings := findingStates(current.Findings)
	nextFindings := findingStates(next.Findings)
	for key, finding := range nextFindings {
		if _, exists := currentFindings[key]; !exists {
			comparison.NewFindings = append(comparison.NewFindings, finding)
		}
	}
	for key, finding := range currentFindings {
		if _, exists := nextFindings[key]; !exists {
			comparison.ResolvedFindings = append(comparison.ResolvedFindings, finding)
		}
	}
	currentChecks := copyStates(current.CopyChecks)
	nextChecks := copyStates(next.CopyChecks)
	for key, check := range nextChecks {
		if before, exists := currentChecks[key]; exists && healthy(before.Status) && !healthy(check.Status) {
			comparison.NewlyBrokenCopySources = append(comparison.NewlyBrokenCopySources, check)
		}
	}
	for key, check := range currentChecks {
		if after, exists := nextChecks[key]; exists && !healthy(check.Status) && healthy(after.Status) {
			comparison.ResolvedCopySources = append(comparison.ResolvedCopySources, check)
		}
	}
	sort.Slice(comparison.NewlyIncluded, func(i, j int) bool { return comparison.NewlyIncluded[i].Path < comparison.NewlyIncluded[j].Path })
	sort.Slice(comparison.NewlyExcluded, func(i, j int) bool { return comparison.NewlyExcluded[i].Path < comparison.NewlyExcluded[j].Path })
	sort.Slice(comparison.NewFindings, func(i, j int) bool {
		return findingKey(comparison.NewFindings[i]) < findingKey(comparison.NewFindings[j])
	})
	sort.Slice(comparison.ResolvedFindings, func(i, j int) bool {
		return findingKey(comparison.ResolvedFindings[i]) < findingKey(comparison.ResolvedFindings[j])
	})
	sort.Slice(comparison.NewlyBrokenCopySources, func(i, j int) bool {
		return copyKey(comparison.NewlyBrokenCopySources[i]) < copyKey(comparison.NewlyBrokenCopySources[j])
	})
	sort.Slice(comparison.ResolvedCopySources, func(i, j int) bool {
		return copyKey(comparison.ResolvedCopySources[i]) < copyKey(comparison.ResolvedCopySources[j])
	})
	return comparison, nil
}

func fileStates(result scan.Result) map[string]scan.FileEntry {
	states := make(map[string]scan.FileEntry)
	for _, item := range result.Files {
		if item.Type == "file" || item.Type == "symlink" {
			states[item.Path] = item
		}
	}
	return states
}

// effectiveFileState also resolves descendants omitted because a directory was
// pruned by the ignore matcher. A missing path beneath a recorded pruned
// directory was excluded in that scan; an arbitrary missing path is unknown.
func prunedDirectorySet(directories []string) map[string]struct{} {
	set := make(map[string]struct{}, len(directories))
	for _, directory := range directories {
		set[directory] = struct{}{}
	}
	return set
}

func effectiveFileState(states map[string]scan.FileEntry, pruned map[string]struct{}, name string) (scan.FileEntry, bool) {
	if item, exists := states[name]; exists {
		return item, true
	}
	for parent := pathParent(name); parent != "." && parent != ""; parent = pathParent(parent) {
		if _, exists := pruned[parent]; exists {
			return scan.FileEntry{Path: name, Type: "file", Included: false}, true
		}
	}
	return scan.FileEntry{}, false
}

func pathParent(name string) string {
	index := strings.LastIndex(name, "/")
	if index < 0 {
		return "."
	}
	if index == 0 {
		return "."
	}
	return name[:index]
}

func findingStates(findings []scan.Finding) map[string]scan.Finding {
	states := make(map[string]scan.Finding)
	for _, finding := range findings {
		states[findingKey(finding)] = finding
	}
	return states
}

func findingKey(finding scan.Finding) string {
	return finding.Fingerprint
}

func copyStates(checks []scan.CopyCheck) map[string]scan.CopyCheck {
	states := make(map[string]scan.CopyCheck)
	for _, check := range checks {
		states[copyKey(check)] = check
	}
	return states
}

func copyKey(check scan.CopyCheck) string {
	return fmt.Sprintf("%d\x00%s\x00%s", check.Line, check.Instruction, check.Source)
}

func healthy(status string) bool {
	return status == "OK"
}

func Text(comparison Comparison) string {
	var output string
	output += "Buildveil ignore-file impact comparison\n"
	output += fmt.Sprintf("Included files: %d → %d\n", comparison.Current.IncludedFiles, comparison.Proposed.IncludedFiles)
	output += fmt.Sprintf("Included bytes: %d → %d\n", comparison.Current.IncludedBytes, comparison.Proposed.IncludedBytes)
	output += fmt.Sprintf("Excluded files: %d → %d\n", comparison.Current.ExcludedFiles, comparison.Proposed.ExcludedFiles)
	output += fmt.Sprintf("Newly included: %d | Newly excluded: %d\n", len(comparison.NewlyIncluded), len(comparison.NewlyExcluded))
	output += fmt.Sprintf("New findings: %d | Resolved findings: %d\n", len(comparison.NewFindings), len(comparison.ResolvedFindings))
	output += fmt.Sprintf("Newly broken COPY/ADD sources: %d | Resolved source problems: %d\n", len(comparison.NewlyBrokenCopySources), len(comparison.ResolvedCopySources))
	if comparison.Incomplete {
		output += "WARNING: one or both context scans were incomplete; this comparison is not a complete result.\n"
	}
	for _, item := range comparison.NewlyIncluded {
		output += fmt.Sprintf("+ included %s (%d bytes)\n", plainEscape(item.Path), item.Size)
	}
	for _, item := range comparison.NewlyExcluded {
		output += fmt.Sprintf("- excluded %s (%d bytes)\n", plainEscape(item.Path), item.Size)
	}
	for _, item := range comparison.NewlyBrokenCopySources {
		output += fmt.Sprintf("! %s line %d source %s: %s\n", plainEscape(item.Instruction), item.Line, plainEscape(item.Source), plainEscape(item.Status))
	}
	return output
}

func Markdown(comparison Comparison) string {
	var output strings.Builder
	output.WriteString("# Buildveil ignore-file impact comparison\n\n")
	if comparison.Incomplete {
		output.WriteString("> WARNING: one or both context scans were incomplete; this comparison is not a complete result.\n\n")
	}
	fmt.Fprintf(&output, "| Metric | Current | Proposed |\n|---|---:|---:|\n")
	fmt.Fprintf(&output, "| Included files | %d | %d |\n", comparison.Current.IncludedFiles, comparison.Proposed.IncludedFiles)
	fmt.Fprintf(&output, "| Included bytes | %d | %d |\n", comparison.Current.IncludedBytes, comparison.Proposed.IncludedBytes)
	fmt.Fprintf(&output, "| Excluded files | %d | %d |\n", comparison.Current.ExcludedFiles, comparison.Proposed.ExcludedFiles)
	fmt.Fprintf(&output, "| Excluded bytes | %d | %d |\n", comparison.Current.ExcludedBytes, comparison.Proposed.ExcludedBytes)
	fmt.Fprintf(&output, "| New findings | %d | |\n", len(comparison.NewFindings))
	fmt.Fprintf(&output, "| Newly broken COPY/ADD sources | %d | |\n\n", len(comparison.NewlyBrokenCopySources))
	writePaths := func(title string, paths []PathChange) {
		if len(paths) == 0 {
			return
		}
		fmt.Fprintf(&output, "## %s\n\n| Path | Bytes |\n|---|---:|\n", title)
		for _, item := range paths {
			fmt.Fprintf(&output, "| `%s` | %d |\n", markdownCell(item.Path), item.Size)
		}
		output.WriteString("\n")
	}
	writePaths("Newly included", comparison.NewlyIncluded)
	writePaths("Newly excluded", comparison.NewlyExcluded)
	if len(comparison.NewFindings) > 0 {
		output.WriteString("## New findings\n\n| Severity | Rule | Path |\n|---|---|---|\n")
		for _, finding := range comparison.NewFindings {
			fmt.Fprintf(&output, "| %s | `%s` | `%s` |\n", markdownCell(finding.Severity), markdownCell(finding.Rule), markdownCell(finding.Path))
		}
		output.WriteString("\n")
	}
	if len(comparison.NewlyBrokenCopySources) > 0 {
		output.WriteString("## Newly broken COPY/ADD sources\n\n| Line | Instruction | Source | Status |\n|---:|---|---|---|\n")
		for _, check := range comparison.NewlyBrokenCopySources {
			fmt.Fprintf(&output, "| %d | %s | `%s` | %s |\n", check.Line, markdownCell(check.Instruction), markdownCell(check.Source), markdownCell(check.Status))
		}
	}
	return output.String()
}

func plainEscape(value string) string {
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

func markdownCell(value string) string {
	value = plainEscape(value)
	replacer := strings.NewReplacer("\\", "\\\\", "|", "\\|", "`", "\\`", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]")
	return replacer.Replace(value)
}
