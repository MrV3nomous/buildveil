package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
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
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	ShortDescription     sarifMessage       `json:"shortDescription"`
	DefaultConfiguration sarifConfiguration `json:"defaultConfiguration"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifIssue struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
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

func JSON(result scan.Result) ([]byte, error) {
	return json.MarshalIndent(result, "", "  ")
}

func SARIF(result scan.Result) ([]byte, error) {
	rulesByID := make(map[string]sarifRule)
	issues := make([]sarifIssue, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if finding.Suppressed {
			continue
		}
		level := sarifLevel(finding.Severity)
		rulesByID[finding.Rule] = sarifRule{ID: finding.Rule, Name: finding.Rule, ShortDescription: sarifMessage{Text: safeMessage(finding.Message)}, DefaultConfiguration: sarifConfiguration{Level: level}}
		location := sarifLocation{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: finding.Path}}}
		if finding.Line > 0 {
			location.PhysicalLocation.Region = &sarifRegion{StartLine: finding.Line}
		}
		issues = append(issues, sarifIssue{RuleID: finding.Rule, Level: level, Message: sarifMessage{Text: safeMessage(finding.Message)}, Locations: []sarifLocation{location}, PartialFingerprints: map[string]string{"buildveil/v1": finding.Fingerprint}})
	}
	ruleIDs := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, rulesByID[id])
	}
	value := sarifReport{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{{Tool: sarifTool{Driver: sarifDriver{Name: "Buildveil", SemanticVersion: "0.2.3", Rules: rules}}, Results: issues}}}
	return json.MarshalIndent(value, "", "  ")
}

func Text(result scan.Result, listMode string) string {
	var output strings.Builder
	fmt.Fprintf(&output, "Buildveil scan: %s\n", safeMessage(result.Root))
	fmt.Fprintf(&output, "Dockerfile: %s | Effective ignore file: %s\n", safeMessage(result.Dockerfile), safeMessage(result.IgnoreFile))
	fmt.Fprintf(&output, "Included entries: %d (%s) | Excluded observed entries: %d (%s)\n", result.Summary.IncludedFiles, bytes(result.Summary.IncludedBytes), result.Summary.ExcludedFiles, bytes(result.Summary.ExcludedBytes))
	fmt.Fprintf(&output, "Inspected: %d | Skipped: %d | Pruned directories: %d | Incomplete: %t | Findings: %d\n", result.Summary.FilesInspected, result.Summary.FilesSkipped, result.Summary.DirectoriesPruned, result.Summary.Incomplete, len(activeFindings(result)))
	output.WriteString("Inventory counts cover observed non-directory entries only; descendants of pruned ignored directories are not included in excluded totals. Logical byte totals use filesystem-reported sizes, include Dockerfile/ignore metadata, and are not estimates of bytes transferred to a builder.\n")
	if len(result.Summary.LargestFiles) > 0 {
		output.WriteString("\nLargest included files:\n")
		for _, entry := range result.Summary.LargestFiles {
			fmt.Fprintf(&output, "  %10s  %s\n", bytes(entry.Bytes), safeMessage(entry.Path))
		}
	}
	if len(result.Summary.LargestDirectories) > 0 {
		output.WriteString("\nLargest included directories:\n")
		for _, entry := range result.Summary.LargestDirectories {
			fmt.Fprintf(&output, "  %10s  %5d files  %s\n", bytes(entry.Bytes), entry.Files, safeMessage(entry.Path))
		}
	}
	findings := activeFindings(result)
	if len(findings) > 0 {
		output.WriteString("\nFindings:\n")
		for _, finding := range findings {
			location := finding.Path
			if finding.Line > 0 {
				location = fmt.Sprintf("%s:%d", location, finding.Line)
			}
			fmt.Fprintf(&output, "  [%s] %s %s — %s\n", strings.ToUpper(safeMessage(finding.Severity)), safeMessage(finding.Rule), safeMessage(location), safeMessage(finding.Message))
		}
	} else {
		output.WriteString("\nNo unsuppressed findings.\n")
	}
	if result.Summary.Incomplete {
		output.WriteString("\nWARNING: scan is incomplete. Review all skipped entries before treating this result as clean.\n")
	}
	if len(result.CopyChecks) > 0 {
		output.WriteString("\nDockerfile COPY/ADD source checks:\n")
		for _, check := range result.CopyChecks {
			fmt.Fprintf(&output, "  %s %s:%d %s", safeMessage(check.Status), safeMessage(check.Instruction), check.Line, safeMessage(check.Source))
			if check.Reason != "" {
				fmt.Fprintf(&output, " — %s", safeMessage(check.Reason))
			}
			output.WriteByte('\n')
		}
	}
	if listMode != "" {
		output.WriteString("\nContext inventory:\n")
		for _, file := range result.Files {
			if listMode == "included" && !file.Included || listMode == "excluded" && file.Included {
				continue
			}
			state := "EXCLUDED"
			if file.Included {
				state = "INCLUDED"
			}
			decision := ""
			if file.Decision != nil {
				decision = fmt.Sprintf(" (rule line %d: %q)", file.Decision.Line, file.Decision.Pattern)
			}
			fmt.Fprintf(&output, "  %-8s %10s %s%s\n", state, bytes(file.Size), safeMessage(file.Path), safeMessage(decision))
		}
	}
	return output.String()
}

func Markdown(result scan.Result) string {
	var output strings.Builder
	fmt.Fprintf(&output, "# Buildveil security report\n\n")
	fmt.Fprintf(&output, "**Context:** `%s`  \n**Dockerfile:** `%s`  \n**Effective ignore file:** `%s`\n\n", markdownEscape(result.Root), markdownEscape(result.Dockerfile), markdownEscape(result.IgnoreFile))
	fmt.Fprintf(&output, "| Included entries | Excluded observed entries | Included logical bytes | Excluded observed logical bytes | Inspected | Skipped | Pruned directories |\n|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&output, "| %d | %d | %s | %s | %d | %d | %d |\n\n", result.Summary.IncludedFiles, result.Summary.ExcludedFiles, bytes(result.Summary.IncludedBytes), bytes(result.Summary.ExcludedBytes), result.Summary.FilesInspected, result.Summary.FilesSkipped, result.Summary.DirectoriesPruned)
	output.WriteString("Inventory counts cover observed non-directory entries only; descendants of pruned ignored directories are not included in excluded totals. Logical byte totals use filesystem-reported sizes, include Dockerfile/ignore metadata, and are not estimates of bytes transferred to a builder.\n\n")
	output.WriteString("## Findings\n\n| Severity | Rule | Location | Description |\n|---|---|---|---|\n")
	for _, finding := range activeFindings(result) {
		location := finding.Path
		if finding.Line > 0 {
			location = fmt.Sprintf("%s:%d", location, finding.Line)
		}
		fmt.Fprintf(&output, "| %s | `%s` | `%s` | %s |\n", markdownEscape(finding.Severity), markdownEscape(finding.Rule), markdownEscape(location), markdownEscape(safeMessage(finding.Message)))
	}
	if len(result.CopyChecks) > 0 {
		output.WriteString("\n## Dockerfile COPY/ADD source validation\n\n")
		output.WriteString("| Instruction | Line | Source | Status | Details |\n|---|---:|---|---|---|\n")
		for _, check := range result.CopyChecks {
			fmt.Fprintf(
				&output,
				"| %s | %d | `%s` | **%s** | %s |\n",
				markdownEscape(check.Instruction),
				check.Line,
				markdownEscape(check.Source),
				markdownEscape(check.Status),
				markdownEscape(safeMessage(check.Reason)),
			)
		}
		output.WriteByte('\n')
	}

	output.WriteString("\n## Largest included files\n\n| Path | Bytes |\n|---|---:|\n")
	for _, entry := range result.Summary.LargestFiles {
		fmt.Fprintf(&output, "| `%s` | %d |\n", markdownEscape(entry.Path), entry.Bytes)
	}
	if result.Summary.Incomplete {
		output.WriteString("\n> This scan was incomplete. Review skipped entries before treating the result as clean.\n")
	}
	return output.String()
}

func GitHub(result scan.Result) string {
	var output strings.Builder
	for _, finding := range activeFindings(result) {
		kind := "warning"
		if finding.Severity == "high" || finding.Severity == "critical" {
			kind = "error"
		}
		file := commandEscape(finding.Path)
		message := commandEscape(finding.Message)
		if finding.Line > 0 {
			fmt.Fprintf(&output, "::%s file=%s,line=%d,title=%s::%s\n", kind, file, finding.Line, commandEscape(finding.Rule), message)
		} else {
			fmt.Fprintf(&output, "::%s file=%s,title=%s::%s\n", kind, file, commandEscape(finding.Rule), message)
		}
	}
	if result.Summary.Incomplete {
		output.WriteString("::warning title=Buildveil incomplete scan::Some context entries were not inspected. Review the JSON report.\n")
	}
	return output.String()
}

type htmlData struct {
	Result         scan.Result
	ActiveFindings int
}

func HTML(result scan.Result) (string, error) {
	const source = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Buildveil report</title><style>
:root{color-scheme:light dark;font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}body{margin:0;background:Canvas;color:CanvasText}.shell{max-width:1200px;margin:auto;padding:32px 22px}.muted{color:GrayText}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:24px 0}.card{border:1px solid color-mix(in srgb,CanvasText 16%,transparent);border-radius:12px;padding:16px}.value{font-size:25px;font-weight:650}.panel{border:1px solid color-mix(in srgb,CanvasText 16%,transparent);border-radius:12px;margin:18px 0;overflow:hidden}.panel h2{font-size:16px;padding:14px 16px;margin:0;border-bottom:1px solid color-mix(in srgb,CanvasText 16%,transparent)}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid color-mix(in srgb,CanvasText 12%,transparent);vertical-align:top}th{font-size:12px;color:GrayText}code{overflow-wrap:anywhere}.tag{font-size:11px;text-transform:uppercase;font-weight:700;border-radius:20px;padding:3px 8px;background:color-mix(in srgb,CanvasText 12%,transparent)}input{width:min(100%,460px);padding:10px 12px;border:1px solid color-mix(in srgb,CanvasText 25%,transparent);border-radius:8px;background:Canvas;color:CanvasText}.toolbar{display:flex;gap:12px;flex-wrap:wrap;align-items:center;padding:12px 16px}.hidden{display:none!important}.warning{border-left:4px solid #d69a25;padding:12px 16px;background:color-mix(in srgb,#d69a25 10%,Canvas)}
</style></head><body><main class="shell"><h1>Buildveil</h1><div class="muted">Docker build-input security report · <code>{{.Result.Root}}</code></div>{{if .Result.Summary.Incomplete}}<p class="warning">This scan is incomplete. Some filesystem entries were skipped or not inspected.</p>{{end}}<section class="grid"><div class="card"><div class="muted">Included entries</div><div class="value">{{.Result.Summary.IncludedFiles}}</div><div class="muted">{{.Result.Summary.IncludedBytes}} logical bytes</div></div><div class="card"><div class="muted">Excluded observed entries</div><div class="value">{{.Result.Summary.ExcludedFiles}}</div><div class="muted">{{.Result.Summary.ExcludedBytes}} logical bytes</div></div><div class="card"><div class="muted">Inspected</div><div class="value">{{.Result.Summary.FilesInspected}}</div><div class="muted">{{.Result.Summary.FilesSkipped}} skipped</div></div><div class="card"><div class="muted">Findings</div><div class="value">{{.ActiveFindings}}</div><div class="muted">{{.Result.Dockerfile}} · {{.Result.IgnoreFile}}</div></div></section><p class="muted">Inventory counts cover observed non-directory entries only. {{.Result.Summary.DirectoriesPruned}} ignored directories were pruned; their descendants are not included in excluded totals. Logical byte totals use filesystem-reported sizes, include Dockerfile/ignore metadata, and are not estimates of bytes transferred to a builder.</p><section class="panel"><h2>Security findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Description</th></tr></thead><tbody>{{range .Result.Findings}}{{if not .Suppressed}}<tr><td><span class="tag">{{.Severity}}</span></td><td><code>{{.Rule}}</code></td><td><code>{{.Path}}{{if .Line}}:{{.Line}}{{end}}</code></td><td>{{.Message}}</td></tr>{{end}}{{end}}</tbody></table></section><section class="panel"><h2>Dockerfile source validation</h2><table><thead><tr><th>Instruction</th><th>Source</th><th>Status</th><th>Details</th></tr></thead><tbody>{{range .Result.CopyChecks}}<tr><td>{{.Instruction}} · {{.Line}}</td><td><code>{{.Source}}</code></td><td><span class="tag">{{.Status}}</span></td><td>{{.Reason}}</td></tr>{{end}}</tbody></table></section><section class="panel"><h2>Build context inventory</h2><div class="toolbar"><input id="search" type="search" placeholder="Filter paths"><select id="state"><option value="all">All paths</option><option value="included">Included</option><option value="excluded">Excluded</option></select></div><table id="inventory"><thead><tr><th>State</th><th>Type</th><th>Path</th><th>Size</th><th>Decision</th><th>Inspection</th></tr></thead><tbody>{{range .Result.Files}}<tr data-state="{{if .Included}}included{{else}}excluded{{end}}" data-path="{{.Path}}"><td><span class="tag">{{if .Included}}Included{{else}}Excluded{{end}}</span></td><td>{{.Type}}</td><td><code>{{.Path}}</code></td><td>{{.Size}}</td><td>{{if .Decision}}{{.Decision.Line}}: {{.Decision.Pattern}}{{else}}—{{end}}</td><td>{{.InspectionNote}}{{if .Inspected}}Inspected{{end}}</td></tr>{{end}}</tbody></table></section></main><script>
const search=document.getElementById('search');const state=document.getElementById('state');const rows=[...document.querySelectorAll('#inventory tbody tr')];function apply(){const q=search.value.toLowerCase();const s=state.value;for(const row of rows){const visible=row.dataset.path.toLowerCase().includes(q)&&(s==='all'||row.dataset.state===s);row.classList.toggle('hidden',!visible)}}search.addEventListener('input',apply);state.addEventListener('change',apply);
</script></body></html>`
	parsed, err := template.New("buildveil").Parse(source)
	if err != nil {
		return "", err
	}
	var output strings.Builder
	err = parsed.Execute(&output, htmlData{Result: result, ActiveFindings: len(activeFindings(result))})
	return output.String(), err
}

func activeFindings(result scan.Result) []scan.Finding {
	findings := make([]scan.Finding, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if !finding.Suppressed {
			findings = append(findings, finding)
		}
	}
	return findings
}

func safeMessage(value string) string {
	if value == "" {
		return "Potential issue detected."
	}
	var output strings.Builder
	for _, character := range value {
		if character < 32 || character == 127 {
			output.WriteString(fmt.Sprintf("\\u%04x", character))
			continue
		}
		output.WriteRune(character)
	}
	return output.String()
}

func markdownEscape(value string) string {
	value = safeMessage(value)
	replacer := strings.NewReplacer(
		"\\", "\\\\",
		"|", "\\|",
		"`", "\\`",
		"<", "&lt;",
		">", "&gt;",
		"[", "\\[",
		"]", "\\]",
	)
	return replacer.Replace(value)
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium", "warning":
		return "warning"
	default:
		return "note"
	}
}

func commandEscape(value string) string {
	value = strings.ReplaceAll(value, "%", "%25")
	value = strings.ReplaceAll(value, "\r", "%0D")
	value = strings.ReplaceAll(value, "\n", "%0A")
	value = strings.ReplaceAll(value, ":", "%3A")
	value = strings.ReplaceAll(value, ",", "%2C")
	return value
}

func bytes(value int64) string {
	const unit = 1024
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	div, exp := int64(unit), 0
	for number := value / unit; number >= unit; number /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(div), "KMGTPE"[exp])
}
