package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

type Options struct {
	Provider string
	Model    string
	BaseURL  string
	APIKey   string
	Client   *http.Client
}

type safeReport struct {
	SchemaVersion string           `json:"schema_version"`
	Summary       safeSummary      `json:"summary"`
	Findings      []safeFinding    `json:"findings"`
	Diagnostics   []safeDiagnostic `json:"dockerfile_diagnostics"`
}

type safeSummary struct {
	IncludedFiles  int   `json:"included_files"`
	ExcludedFiles  int   `json:"excluded_files"`
	IncludedBytes  int64 `json:"included_bytes"`
	ExcludedBytes  int64 `json:"excluded_bytes"`
	FilesInspected int   `json:"files_inspected"`
	FilesSkipped   int   `json:"files_skipped"`
	Incomplete     bool  `json:"incomplete"`
}

type safeFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Line     int    `json:"line,omitempty"`
}

type safeDiagnostic struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func Generate(ctx context.Context, input []byte, options Options) (string, error) {
	provider := strings.ToLower(strings.TrimSpace(options.Provider))
	model := strings.TrimSpace(options.Model)
	if len(input) == 0 || len(input) > 8<<20 {
		return "", errors.New("Buildveil report must be between 1 byte and 8 MiB")
	}
	var result scan.Result
	if err := json.Unmarshal(input, &result); err != nil {
		return "", fmt.Errorf("read Buildveil JSON report: %w", err)
	}
	schemaVersion := strings.TrimSpace(result.SchemaVersion)
	if schemaVersion == "" {
		schemaVersion = "1.0"
	} else if schemaVersion != "1.0" {
		return "", fmt.Errorf("unsupported Buildveil report schema version %q", safeRuleID(schemaVersion))
	}
	if provider == "" || model == "" {
		return "", errors.New("AI provider and model are required")
	}
	if len(model) > 256 || strings.ContainsAny(model, "\r\n\x00") {
		return "", errors.New("AI model identifier is invalid or exceeds 256 bytes")
	}
	payload := safeReport{
		SchemaVersion: schemaVersion,
		Summary: safeSummary{
			IncludedFiles:  result.Summary.IncludedFiles,
			ExcludedFiles:  result.Summary.ExcludedFiles,
			IncludedBytes:  result.Summary.IncludedBytes,
			ExcludedBytes:  result.Summary.ExcludedBytes,
			FilesInspected: result.Summary.FilesInspected,
			FilesSkipped:   result.Summary.FilesSkipped,
			Incomplete:     result.Summary.Incomplete,
		},
		Findings:    make([]safeFinding, 0, len(result.Findings)),
		Diagnostics: make([]safeDiagnostic, 0, len(result.Diagnostics)),
	}
	for _, finding := range result.Findings {
		if finding.Suppressed {
			continue
		}
		payload.Findings = append(payload.Findings, safeFinding{Rule: safeRuleID(finding.Rule), Severity: safeSeverity(finding.Severity), Line: finding.Line})
	}
	for _, diagnostic := range result.Diagnostics {
		payload.Diagnostics = append(payload.Diagnostics, safeDiagnostic{Rule: safeRuleID(diagnostic.Rule), Severity: safeSeverity(diagnostic.Severity), Line: diagnostic.Line})
	}
	metadata, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	messages := []chatMessage{
		{Role: "system", Content: "You are a defensive Docker and container security engineer. Explain the supplied Buildveil findings and provide safe, specific remediation guidance. The supplied data contains only aggregate counts and rule identifiers, severities and line numbers. Do not invent source code or claim to have inspected files. Do not recommend putting credentials in Dockerfile ARG or ENV. Prefer BuildKit secret mounts for build-time credentials, runtime secret injection for runtime credentials, least privilege, and narrow build contexts. Distinguish confirmed scanner findings from heuristic warnings. Mention that recommendations must be reviewed and tested. Return concise Markdown with sections: Executive summary, Highest-priority actions, Remediation guidance, Validation steps, and Limitations."},
		{Role: "user", Content: "Generate a remediation review from this redacted Buildveil report metadata:\n" + string(metadata)},
	}
	baseURL := strings.TrimSpace(options.BaseURL)
	apiKey := options.APIKey
	var endpoint string
	var endpointSuffix string
	var defaultBaseURL string
	var requestBody any
	switch provider {
	case "openai":
		defaultBaseURL = "https://api.openai.com/v1"
		endpointSuffix = "/chat/completions"
		if apiKey == "" {
			apiKey = os.Getenv("OPENAI_API_KEY")
		}
		requestBody = map[string]any{"model": model, "messages": messages, "temperature": 0.2}
	case "anthropic":
		defaultBaseURL = "https://api.anthropic.com/v1"
		endpointSuffix = "/messages"
		if apiKey == "" {
			apiKey = os.Getenv("ANTHROPIC_API_KEY")
		}
		requestBody = map[string]any{"model": model, "max_tokens": 3000, "system": messages[0].Content, "messages": []chatMessage{messages[1]}}
	case "ollama":
		defaultBaseURL = "http://127.0.0.1:11434/api"
		endpointSuffix = "/chat"
		requestBody = map[string]any{"model": model, "messages": messages, "stream": false}
	case "google":
		defaultBaseURL = "https://generativelanguage.googleapis.com/v1beta"
		if apiKey == "" {
			apiKey = os.Getenv("GOOGLE_API_KEY")
		}
		if strings.ContainsAny(model, "/\\?#\r\n") {
			return "", errors.New("Google model must be a single URL path segment")
		}
		endpointSuffix = "/models/" + model + ":generateContent"
		requestBody = map[string]any{
			"systemInstruction": map[string]any{"parts": []map[string]string{{"text": messages[0].Content}}},
			"contents":          []map[string]any{{"role": "user", "parts": []map[string]string{{"text": messages[1].Content}}}},
			"generationConfig":  map[string]any{"temperature": 0.2},
		}
	default:
		return "", fmt.Errorf("unsupported AI provider %q; use openai, anthropic, google or ollama", options.Provider)
	}
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	endpoint, err = validateEndpoint(baseURL, endpointSuffix)
	if err != nil {
		return "", err
	}
	if provider == "openai" || provider == "anthropic" || provider == "google" {
		if apiKey == "" {
			return "", fmt.Errorf("API key is required; set %s or pass the key explicitly", keyEnvironment(provider))
		}
		if len(apiKey) > 8192 || strings.ContainsAny(apiKey, "\r\n\x00") {
			return "", errors.New("AI API key contains invalid characters or exceeds the 8 KiB limit")
		}
	}
	body, err := json.Marshal(requestBody)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	switch provider {
	case "openai":
		request.Header.Set("Authorization", "Bearer "+apiKey)
	case "anthropic":
		request.Header.Set("x-api-key", apiKey)
		request.Header.Set("anthropic-version", "2023-06-01")
	case "google":
		request.Header.Set("x-goog-api-key", apiKey)
	}
	client := safeHTTPClient(options.Client)
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("AI provider request failed: %w", err)
	}
	defer response.Body.Close()
	responseData, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	if err != nil {
		return "", fmt.Errorf("read AI provider response: %w", err)
	}
	if len(responseData) > 2<<20 {
		return "", errors.New("AI provider response exceeded the 2 MiB limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("AI provider returned HTTP %d; response body was omitted", response.StatusCode)
	}
	text, err := responseText(provider, responseData)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(text) == "" {
		return "", errors.New("AI provider returned an empty remediation review")
	}
	return strings.TrimSpace(text) + "\n\n> AI-generated guidance is advisory. Review and test every recommendation; Buildveil did not modify project files.", nil
}

func safeRuleID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "unrecognized-rule"
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("._:/-", character)) {
			return "unrecognized-rule"
		}
	}
	return value
}

func safeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "medium", "low", "info", "warning":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func validateEndpoint(base, suffix string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", fmt.Errorf("invalid AI provider base URL: %w", err)
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return "", errors.New("AI provider base URL must be an absolute URL without credentials, query or fragment")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("AI provider base URL must use HTTPS; HTTP is permitted only for loopback services")
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", errors.New("plaintext HTTP is permitted only for localhost or loopback AI endpoints")
	}
	if strings.ContainsAny(u.Host, "\r\n\t ") {
		return "", errors.New("AI provider base URL contains invalid host characters")
	}
	u.Path = strings.TrimRight(u.Path, "/") + suffix
	u.RawPath = ""
	return u.String(), nil
}

func isLoopbackHost(host string) bool {
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" || host == "localhost." {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func safeHTTPClient(original *http.Client) *http.Client {
	var client http.Client
	if original != nil {
		client = *original
	}
	if client.Timeout <= 0 {
		client.Timeout = 120 * time.Second
	}
	// Never forward provider credentials across redirects. Treat every redirect as
	// an explicit non-success response rather than following it.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func responseText(provider string, data []byte) (string, error) {
	switch provider {
	case "openai":
		var response struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(data, &response); err != nil || len(response.Choices) == 0 {
			return "", errors.New("AI provider returned an unrecognized response")
		}
		return response.Choices[0].Message.Content, nil
	case "anthropic":
		var response struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(data, &response); err != nil {
			return "", errors.New("AI provider returned an unrecognized response")
		}
		var output strings.Builder
		for _, item := range response.Content {
			if item.Type == "text" {
				output.WriteString(item.Text)
			}
		}
		return output.String(), nil
	case "ollama":
		var response struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal(data, &response); err != nil {
			return "", errors.New("AI provider returned an unrecognized response")
		}
		return response.Message.Content, nil
	case "google":
		var response struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(data, &response); err != nil || len(response.Candidates) == 0 {
			return "", errors.New("AI provider returned an unrecognized response")
		}
		var output strings.Builder
		for _, part := range response.Candidates[0].Content.Parts {
			output.WriteString(part.Text)
		}
		return output.String(), nil
	default:
		return "", errors.New("unsupported AI response format")
	}
}

func keyEnvironment(provider string) string {
	switch provider {
	case "anthropic":
		return "ANTHROPIC_API_KEY"
	case "google":
		return "GOOGLE_API_KEY"
	default:
		return "OPENAI_API_KEY"
	}
}
