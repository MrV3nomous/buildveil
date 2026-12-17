package integrations

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	integrationHelperToken = "buildveil-integration-helper-v1"
	integrationHelperEnv   = "BUILDVEIL_TEST_HELPER_TOKEN"
	integrationHelperMode  = "BUILDVEIL_TEST_HELPER_MODE"
	integrationHelperArgs  = "BUILDVEIL_TEST_ARGS_FILE"
)

// init intercepts a copied Go test executable when it is launched as a mock
// external command. Ordinary go test execution is unaffected.
func init() {
	if os.Getenv(integrationHelperEnv) != integrationHelperToken {
		return
	}

	name := strings.TrimSuffix(filepath.Base(os.Args[0]), filepath.Ext(os.Args[0]))
	switch name {
	case "docker", "trivy", "docksec":
	default:
		return
	}

	os.Exit(runIntegrationTestHelper(os.Getenv(integrationHelperMode), os.Args[1:]))
}

func runIntegrationTestHelper(mode string, args []string) int {
	switch mode {
	case "buildx":
		if len(args) == 2 && args[0] == "buildx" && args[1] == "version" {
			return 0
		}
		if status := writeIntegrationHelperArgs(args); status != 0 {
			return status
		}
		fmt.Fprintln(os.Stderr, "JSONArgsRecommended - JSON arguments recommended")
		fmt.Fprintln(os.Stderr, "Dockerfile:7")
		return 1

	case "trivy-context":
		if len(args) < 2 || args[0] != "fs" {
			fmt.Fprintln(os.Stderr, "unexpected Trivy arguments")
			return 90
		}
		staging := args[len(args)-1]
		entries, err := os.ReadDir(staging)
		if err != nil {
			fmt.Fprintln(os.Stderr, "staging directory unavailable")
			return 91
		}
		if len(entries) != 1 || entries[0].Name() != "included.txt" {
			fmt.Fprintln(os.Stderr, "unexpected files in Trivy staging directory")
			return 92
		}
		content, err := os.ReadFile(filepath.Join(staging, "included.txt"))
		if err != nil || string(content) != "safe content\n" {
			fmt.Fprintln(os.Stderr, "included staging file was modified")
			return 93
		}
		fmt.Fprintln(os.Stdout, `{"Results":[{"Target":"included.txt","Secrets":[{"RuleID":"generic-api-key","Title":"Secret","Severity":"HIGH","StartLine":1,"Match":"do-not-leak-this"}]}]}`)
		return 0

	case "record-exit-7":
		if status := writeIntegrationHelperArgs(args); status != 0 {
			return status
		}
		return 7

	case "record-success":
		return writeIntegrationHelperArgs(args)

	case "malformed-trivy":
		fmt.Fprintln(os.Stdout, `{}`)
		return 0

	default:
		fmt.Fprintln(os.Stderr, "unknown integration test helper mode")
		return 94
	}
}

func writeIntegrationHelperArgs(args []string) int {
	path := os.Getenv(integrationHelperArgs)
	if path == "" {
		return 0
	}

	content := strings.Join(args, "\n")
	if len(args) > 0 {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		fmt.Fprintln(os.Stderr, "could not record helper arguments")
		return 95
	}
	return 0
}

// installIntegrationTestHelper installs a copy of the current Go test
// executable under the external command name used by the production code.
func installIntegrationTestHelper(t interface {
	Helper()
	Fatal(...any)
	Setenv(string, string)
}, bin string, name string, mode string) {
	t.Helper()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}

	destination := filepath.Join(bin, name)
	if strings.EqualFold(filepath.Ext(executable), ".exe") {
		destination += ".exe"
	}
	if err := os.WriteFile(destination, data, 0700); err != nil {
		t.Fatal(err)
	}

	t.Setenv(integrationHelperEnv, integrationHelperToken)
	t.Setenv(integrationHelperMode, mode)
}
