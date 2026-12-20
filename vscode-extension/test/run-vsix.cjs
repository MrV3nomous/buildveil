const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const yauzl = require("yauzl");
const { downloadAndUnzipVSCode, resolveCliArgsFromVSCodeExecutablePath, runTests } = require("@vscode/test-electron");

const testRoot = __dirname;
const repositoryRoot = path.resolve(testRoot, "..", "..");
const extensionRoot = path.join(repositoryRoot, "vscode-extension");
const harnessRoot = path.join(testRoot, "vsix-harness");
const testSuite = path.join(testRoot, "installed-vsix.cjs");

function run(command, args, options = {}) {
  const useWindowsCmd = process.platform === "win32" && options.windowsCmd === true;
  const spawnCommand = useWindowsCmd
    ? [command, ...args].map(value => '"' + String(value).replace(/"/g, '""') + '"').join(" ")
    : command;
  const spawnArgs = useWindowsCmd ? [] : args;
  const result = spawnSync(spawnCommand, spawnArgs, {
    cwd: options.cwd || repositoryRoot,
    encoding: "utf8",
    stdio: "inherit",
    windowsHide: true,
    shell: useWindowsCmd
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(command + " failed with exit code " + result.status);
  }
}

function listZipEntries(archivePath) {
  return new Promise((resolve, reject) => {
    yauzl.open(archivePath, { lazyEntries: true }, (error, zip) => {
      if (error) return reject(error);
      const names = [];
      zip.on("error", reject);
      zip.on("entry", entry => {
        names.push(entry.fileName);
        zip.readEntry();
      });
      zip.on("end", () => {
        zip.close();
        resolve(names);
      });
      zip.readEntry();
    });
  });
}

async function main() {
  const qaRoot = await fs.mkdtemp(path.join(os.tmpdir(), "buildveil-vsix-ci-"));
  let retainedVSIX = null;

  try {
    const artifacts = path.join(qaRoot, "artifacts");
    const workspace = path.join(qaRoot, "workspace");
    const userData = path.join(qaRoot, "user-data");
    const extensions = path.join(qaRoot, "extensions");
    const vscodeCache = path.join(os.tmpdir(), "buildveil-vscode-test-cache");

    await Promise.all([artifacts, workspace, userData, extensions, vscodeCache].map(dir => fs.mkdir(dir, { recursive: true })));

    const extensionManifest = JSON.parse(await fs.readFile(path.join(extensionRoot, "package.json"), "utf8"));
    const extensionId = extensionManifest.publisher + "." + extensionManifest.name;
    const extensionVersion = extensionManifest.version;
    const executableName = "buildveil" + (process.platform === "win32" ? ".exe" : "");
    const cliPath = path.join(qaRoot, executableName);
    const failingCliPath = path.join(qaRoot, "buildveil-failing" + (process.platform === "win32" ? ".exe" : ""));
    const failingCliSource = path.join(qaRoot, "failing-cli.go");
    const vsixPath = path.join(artifacts, extensionManifest.name + "-" + extensionVersion + ".vsix");

    console.log("TEST: Compile Buildveil CLI");
    run(process.platform === "win32" ? "go.exe" : "go", ["build", "-trimpath", "-o", cliPath, "./cmd/buildveil"]);
    console.log("PASS: Buildveil CLI compiled.");

    await fs.writeFile(failingCliSource, [
      "package main",
      "import (",
      '    "fmt"',
      '    "os"',
      ")",
      "func main() {",
      '    fmt.Fprintln(os.Stderr, "Intentional Buildveil scanner failure.")',
      "    os.Exit(23)",
      "}",
      ""
    ].join("\n"), "utf8");
    run(process.platform === "win32" ? "go.exe" : "go", ["build", "-trimpath", "-o", failingCliPath, failingCliSource]);
    console.log("PASS: Deterministic scanner-failure executable compiled.");

    console.log("TEST: Package the extension with VSCE");
    const vsceRoot = path.join(testRoot, "node_modules", "@vscode", "vsce");
    const vsceManifest = JSON.parse(await fs.readFile(path.join(vsceRoot, "package.json"), "utf8"));
    const vsceBin = typeof vsceManifest.bin === "string" ? vsceManifest.bin : vsceManifest.bin?.vsce;
    if (!vsceBin) throw new Error("Could not locate the VSCE CLI entry point.");
    const vsceScript = path.resolve(vsceRoot, vsceBin);
    if (!vsceScript.startsWith(vsceRoot + path.sep)) throw new Error("VSCE CLI path escaped its package directory.");
    run(process.execPath, [vsceScript, "package", "--no-dependencies", "--out", vsixPath], { cwd: extensionRoot });
    await fs.access(vsixPath);
    console.log("PASS: VSIX created.");

    console.log("TEST: Inspect VSIX archive");
    const names = await listZipEntries(vsixPath);
    const namesLower = new Set(names.map(name => name.toLowerCase()));
    for (const required of [
      "extension.vsixmanifest",
      "extension/package.json",
      "extension/extension.js",
      "extension/readme.md",
      "extension/license.txt"
    ]) {
      if (!namesLower.has(required)) throw new Error("VSIX is missing required entry: " + required);
    }
    if (namesLower.has("extension/test/webview.test.cjs") || names.some(name => name.toLowerCase().startsWith("extension/test/"))) {
      throw new Error("Development tests were included in the VSIX.");
    }
    console.log("PASS: Runtime, README and MIT licence included; test sources excluded.");

    console.log("TEST: Create Docker build-context fixture");
    await fs.writeFile(path.join(workspace, "Dockerfile"), ["FROM scratch", "USER 10001", "COPY hello.txt /hello.txt", ""].join("\n"), "utf8");
    await fs.writeFile(path.join(workspace, "hello.txt"), "Buildveil packaged VSIX integration test.\\n", "utf8");
    await fs.writeFile(path.join(workspace, ".dockerignore"), ["*.tmp", ""].join("\n"), "utf8");
    await fs.writeFile(path.join(workspace, "ignored.tmp"), "Initially excluded.\\n", "utf8");

    console.log("TEST: Obtain VS Code runtime");
    const configuredExecutable = process.env.BUILDVEIL_TEST_VSCODE_EXECUTABLE;
    const vscodeVersion = process.env.VSCODE_TEST_VERSION || "stable";
    const vscodeExecutablePath = configuredExecutable
      ? path.resolve(configuredExecutable)
      : await downloadAndUnzipVSCode({ version: vscodeVersion, cachePath: vscodeCache });
    await fs.access(vscodeExecutablePath);
    console.log("VS Code executable: " + vscodeExecutablePath);

    console.log("TEST: Install VSIX in an isolated VS Code profile");
    const cliParts = resolveCliArgsFromVSCodeExecutablePath(vscodeExecutablePath, { reuseMachineInstall: true });

    const profileArgs = [
      "--user-data-dir=" + userData,
      "--extensions-dir=" + extensions
    ];

    run(cliParts[0], [...cliParts.slice(1), ...profileArgs, "--install-extension", vsixPath, "--force"], {
      windowsCmd: process.platform === "win32"
    });
    console.log("PASS: VSIX installed in isolated profile.");

    console.log("TEST: Launch Extension Host against installed VSIX");
    const testEnvironment = {
      BUILDVEIL_TEST_VERSION: String(extensionVersion),
      BUILDVEIL_TEST_EXTENSIONS_DIR: extensions,
      BUILDVEIL_TEST_WORKSPACE: workspace,
      BUILDVEIL_TEST_CLI: cliPath,
      BUILDVEIL_TEST_FAILING_CLI: failingCliPath,
      BUILDVEIL_TEST_MISSING_CLI: cliPath + ".missing",
      BUILDVEIL_TEST_MISSING_CONTEXT: path.join(qaRoot, "missing-context")
    };
    Object.assign(process.env, testEnvironment);

    const exitCode = await runTests({
      vscodeExecutablePath,
      version: vscodeVersion,
      cachePath: vscodeCache,
      reuseMachineInstall: true,
      extensionDevelopmentPath: harnessRoot,
      extensionTestsPath: testSuite,
      extensionTestsEnv: testEnvironment,
      launchArgs: [
        workspace,
        ...profileArgs,
        "--disable-telemetry",
        "--disable-gpu",
        "--disable-dev-shm-usage"
      ]
    });
    if (exitCode !== 0) throw new Error("VS Code Extension Host returned exit code " + exitCode);

    console.log("PASS: Installed VSIX Extension Host tests.");

    if (process.env.BUILDVEIL_VSIX_OUTPUT) {
      retainedVSIX = path.resolve(process.env.BUILDVEIL_VSIX_OUTPUT);
      await fs.mkdir(path.dirname(retainedVSIX), { recursive: true });
      await fs.copyFile(vsixPath, retainedVSIX);
      console.log("Verified VSIX preserved at: " + retainedVSIX);
    }

    console.log("ALL INSTALLED VSIX INTEGRATION TESTS PASSED.");
  } finally {
    await fs.rm(qaRoot, { recursive: true, force: true, maxRetries: 20, retryDelay: 500 });
    console.log("Temporary VSIX integration environment cleaned.");
  }
}

main().catch(error => {
  console.error("VSIX integration validation failed:", error);
  process.exitCode = 1;
});
