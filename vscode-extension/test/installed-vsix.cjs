const vscode = require("vscode");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function waitForTab(label) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const labels = vscode.window.tabGroups.all.flatMap(group => group.tabs.map(tab => tab.label));
    if (labels.includes(label)) return;
    await sleep(100);
  }
  throw new Error("Expected VS Code webview was not opened: " + label);
}

function readEmbeddedWebviewData(html) {
  const match = html.match(/const data=([\s\S]*?);\r?\nconst /);
  assert.ok(match, 'Expected serialized data in the webview HTML.');
  return JSON.parse(match[1]);
}

async function run() {
  console.log("TEST: Discover the installed Buildveil VSIX");
  const extensionId = "mrv3nomous.buildveil-context-explorer";
  const extension = vscode.extensions.getExtension(extensionId);
  assert.ok(extension, "The installed Buildveil extension was not discovered.");

  assert.equal(extension.packageJSON.version, process.env.BUILDVEIL_TEST_VERSION);

  const installedRoot = path.resolve(process.env.BUILDVEIL_TEST_EXTENSIONS_DIR);
  const actualPath = path.resolve(extension.extensionPath);
  const relativePath = path.relative(installedRoot, actualPath);
  assert.ok(relativePath && relativePath !== ".." && !relativePath.startsWith(".." + path.sep) && !path.isAbsolute(relativePath),
    "Buildveil was not loaded from the installed VSIX directory: " + actualPath);

  await extension.activate();
  console.log("PASS: Installed VSIX discovered and activated from its installed directory.");


  const requiredCommands = [
    "buildveil.scanContext",
    "buildveil.openContextExplorer",
    "buildveil.previewIgnoreChanges"
  ];
  const registered = await vscode.commands.getCommands(true);
  for (const command of requiredCommands) {
    assert.ok(registered.includes(command), "Missing command: " + command);
  }
  console.log("PASS: All three packaged commands registered.");

  console.log("TEST: Configure isolated workspace and real CLI");
  const folder = vscode.workspace.workspaceFolders?.[0];
  assert.ok(folder, "The integration-test workspace was not opened.");
  assert.equal(path.resolve(folder.uri.fsPath).toLowerCase(),
    path.resolve(process.env.BUILDVEIL_TEST_WORKSPACE).toLowerCase());
  await fs.access(process.env.BUILDVEIL_TEST_CLI);

  console.log("TEST: Verify Docker fixture semantics with the real CLI");
  const fixtureOutput = execFileSync(process.env.BUILDVEIL_TEST_CLI, [
    "scan",
    folder.uri.fsPath,
    "--format",
    "json",
    "--fail-on",
    "none"
  ], {
    encoding: "utf8",
    timeout: 30000,
    maxBuffer: 32 * 1024 * 1024
  });

  const fixtureReport = JSON.parse(fixtureOutput);
  const helloFile = fixtureReport.files.find(file => file.path === "hello.txt" && file.type === "file");
  const ignoredFile = fixtureReport.files.find(file => file.path === "ignored.tmp" && file.type === "file");

  assert.ok(helloFile, "The scanner did not inventory hello.txt.");
  assert.equal(helloFile.included, true, "hello.txt should be included.");
  assert.ok(ignoredFile, "The scanner did not inventory ignored.tmp.");
  assert.equal(ignoredFile.included, false, "The .dockerignore rule should exclude ignored.tmp.");
  assert.equal(fixtureReport.summary.incomplete, false, "The small fixture should produce a complete scan.");
  assert.ok(
    fixtureReport.copy_checks.some(check =>
      check.instruction === "COPY"
      && check.source === "hello.txt"
      && check.status === "OK"
    ),
    "The multiline Dockerfile should produce a valid COPY source check."
  );

  console.log("PASS: Multiline Dockerfile, ignore rule and COPY source verified.");
  const Module = require('node:module');
  const originalModuleLoad = Module._load;
  let extensionRenderers;
  try {
    Module._load = function (request, parent, isMain) {
      if (request === 'vscode') return {};
      return originalModuleLoad.call(this, request, parent, isMain);
    };
    extensionRenderers = require(path.join(actualPath, 'extension.js'));
  } finally {
    Module._load = originalModuleLoad;
  }
  assert.equal(typeof extensionRenderers.renderExplorer, 'function', 'Installed VSIX did not expose its Context Explorer renderer.');
  assert.equal(typeof extensionRenderers.renderIgnorePreview, 'function', 'Installed VSIX did not expose its ignore-preview renderer.');

  const explorerHtml = extensionRenderers.renderExplorer({ context: folder.uri.fsPath, result: fixtureReport });
  const explorerData = readEmbeddedWebviewData(explorerHtml);
  assert.equal(explorerData.summary.incomplete, false);
  assert.equal(explorerData.summary.included_files, fixtureReport.summary.included_files);
  assert.equal(explorerData.summary.excluded_files, fixtureReport.summary.excluded_files);
  assert.ok(explorerData.files.some(file => file.path === 'hello.txt' && file.included === true), 'Rendered Context Explorer omitted included hello.txt.');
  assert.ok(explorerData.files.some(file => file.path === 'ignored.tmp' && file.included === false), 'Rendered Context Explorer omitted excluded ignored.tmp.');
  assert.deepEqual(explorerData.findings, fixtureReport.findings);
  assert.deepEqual(explorerData.copy_checks, fixtureReport.copy_checks);
  console.log('PASS: Installed VSIX Context Explorer renderer consumed the real CLI scan report.');

  const config = vscode.workspace.getConfiguration("buildveil");
  await config.update("executable", process.env.BUILDVEIL_TEST_CLI, vscode.ConfigurationTarget.Workspace);
  await config.update("context", "${workspaceFolder}", vscode.ConfigurationTarget.Workspace);
  await config.update("dockerfile", "Dockerfile", vscode.ConfigurationTarget.Workspace);
  console.log("PASS: Workspace and compiled Buildveil CLI configured.");

  console.log("TEST: Run packaged Scan Build Context command");
  await vscode.commands.executeCommand("buildveil.scanContext");

  console.log("TEST: Open packaged Context Explorer");
  await vscode.commands.executeCommand("buildveil.openContextExplorer");
  await waitForTab("Buildveil Context Explorer");
  console.log("PASS: Packaged extension completed a real scan and opened Context Explorer.");
  console.log("TEST: Verify missing executable, invalid context and scanner failure handling");
  const ErrorModule = require("node:module");
  const commandHandlers = new Map();
  const commandErrors = [];
  const commandWarnings = [];
  const commandInformation = [];
  const commandLogs = [];
  const commandSettings = {
    executable: process.env.BUILDVEIL_TEST_CLI,
    context: "${workspaceFolder}",
    dockerfile: "Dockerfile",
    maxFileSize: 4194304
  };

  const mockVscode = {
    ProgressLocation: { Notification: 1 },
    commands: {
      registerCommand(name, handler) {
        commandHandlers.set(name, handler);
        return { dispose() {} };
      }
    },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: folder.uri.fsPath } }],
      getConfiguration() {
        return { get(key, fallback) {
          return Object.prototype.hasOwnProperty.call(commandSettings, key)
            ? commandSettings[key]
            : fallback;
        } };
      }
    },
    window: {
      createOutputChannel() {
        return { appendLine(message) { commandLogs.push(String(message)); } };
      },
      withProgress(options, callback) { return callback(); },
      showErrorMessage(message) { commandErrors.push(String(message)); return Promise.resolve(); },
      showWarningMessage(message) { commandWarnings.push(String(message)); return Promise.resolve(); },
      showInformationMessage(message) { commandInformation.push(String(message)); return Promise.resolve(); }
    }
  };

  const installedModulePath = path.join(actualPath, "extension.js");
  const mockModule = new ErrorModule(installedModulePath, module);
  mockModule.filename = installedModulePath;
  mockModule.paths = ErrorModule._nodeModulePaths(path.dirname(installedModulePath));
  const errorOriginalModuleLoad = ErrorModule._load;

  try {
    ErrorModule._load = function (request, parent, isMain) {
      if (request === "vscode" && parent && path.resolve(parent.filename) === path.resolve(installedModulePath)) {
        return mockVscode;
      }
      return errorOriginalModuleLoad.apply(this, arguments);
    };
    mockModule._compile(await fs.readFile(installedModulePath, "utf8"), installedModulePath);
  } finally {
    ErrorModule._load = errorOriginalModuleLoad;
  }

  mockModule.exports.activate({ subscriptions: [] });
  const scanCommand = commandHandlers.get("buildveil.scanContext");
  assert.equal(typeof scanCommand, "function", "Could not register the installed scan command in the error test.");

  commandSettings.executable = process.env.BUILDVEIL_TEST_MISSING_CLI;
  let errorCount = commandErrors.length;
  await scanCommand();
  assert.equal(commandErrors.length, errorCount + 1, "Missing executable error was not surfaced.");
  assert.match(commandErrors.at(-1), /Could not start Buildveil:/);
  console.log("PASS: Missing executable is surfaced to the user.");

  commandSettings.executable = process.env.BUILDVEIL_TEST_CLI;
  commandSettings.context = process.env.BUILDVEIL_TEST_MISSING_CONTEXT;
  errorCount = commandErrors.length;
  const warningCount = commandWarnings.length;
  const informationCount = commandInformation.length;
  await scanCommand();
  assert.ok(
    commandErrors.length > errorCount || commandWarnings.length > warningCount,
    "Invalid context was not surfaced as an error or incomplete-scan warning."
  );
  assert.equal(commandInformation.length, informationCount, "Invalid context was incorrectly reported as a successful scan.");
  console.log("PASS: Invalid context is surfaced instead of reported as a clean scan.");

  commandSettings.context = "${workspaceFolder}";
  commandSettings.executable = process.env.BUILDVEIL_TEST_FAILING_CLI;
  errorCount = commandErrors.length;
  await scanCommand();
  assert.equal(commandErrors.length, errorCount + 1, "Scanner failure was not surfaced.");
  assert.match(commandErrors.at(-1), /Intentional Buildveil scanner failure\./);
  console.log("PASS: Nonzero scanner exit and stderr diagnostic are surfaced.");

  commandSettings.executable = process.env.BUILDVEIL_TEST_CLI;
  const recoveryInfoCount = commandInformation.length;
  errorCount = commandErrors.length;
  await scanCommand();
  assert.equal(commandErrors.length, errorCount, "A valid scan still failed after the error cases.");
  assert.equal(commandInformation.length, recoveryInfoCount + 1, "The extension did not recover and report a successful scan.");
  console.log("PASS: A valid scan succeeds after all three failure cases.");



  console.log("TEST: Preview unsaved .dockerignore edits");
  const ignorePath = path.join(folder.uri.fsPath, ".dockerignore");
  const originalIgnore = await fs.readFile(ignorePath, "utf8");
  const document = await vscode.workspace.openTextDocument(vscode.Uri.file(ignorePath));
  const editor = await vscode.window.showTextDocument(document);
  const fullRange = new vscode.Range(document.positionAt(0), document.positionAt(document.getText().length));
  const changed = await editor.edit(edit => edit.replace(fullRange, ""));
  assert.equal(changed, true);
  assert.equal(document.isDirty, true, "The ignore file should remain unsaved.");

  const before = new Set((await fs.readdir(os.tmpdir())).filter(name => name.startsWith("buildveil-ignore-preview-")));
  await vscode.commands.executeCommand("buildveil.previewIgnoreChanges");
  await waitForTab("Buildveil Ignore Preview");



  assert.equal(document.getText(), "", "Unsaved ignore-file contents were not preserved.");
  const previewQaRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'buildveil-preview-render-'));
  try {
    const proposedIgnoreFile = path.join(previewQaRoot, 'proposed.dockerignore');
    await fs.writeFile(proposedIgnoreFile, document.getText(), 'utf8');
    const comparisonOutput = execFileSync(process.env.BUILDVEIL_TEST_CLI, [
      'ignore', 'compare', folder.uri.fsPath,
      '--ignore-file', proposedIgnoreFile,
      '--file', 'Dockerfile',
      '--format', 'json',
      '--fail-on', 'none'
    ], { encoding: 'utf8', timeout: 30000, maxBuffer: 32 * 1024 * 1024 });

    const comparisonReport = JSON.parse(comparisonOutput);
    const previewHtml = extensionRenderers.renderIgnorePreview(comparisonReport);
    const previewData = readEmbeddedWebviewData(previewHtml);
    assert.equal(previewData.incomplete, false, 'Real ignore comparison should be complete.');
    assert.ok(previewData.newly_included.some(item => item.path === 'ignored.tmp'), 'Real comparison should report ignored.tmp as newly included.');
    assert.ok(previewData.proposed.included_files > previewData.current.included_files, 'Removing the ignore rule should increase included files.');
    console.log('PASS: Installed VSIX ignore renderer consumed the real comparison report from unsaved editor contents.');
  } finally {
    await fs.rm(previewQaRoot, { recursive: true, force: true });
  }
  assert.equal(await fs.readFile(ignorePath, "utf8"), originalIgnore, "The project ignore file was modified.");

  const after = (await fs.readdir(os.tmpdir())).filter(name => name.startsWith("buildveil-ignore-preview-"));
  assert.deepEqual(after.filter(name => !before.has(name)), [], "Ignore preview temporary directory was not removed.");

  console.log("PASS: Unsaved ignore-file preview opened.");
  console.log("PASS: Original project file unchanged and temporary preview directory removed.");
  console.log("ALL INSTALLED VSIX INTEGRATION TESTS PASSED.");
}

module.exports = { run };
