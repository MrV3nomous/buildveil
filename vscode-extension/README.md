# Buildveil Context Explorer for VS Code

Buildveil Context Explorer brings the local Buildveil build-context workflow into Visual Studio Code. It invokes the Buildveil CLI installed on your machine; it does not bundle a second scanner.

## Requirements

- Visual Studio Code 1.85.0 or newer.
- Buildveil CLI 0.2.5 or newer installed separately.
- The `buildveil` executable available on `PATH`, or an absolute executable path configured with `buildveil.executable`.

## Commands

| Command | What it does |
|---|---|
| **Buildveil: Scan Build Context** | Runs the configured Buildveil executable for the selected context and reports the result. |
| **Buildveil: Open Context Explorer** | Opens an interactive webview with context metrics, security findings, Dockerfile source checks and searchable included/excluded paths. |
| **Buildveil: Preview .dockerignore Changes** | Compares unsaved ignore-file contents against the current context and displays newly included or excluded paths, findings and affected supported `COPY`/`ADD` sources. |

The ignore preview supports the root `.dockerignore` and Dockerfile-specific ignore files. It writes a short-lived private temporary file outside the project, runs the comparison and removes the temporary file. It does not save the open editor document or modify the project ignore file. When either underlying scan is incomplete, the preview displays a warning that the comparison may be partial.

## Configure the CLI

The extension uses these settings:

| Setting | Default | Purpose |
|---|---|---|
| `buildveil.executable` | `buildveil` | Executable name or absolute path. |
| `buildveil.context` | `${workspaceFolder}` | Build context directory. |
| `buildveil.dockerfile` | `Dockerfile` | Dockerfile path relative to the selected context. |
| `buildveil.maxFileSize` | `4194304` | Maximum number of bytes inspected in an individual file. |

For example, to use an explicit Windows executable path, add this to workspace or user settings:

```json
{
  "buildveil.executable": "C:\\tools\\buildveil.exe"
}
```

## Package and install

The source archive does not include a prebuilt VSIX. Install the packaging tool and create the VSIX from this directory:

```sh
npm install --global @vscode/vsce
vsce package
```

The generated filename includes the version in `package.json`. For the current package version:

```sh
code --install-extension ./buildveil-context-explorer-0.2.5.vsix
```

You can also install the generated file from VS Code using the **Install from VSIX...** command. Marketplace publication is handled separately from the CLI release. The package is prepared at version 0.2.5; publisher registration and a Marketplace Personal Access Token are required before it can be published. See [the publishing guide](../docs/PUBLISHING.md).

## Develop and test

To develop the extension, open this directory as a VS Code extension development host using **Run Extension** from the VS Code debugger.

The repository includes an installed-VSIX integration suite. From the repository root:

```sh
npm ci --prefix vscode-extension/test
npm test --prefix vscode-extension/test
```

The suite packages the extension, installs it in an isolated profile and runs it in a real extension host. It checks installation and activation, command registration, a configured local CLI scan, Context Explorer opening and unsaved ignore-file preview. The preview test checks that the original project file is unchanged and its temporary directory is removed.

The suite can be pinned to a particular VS Code release by setting `VSCODE_TEST_VERSION`; the repository CI matrix passed on Ubuntu for VS Code 1.85.0 and 1.151.1. Installed-host tests feed a real CLI scan report into the packaged Context Explorer renderer and assert summary counts, included/excluded inventory rows, findings payloads and COPY/ADD checks. They also render a real ignore-comparison report produced from unsaved editor contents and verify the newly included path. Missing-executable, invalid-context, scanner-failure and recovery paths are exercised. Separate renderer tests (`npm test --prefix vscode-extension`) continue to cover additional fixture-based states and filters.

## Data handling

The extension invokes the local Buildveil executable with JSON output. It does not upload source files or matched secret values. The ignore preview uses a short-lived temporary file outside the project and does not overwrite the editor buffer or project ignore file.
